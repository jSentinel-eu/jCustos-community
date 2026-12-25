/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionMapping;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionResolver;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * An {@link AuthorizationService} decorator that takes the roles withheld for the current
 * session out of what the wrapped service answers (Architecture-WebAuthn 3.5, 5.1, 5.5 of
 * 00.86.00, open point 5, work package S5c).
 *
 * <p>For each lookup the decorator expands the subject's roles through the role hierarchy,
 * merges their rules and - only when a role with a requirement is reached - withholds:</p>
 * <ul>
 *   <li>what {@link RoleWithholdingService#evaluate} decides <em>now</em>: every requiring role
 *       (and every assigned role that implies one) unless the account meets the rule and the
 *       session's proofs meet it as well. The account is read at each such lookup, so the
 *       answer never depends on whether {@link RoleWithholdingService#apply} has run, failed or
 *       ran before a later role grant, key removal or proof;</li>
 *   <li>and, in addition, the session's stored {@code withheldRoles} - a restriction that can
 *       only take roles away.</li>
 * </ul>
 * <p>Fail closed: no assurance, an assurance of another tenant or subject, or a failing
 * assurance source count as a session without proof; an unknown tenant or subject withholds
 * every requiring role without reading the account; a failing evaluation withholds every role.
 * When the rules cannot be merged, every role is withheld. A subject without any role that
 * carries a requirement is answered unchanged and without store access, so applications without
 * such roles see no difference.</p>
 *
 * <p><strong>Cost.</strong> For a subject that holds a requiring role, each lookup reads the
 * account state and the second-factor inventory (the key store and, where the rule accepts
 * TOTP, the TOTP store). A store that is expensive to read should cache behind its own
 * {@link SecondFactorInventorySource}; the stored {@code withheldRoles} are deliberately not
 * trusted as a cache, because they cannot tell whether they still reflect the account and the
 * proofs.</p>
 *
 * <p><strong>Permissions.</strong> When a role is withheld, its permissions must go as well.
 * With a {@link RolePermissionMapping} the decorator keeps only the wrapped service's permissions
 * that the remaining roles grant, including the roles they imply; without one it answers no
 * permissions at all while a role is withheld.</p>
 *
 * <p>The current assurance comes from the adapter, in Vaadin
 * {@code VaadinAuthenticationAssurance::current}.</p>
 *
 * <p><strong>A subject built elsewhere (since 00.87.00, SC014, CWE-863).</strong> An adapter that
 * decides over a {@link JCustosSubject} built by the application - the REST
 * {@code RestAuthorizationFilter} over the subject its {@code RestSubjectResolver} reports, whose
 * roles may come from a token claim or a directory - never asks {@link #rolesFor}. It hands that
 * subject to {@link #restrict}, which takes out the same roles and permissions with the same
 * decision, so that the withholding holds whatever the source of the roles.</p>
 *
 * @param <U> application user type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class WithholdingAuthorizationService<U> implements AuthorizationService<U>, HasLogger {

  private final AuthorizationService<U> delegate;
  private final RoleWithholdingService withholding;
  private final Function<U, SubjectId> subjectIdResolver;
  private final Function<U, TenantId> tenantResolver;
  private final Supplier<Optional<AuthenticationAssurance>> currentAssurance;
  private final Optional<RolePermissionMapping> permissionMapping;

  /**
   * Single-tenant decorator: every subject is in {@link TenantId#DEFAULT}; no permission mapping.
   *
   * @param delegate          the wrapped service; non-null
   * @param withholding       decides which roles the account and the session do not meet;
   *                          non-null
   * @param subjectIdResolver maps a user to its subject id; non-null
   * @param currentAssurance  the assurance of the current session; non-null
   */
  public WithholdingAuthorizationService(AuthorizationService<U> delegate,
                                         RoleWithholdingService withholding,
                                         Function<U, SubjectId> subjectIdResolver,
                                         Supplier<Optional<AuthenticationAssurance>> currentAssurance) {
    this(delegate, withholding, subjectIdResolver, user -> TenantId.DEFAULT, currentAssurance,
        Optional.empty());
  }

  /**
   * Multi-tenant decorator with an optional permission mapping.
   *
   * @param delegate          the wrapped service; non-null
   * @param withholding       decides which roles the account and the session do not meet;
   *                          non-null
   * @param subjectIdResolver maps a user to its subject id; non-null; a {@code null} answer
   *                          withholds every requiring role
   * @param tenantResolver    maps a user to its tenant; non-null; a {@code null} answer
   *                          withholds every requiring role
   * @param currentAssurance  the assurance of the current session; non-null
   * @param permissionMapping the permissions of each role, to take the permissions of withheld
   *                          roles away; empty answers no permissions while a role is withheld;
   *                          non-null
   */
  public WithholdingAuthorizationService(AuthorizationService<U> delegate,
                                         RoleWithholdingService withholding,
                                         Function<U, SubjectId> subjectIdResolver,
                                         Function<U, TenantId> tenantResolver,
                                         Supplier<Optional<AuthenticationAssurance>> currentAssurance,
                                         Optional<RolePermissionMapping> permissionMapping) {
    this.delegate = Objects.requireNonNull(delegate, "delegate must not be null");
    this.withholding = Objects.requireNonNull(withholding, "withholding must not be null");
    this.subjectIdResolver = Objects.requireNonNull(subjectIdResolver,
        "subjectIdResolver must not be null");
    this.tenantResolver = Objects.requireNonNull(tenantResolver,
        "tenantResolver must not be null");
    this.currentAssurance = Objects.requireNonNull(currentAssurance,
        "currentAssurance must not be null");
    this.permissionMapping = Objects.requireNonNull(permissionMapping,
        "permissionMapping must not be null");
  }

  @Override
  public HasRoles rolesFor(U subject) {
    Objects.requireNonNull(subject, "subject must not be null");
    List<RoleName> remaining = remainingRoles(subject, assigned(subject));
    return () -> remaining;
  }

  @Override
  public HasPermissions permissionsFor(U subject) {
    Objects.requireNonNull(subject, "subject must not be null");
    List<PermissionName> granted = List.copyOf(delegate.permissionsFor(subject).permissionNames());
    List<RoleName> assigned = assigned(subject);
    List<RoleName> remaining = remainingRoles(subject, assigned);
    if (remaining.size() == assigned.size()) {
      return () -> granted;
    }
    if (permissionMapping.isEmpty()) {
      return List::of;
    }
    Set<PermissionName> allowed = allowedPermissions(Set.copyOf(remaining));
    List<PermissionName> kept = granted.stream().filter(allowed::contains).toList();
    return () -> kept;
  }

  /**
   * The roles withheld from {@code subject} in the current session.
   *
   * @param subject the user; non-null
   * @return the withheld roles among the user's assigned roles
   */
  public Set<RoleName> withheldRoles(U subject) {
    Objects.requireNonNull(subject, "subject must not be null");
    Set<RoleName> assigned = Set.copyOf(assigned(subject));
    Set<RoleName> withheld = new HashSet<>(withheldFrom(subject, assigned));
    withheld.retainAll(assigned);
    return Set.copyOf(withheld);
  }

  /**
   * The {@code subject} an adapter decides over, with the roles withheld in the session of
   * {@code assurance} taken out (SC014, CWE-863, CWE-308): the same decision {@link #rolesFor}
   * and {@link #permissionsFor} make for a user of the wrapped service, applied to the roles and
   * permissions the subject carries. When a role is withheld its permissions go as well - with
   * the permission mapping only those the remaining roles do not grant, without one all of them.
   *
   * <p>Fail closed: an assurance of another tenant or subject counts as none; a {@code null}
   * tenant or a failing evaluation withholds every role that could carry a requirement, or every
   * role. A subject without a role that carries a requirement is returned unchanged.
   *
   * @param subject   the subject as the adapter resolved it; non-null
   * @param tenant    the tenant of the subject; {@code null} withholds every requiring role
   * @param assurance the assurance of the subject's session; non-null, may be empty
   * @return the subject with the withheld roles and their permissions removed; {@code subject}
   *         itself when nothing is withheld
   * @since 00.87.00
   */
  public JCustosSubject restrict(JCustosSubject subject, TenantId tenant,
                                 Optional<AuthenticationAssurance> assurance) {
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(assurance, "assurance must not be null");
    return restrict(subject, tenant, () -> assurance);
  }

  /**
   * {@link #restrict(JCustosSubject, TenantId, Optional)} with the assurance the decorator's own
   * source answers - the {@code currentAssurance} of its constructor. For an adapter without a
   * lookup of its own, inside the scope that source reads.
   *
   * @param subject the subject as the adapter resolved it; non-null
   * @param tenant  the tenant of the subject; {@code null} withholds every requiring role
   * @return the subject with the withheld roles and their permissions removed
   * @since 00.87.00
   */
  public JCustosSubject restrict(JCustosSubject subject, TenantId tenant) {
    Objects.requireNonNull(subject, "subject must not be null");
    return restrict(subject, tenant, currentAssurance);
  }

  private JCustosSubject restrict(JCustosSubject subject, TenantId tenant,
                                  Supplier<Optional<AuthenticationAssurance>> source) {
    Set<RoleName> roles = subject.roles();
    Set<RoleName> withheld = withheldFrom(SubjectId.of(subject.subjectId()), tenant, roles,
        source);
    if (withheld.isEmpty() || roles.stream().noneMatch(withheld::contains)) {
      return subject;
    }
    Set<RoleName> remaining = new LinkedHashSet<>(roles);
    remaining.removeAll(withheld);
    Set<PermissionName> permissions;
    if (permissionMapping.isEmpty()) {
      permissions = Set.of();
    } else {
      Set<PermissionName> allowed = allowedPermissions(Set.copyOf(remaining));
      permissions = new LinkedHashSet<>(subject.permissions());
      permissions.retainAll(allowed);
    }
    return new JCustosSubject(subject.subjectId(), subject.displayName(), remaining, permissions);
  }

  private List<RoleName> assigned(U subject) {
    return List.copyOf(new LinkedHashSet<>(delegate.rolesFor(subject).roleNames()));
  }

  private List<RoleName> remainingRoles(U subject, List<RoleName> assigned) {
    if (assigned.isEmpty()) {
      return assigned;
    }
    Set<RoleName> withheld = withheldFrom(subject, Set.copyOf(assigned));
    return withheld.isEmpty()
        ? assigned
        : assigned.stream().filter(role -> !withheld.contains(role)).toList();
  }

  private Set<RoleName> withheldFrom(U subject, Set<RoleName> roles) {
    if (roles.isEmpty()) {
      return Set.of();
    }
    try {
      Set<RoleName> potential = withholding.withheldWithoutAccount(roles);
      if (potential.isEmpty()) {
        return Set.of();
      }
      return withheldFrom(subjectIdResolver.apply(subject), tenantResolver.apply(subject), roles,
          currentAssurance);
    } catch (RuntimeException evaluationFailure) {
      logger().warn("The withheld roles could not be decided ({}); every role of the subject is "
          + "withheld", evaluationFailure.getClass().getName());
      return roles;
    }
  }

  /**
   * The one decision of {@link #rolesFor}, {@link #permissionsFor} and {@link #restrict}: the
   * roles of {@code roles} withheld for {@code subjectId} in {@code tenant} with the assurance
   * {@code source} answers.
   */
  private Set<RoleName> withheldFrom(SubjectId subjectId, TenantId tenant, Set<RoleName> roles,
                                     Supplier<Optional<AuthenticationAssurance>> source) {
    if (roles.isEmpty()) {
      return Set.of();
    }
    try {
      Set<RoleName> potential = withholding.withheldWithoutAccount(roles);
      if (potential.isEmpty()) {
        return Set.of();
      }
      if (subjectId == null || tenant == null) {
        return potential;
      }
      Optional<AuthenticationAssurance> assurance = assuranceOf(tenant, subjectId, source);
      Set<RoleName> withheld = new HashSet<>(
          withholding.evaluate(tenant, subjectId, roles, assurance).withheldRoles());
      assurance.ifPresent(stored -> withheld.addAll(stored.withheldRoles()));
      return Set.copyOf(withheld);
    } catch (RuntimeException evaluationFailure) {
      logger().warn("The withheld roles could not be decided ({}); every role of the subject is "
          + "withheld", evaluationFailure.getClass().getName());
      return roles;
    }
  }

  /** The permissions of {@code roles} and the roles they imply; without the hierarchy on failure. */
  private Set<PermissionName> allowedPermissions(Set<RoleName> roles) {
    RolePermissionMapping mapping = permissionMapping.orElseThrow();
    try {
      RoleHierarchy hierarchy = withholding.hierarchy();
      if (hierarchy != null) {
        return RolePermissionResolver.permissionsForRoles(roles, mapping, hierarchy);
      }
    } catch (RuntimeException hierarchyFailure) {
      logger().warn("The role hierarchy failed ({}); only the direct permissions of the "
          + "remaining roles are kept", hierarchyFailure.getClass().getName());
    }
    return RolePermissionResolver.permissionsForRoles(roles, mapping);
  }

  /** The current assurance, if it is the subject's; empty otherwise (fail closed). */
  private Optional<AuthenticationAssurance> assuranceOf(
      TenantId tenant, SubjectId subjectId, Supplier<Optional<AuthenticationAssurance>> source) {
    try {
      Optional<AuthenticationAssurance> assurance = source.get();
      if (assurance == null || assurance.isEmpty()
          || !assurance.get().belongsTo(tenant, subjectId)) {
        return Optional.empty();
      }
      return assurance;
    } catch (RuntimeException lookupFailure) {
      logger().warn("The session's assurance could not be established ({}); the roles with a "
          + "security-key requirement are withheld", lookupFailure.getClass().getName());
      return Optional.empty();
    }
  }
}
