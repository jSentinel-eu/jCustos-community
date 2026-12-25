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

import eu.jsentinel.jcustos.audit.SecurityKeyRequirementAdded;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionMapping;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.StaticRolePermissionMapping;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StoreBackedRoleAuthorizationService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersionCheck;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer.EnforcementOutcome;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ADMIN;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ALICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ALICE_ROLES;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.EDITOR;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.FINANCE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.KIOSK;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.OFFICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.SESSION;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.T0;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.TENANT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5c (00.86.00) acceptance, end to end over the real stores and services: a role grant ends the
 * sessions; the role is withheld until enrolment; and the decorator takes withheld roles and
 * their permissions out of the authorisation answer (Architecture-WebAuthn 5.1, 5.5). No mocks.
 */
@DisplayName("WithholdingAuthorizationService - the role is withheld until enrolment (S5c)")
class WithholdingAuthorizationServiceTest {

  private static final PermissionName OFFICE_READ = new PermissionName("office:read");
  private static final PermissionName EDIT = new PermissionName("articles:edit");
  private static final RolePermissionMapping MAPPING = StaticRolePermissionMapping.builder()
      .put("office", "office:read").put("editor", "articles:edit").build();

  /** The store-backed role service with permissions derived from the roles. */
  private static AuthorizationService<SubjectId> rolesAndPermissions(RequirementFixture f) {
    StoreBackedRoleAuthorizationService<SubjectId> roles =
        new StoreBackedRoleAuthorizationService<>(f.roles, id -> id);
    return new AuthorizationService<>() {
      @Override
      public HasRoles rolesFor(SubjectId subject) {
        return roles.rolesFor(subject);
      }

      @Override
      public HasPermissions permissionsFor(SubjectId subject) {
        Set<PermissionName> permissions = RolePermissionResolver.permissionsForRoles(
            new HashSet<>(roles.rolesFor(subject).roleNames()), MAPPING);
        List<PermissionName> list = List.copyOf(permissions);
        return () -> list;
      }
    };
  }

  private static WithholdingAuthorizationService<SubjectId> decorator(
      RequirementFixture f, Supplier<Optional<AuthenticationAssurance>> current,
      Optional<RolePermissionMapping> mapping) {
    return new WithholdingAuthorizationService<>(rolesAndPermissions(f), f.withholding, id -> id,
        id -> TenantId.DEFAULT, current, mapping);
  }

  private static Set<RoleName> rolesOf(AuthorizationService<SubjectId> service) {
    return Set.copyOf(service.rolesFor(ALICE).roleNames());
  }

  private static Set<PermissionName> permissionsOf(AuthorizationService<SubjectId> service) {
    return Set.copyOf(service.permissionsFor(ALICE).permissionNames());
  }

  @Test
  @DisplayName("acceptance: grant ends the session; role withheld until enrolment; then granted")
  void grantEndsSessionsAndRoleIsWithheldUntilEnrolment() {
    RequirementFixture f = new RequirementFixture();
    InMemorySessionStore sessions = new InMemorySessionStore();
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(sessions, TENANT, f.clock, f.versions);
    JCustosVersionEnforcer enforcer =
        new JCustosVersionEnforcer(new JCustosVersionCheck(f.versions), f.audit, f.clock);
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, f::assurance, Optional.of(MAPPING));

    // alice works as an editor in a password session
    f.roles.assignRole(ALICE_ROLES, EDITOR);
    registry.register(ALICE, "http-alice-1");
    SessionRecord first = sessions.findById(new SessionId("http-alice-1")).orElseThrow();

    // an administrator grants OFFICE, which requires two hardware keys
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    assertInstanceOf(EnforcementOutcome.SessionStale.class, enforcer.enforce(ALICE, TENANT,
        first.securityVersionAtLogin(), "http-alice-1", "/office"),
        "the role grant ends the running session");
    assertEquals(1, f.audited(SecurityKeyRequirementAdded.class).size());

    // alice signs in again with her password: OFFICE is withheld, EDITOR stays
    registry.register(ALICE, "http-alice-2");
    SessionRecord second = sessions.findById(new SessionId("http-alice-2")).orElseThrow();
    assertSame(EnforcementOutcome.CONTINUE, enforcer.enforce(ALICE, TENANT,
        second.securityVersionAtLogin(), "http-alice-2", "/office"));
    f.signInWithPassword();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();
    assertEquals(Set.of(EDITOR), rolesOf(authz));
    assertEquals(Set.of(EDIT), permissionsOf(authz), "the permissions of OFFICE are withheld too");
    assertEquals(SecurityKeyRequirementUnmet.Reason.ENROLMENT_PENDING,
        f.audited(SecurityKeyRequirementUnmet.class).getFirst().reason());

    // one key is not enough, even with a key proof
    f.registerHardwareKey();
    f.proveHardwareKey();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();
    assertEquals(Set.of(EDITOR), rolesOf(authz));

    // the second key completes the enrolment; the step-up proof releases OFFICE
    f.registerHardwareKey();
    f.proveHardwareKey();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();
    assertEquals(Set.of(OFFICE, EDITOR), rolesOf(authz));
    assertEquals(Set.of(OFFICE_READ, EDIT), permissionsOf(authz));
  }

  @Test
  @DisplayName("a role granted after a password sign-in is withheld before the version check ends the session")
  void lateGrantIsWithheldAtOnce() {
    RequirementFixture f = new RequirementFixture();
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, f::assurance, Optional.of(MAPPING));
    f.roles.assignRole(ALICE_ROLES, EDITOR);
    f.signInWithPassword();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();
    assertEquals(Set.of(), f.assurance().orElseThrow().withheldRoles());

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    assertEquals(Set.of(EDITOR), rolesOf(authz), "no key proof in this session");
  }

  @Test
  @DisplayName("no assurance, a foreign assurance or a failing source withhold every required role")
  void failsClosed() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, EDITOR));
    f.registerHardwareKey();
    f.registerHardwareKey();
    AuthenticationAssurance mallorys = AuthenticationAssurance.first(SESSION, TENANT,
        SubjectId.of("mallory"), AuthenticationProof.password(T0), T0)
        .withProof(AuthenticationProof.deviceBoundKey(T0, true), T0);
    AuthenticationAssurance otherTenant = AuthenticationAssurance.first(SESSION,
        TenantId.of("acme"), ALICE, AuthenticationProof.password(T0), T0)
        .withProof(AuthenticationProof.deviceBoundKey(T0, true), T0);

    assertEquals(Set.of(EDITOR), rolesOf(decorator(f, Optional::empty, Optional.of(MAPPING))));
    assertEquals(Set.of(EDITOR), rolesOf(decorator(f, () -> Optional.of(mallorys),
        Optional.of(MAPPING))));
    assertEquals(Set.of(EDITOR), rolesOf(decorator(f, () -> Optional.of(otherTenant),
        Optional.of(MAPPING))));
    assertEquals(Set.of(EDITOR), rolesOf(decorator(f, () -> null, Optional.of(MAPPING))));
    assertEquals(Set.of(EDITOR), rolesOf(decorator(f, () -> {
      throw new IllegalStateException("no session");
    }, Optional.of(MAPPING))));
    WithholdingAuthorizationService<SubjectId> nullTenant = new WithholdingAuthorizationService<>(
        rolesAndPermissions(f), f.withholding, id -> id, id -> null, f::assurance,
        Optional.of(MAPPING));
    assertEquals(Set.of(EDITOR), rolesOf(nullTenant));
    WithholdingAuthorizationService<SubjectId> nullSubject =
        new WithholdingAuthorizationService<>(rolesAndPermissions(f), f.withholding, id -> null,
            id -> TENANT, f::assurance, Optional.of(MAPPING));
    assertEquals(Set.of(EDITOR), rolesOf(nullSubject));
  }

  @Test
  @DisplayName("the stored withheldRoles count even when the session proofs would meet the rule")
  void storedWithheldRolesCount() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, EDITOR));
    f.signInWithPassword();
    f.proveHardwareKey();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();

    assertEquals(Set.of(OFFICE), f.assurance().orElseThrow().withheldRoles(),
        "the account has no keys: pending");
    assertEquals(Set.of(EDITOR), rolesOf(decorator(f, f::assurance, Optional.of(MAPPING))));
  }

  @Test
  @DisplayName("without a permission mapping no permission is answered while a role is withheld")
  void noMappingNoPermissions() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, EDITOR));
    f.signInWithPassword();
    WithholdingAuthorizationService<SubjectId> withheld =
        decorator(f, f::assurance, Optional.empty());

    assertEquals(Set.of(), permissionsOf(withheld));

    f.roles.setRoles(ALICE_ROLES, Set.of(EDITOR));
    assertEquals(Set.of(EDIT), permissionsOf(withheld), "nothing withheld: unchanged");
  }

  @Test
  @DisplayName("unmergeable roles are all withheld; a subject without required roles is unchanged")
  void conflictAndUnaffectedSubjects() {
    RequirementFixture f = new RequirementFixture();
    f.signInWithPassword();
    WithholdingAuthorizationService<SubjectId> authz =
        new WithholdingAuthorizationService<>(rolesAndPermissions(f), f.withholding, id -> id,
            f::assurance);

    f.roles.setRoles(ALICE_ROLES, Set.of(EDITOR, KIOSK));
    assertEquals(Set.of(EDITOR, KIOSK), rolesOf(authz));
    assertEquals(Set.of(EDIT), permissionsOf(authz));
    assertEquals(Set.of(), authz.withheldRoles(ALICE));

    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, KIOSK, EDITOR));
    assertEquals(Set.of(), rolesOf(authz));
    assertEquals(Set.of(OFFICE, KIOSK, EDITOR), authz.withheldRoles(ALICE));

    f.roles.clearRoles(ALICE_ROLES);
    assertEquals(Set.of(), rolesOf(authz));
  }

  @Test
  @DisplayName("SC014: restrict takes a withheld role and its permissions out of a subject built elsewhere")
  void restrictSubjectBuiltElsewhere() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(EDITOR));
    f.registerHardwareKey();
    f.registerHardwareKey();
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, Optional::empty, Optional.of(MAPPING));
    // the roles come from a token claim, not from the wrapped service
    JCustosSubject claimed = new JCustosSubject(ALICE.value(), "Alice", Set.of(OFFICE, EDITOR),
        Set.of(OFFICE_READ, EDIT));

    JCustosSubject passwordOnly = authz.restrict(claimed, TENANT, Optional.empty());
    assertEquals(Set.of(EDITOR), passwordOnly.roles());
    assertEquals(Set.of(EDIT), passwordOnly.permissions(), "office:read goes with office");
    assertEquals(Set.of(EDITOR), authz.restrict(claimed, TENANT).roles(),
        "the decorator's own source answers no proof");
    assertEquals(Set.of(EDITOR), authz.restrict(claimed, null, Optional.empty()).roles(),
        "no tenant: fail closed");
    assertEquals(Set.of(), decorator(f, Optional::empty, Optional.empty())
        .restrict(claimed, TENANT, Optional.empty()).permissions(),
        "without a mapping no permission while a role is withheld");

    f.signInWithPassword();
    f.proveHardwareKey();
    assertSame(claimed, authz.restrict(claimed, TENANT, f.assurance()),
        "with the key proof nothing is withheld");
    assertSame(claimed, decorator(f, f::assurance, Optional.of(MAPPING)).restrict(claimed, TENANT));
    AuthenticationAssurance mallorys = AuthenticationAssurance.first(SESSION, TENANT,
        SubjectId.of("mallory"), AuthenticationProof.password(T0), T0)
        .withProof(AuthenticationProof.deviceBoundKey(T0, true), T0);
    assertEquals(Set.of(EDITOR), authz.restrict(claimed, TENANT, Optional.of(mallorys)).roles(),
        "another subject's proof does not count");

    JCustosSubject unaffected = new JCustosSubject(ALICE.value(), "Alice", Set.of(EDITOR),
        Set.of(EDIT));
    assertSame(unaffected, authz.restrict(unaffected, TENANT, Optional.empty()));
  }

  @Test
  @DisplayName("the assurance source is asked at each lookup")
  void currentAssuranceIsLive() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE));
    f.registerHardwareKey();
    f.registerHardwareKey();
    AtomicReference<Optional<AuthenticationAssurance>> current =
        new AtomicReference<>(Optional.empty());
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, current::get, Optional.of(MAPPING));

    assertEquals(Set.of(), rolesOf(authz));
    f.signInWithPassword();
    f.proveHardwareKey();
    f.withholding.apply(SESSION, TENANT, ALICE, Set.of(OFFICE)).getOrThrow();
    current.set(f.assurance());
    assertEquals(Set.of(OFFICE), rolesOf(authz));
  }

  @Test
  @DisplayName("a key proof without apply does not release a role the account does not meet")
  void keyProofWithoutApplyOnUnderProvisionedAccount() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, EDITOR));
    f.registerHardwareKey();
    f.signInWithPassword();
    f.proveHardwareKey();
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, f::assurance, Optional.of(MAPPING));

    assertEquals(Set.of(), f.assurance().orElseThrow().withheldRoles(),
        "precondition: apply has not run, nothing is stored");
    assertEquals(Set.of(EDITOR), rolesOf(authz), "one key of two: OFFICE stays withheld");
    assertEquals(Set.of(EDIT), permissionsOf(authz));
    assertEquals(Set.of(OFFICE), authz.withheldRoles(ALICE));
  }

  @Test
  @DisplayName("a role granted to a session with an earlier key proof is withheld at once")
  void lateGrantWithExistingKeyProof() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(EDITOR, FINANCE));
    f.registerHardwareKey();
    f.signInWithPassword();
    f.proveHardwareKey();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, f::assurance, Optional.of(MAPPING));
    assertEquals(Set.of(EDITOR, FINANCE), rolesOf(authz), "precondition: FINANCE is met");

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    assertEquals(Set.of(), f.assurance().orElseThrow().withheldRoles(),
        "the stored set predates the grant");
    assertEquals(Set.of(EDITOR), rolesOf(authz),
        "OFFICE needs two attested keys; the merged rule withholds FINANCE with it");
  }

  @Test
  @DisplayName("a key removed after apply withholds the role again without a new apply")
  void keyRemovalAfterApply() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, EDITOR));
    f.registerHardwareKey();
    var second = f.registerHardwareKey();
    f.signInWithPassword();
    f.proveHardwareKey();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, f::assurance, Optional.of(MAPPING));
    assertEquals(Set.of(OFFICE, EDITOR), rolesOf(authz));

    f.removeKey(second);

    assertEquals(Set.of(EDITOR), rolesOf(authz));
  }

  @Test
  @DisplayName("a role that implies a requiring role is withheld with it (role hierarchy)")
  void impliedRequirementIsWithheld() {
    RequirementFixture f = new RequirementFixture(RequirementFixture.ADMIN_IMPLIES_OFFICE);
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, f::assurance, Optional.of(MAPPING));

    f.roles.setRoles(ALICE_ROLES, Set.of(ADMIN, EDITOR));
    f.signInWithPassword();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();

    assertEquals(Set.of(EDITOR), rolesOf(authz), "admin reaches office, which needs two keys");
    assertEquals(Set.of(ADMIN), authz.withheldRoles(ALICE));
    assertEquals(Set.of(EDIT), permissionsOf(authz));
    assertEquals(Set.of(ADMIN, OFFICE), f.assurance().orElseThrow().withheldRoles());
    assertEquals("office", f.audited(SecurityKeyRequirementAdded.class).getFirst().role(),
        "the grant of admin started the enrolment period of office");

    f.registerHardwareKey();
    f.registerHardwareKey();
    f.proveHardwareKey();
    f.withholding.apply(SESSION, TENANT, ALICE, f.roles.findRoles(ALICE_ROLES)).getOrThrow();
    assertEquals(Set.of(ADMIN, EDITOR), rolesOf(authz));
    assertEquals(Set.of(EDIT), permissionsOf(authz),
        "nothing withheld: the wrapped service's answer, unchanged");
  }

  @Test
  @DisplayName("an unreadable role hierarchy withholds every role of a subject")
  void failingHierarchyWithholdsEverything() {
    RequirementFixture f = new RequirementFixture(held -> {
      throw new IllegalStateException("hierarchy down");
    });
    f.plainRoles.setRoles(ALICE_ROLES, Set.of(EDITOR));
    f.signInWithPassword();

    assertEquals(Set.of(), rolesOf(decorator(f, f::assurance, Optional.of(MAPPING))));
  }

  @Test
  @DisplayName("null arguments are refused")
  void nullArguments() {
    RequirementFixture f = new RequirementFixture();
    assertThrows(NullPointerException.class, () -> new WithholdingAuthorizationService<SubjectId>(
        null, f.withholding, id -> id, Optional::empty));
    assertThrows(NullPointerException.class, () -> new WithholdingAuthorizationService<SubjectId>(
        rolesAndPermissions(f), null, id -> id, Optional::empty));
    assertThrows(NullPointerException.class, () -> new WithholdingAuthorizationService<SubjectId>(
        rolesAndPermissions(f), f.withholding, id -> id, id -> TENANT, Optional::empty, null));
    WithholdingAuthorizationService<SubjectId> authz =
        decorator(f, Optional::empty, Optional.empty());
    assertThrows(NullPointerException.class, () -> authz.rolesFor(null));
    assertThrows(NullPointerException.class, () -> authz.permissionsFor(null));
    assertTrue(authz.withheldRoles(ALICE).isEmpty());
  }
}
