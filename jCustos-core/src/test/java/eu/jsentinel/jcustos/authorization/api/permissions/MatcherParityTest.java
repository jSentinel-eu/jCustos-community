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
package eu.jsentinel.jcustos.authorization.api.permissions;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresAnyPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcer;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.PermissionGuard;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.operations.OperationVisibilityService;
import eu.jsentinel.jcustos.authorization.api.operations.SecuredOperationDescriptor;
import eu.jsentinel.jcustos.authorization.api.operations.SecuredOperationRegistry;
import eu.jsentinel.jcustos.authorization.api.roles.RequiresRoleEvaluator;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.Annotation;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.authorization.api.permissions.SubjectPermissionEvaluator.requiresPermission;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL023 and SL025 add {@link PermissionGuard}, {@link SubjectPredicates} and the
 * {@link JCustosPolicies} factories built on them to the parity.
 *
 * <p>ER35 acceptance: the annotation evaluators, the enforcer, the
 * {@link PermissionBasedAccessEvaluator} and the
 * {@link OperationVisibilityService} reach the same result for the same
 * subject and requirement - for wildcard permissions and for an inherited
 * role alike.
 */
@DisplayName("Matcher parity across evaluators, enforcer and visibility (ER35)")
class MatcherParityTest {

  private static final RoleName ADMIN = new RoleName("ROLE_ADMIN");
  private static final RoleName EDITOR = new RoleName("ROLE_EDITOR");

  private final HeapSubjectStore store = new HeapSubjectStore();

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new SubjectAuthentication());
    JCustosServiceResolver.setAuthorizationService(
        new SubjectPermissionEvaluator.SubjectAuthorizationService());
    SubjectStores.setSubjectStore(store);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  // ── permissions ────────────────────────────────────────────────

  private void assertPermissionParity(boolean expected, Set<PermissionName> granted,
                                             String required) {
    JCustosSubject subject = new JCustosSubject("u-1", "User", Set.of(), granted);

    boolean annotation = new RequiresPermissionEvaluator().evaluate(
        contextFor(subject), requiresPermission(required))
        instanceof AuthorizationDecision.Granted;
    boolean anyAnnotation = new RequiresAnyPermissionEvaluator().evaluate(
        contextFor(subject), requiresAnyPermission(required))
        instanceof AuthorizationDecision.Granted;
    boolean base = new SubjectPermissionEvaluator(subject).evaluate(
        contextFor(subject), requiresPermission(required))
        instanceof AccessDecision.Granted;
    boolean visible = !new OperationVisibilityService(registryOf(
        Set.of(), Set.of(new PermissionName(required))))
        .visibleFor(subject).isEmpty();
    boolean enforcer = enforcerAdmits(subject,
        () -> JCustosEnforcer.requirePermission(required));
    // SL023: the programmatic guard; SL025: the policy predicate and the policy factory
    boolean guard = PermissionGuard.hasPermission(subject, new PermissionName(required));
    boolean predicate = SubjectPredicates.hasPermission(required).test(policyContextFor(subject));
    boolean policy = JCustosPolicies.anyRoleOrPermission("parity", Set.of(), Set.of(required))
        .evaluate(policyContextFor(subject)) instanceof PolicyDecision.Allowed;

    String label = granted + " -> " + required;
    assertEquals(expected, annotation, "@RequiresPermission " + label);
    assertEquals(expected, anyAnnotation, "@RequiresAnyPermission " + label);
    assertEquals(expected, base, "PermissionBasedAccessEvaluator " + label);
    assertEquals(expected, visible, "OperationVisibilityService " + label);
    assertEquals(expected, enforcer, "JCustosEnforcer " + label);
    assertEquals(expected, guard, "PermissionGuard.hasPermission " + label);
    assertEquals(expected, predicate, "SubjectPredicates.hasPermission " + label);
    assertEquals(expected, policy, "JCustosPolicies.anyRoleOrPermission " + label);
  }

  @Test
  @DisplayName("granted {doc:*}, required doc:read: all admit")
  void wildcardAdmittedEverywhere() {
    assertPermissionParity(true, Set.of(new PermissionName("doc:*")), "doc:read");
  }

  @Test
  @DisplayName("granted {doc:*}, required docs:read: all refuse")
  void wildcardDoesNotCoverSiblingResource() {
    assertPermissionParity(false, Set.of(new PermissionName("doc:*")), "docs:read");
  }

  @Test
  @DisplayName("granted {doc:read}, required doc:read: all admit")
  void exactPermissionAdmittedEverywhere() {
    assertPermissionParity(true, Set.of(new PermissionName("doc:read")), "doc:read");
  }

  @Test
  @DisplayName("empty subject, required doc:read: all refuse")
  void emptySubjectRefusedEverywhere() {
    assertPermissionParity(false, Set.of(), "doc:read");
  }

  // ── roles ──────────────────────────────────────────────────────

  private void assertRoleParity(boolean expected, Set<RoleName> held, RoleName required) {
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(ADMIN).inheritsFrom(EDITOR)
        .build());
    JCustosSubject subject = new JCustosSubject("u-1", "User", held, Set.of());

    boolean annotation = new RequiresRoleEvaluator().evaluate(
        contextFor(subject), requiresRole(required.value()))
        instanceof AuthorizationDecision.Granted;
    boolean visible = !new OperationVisibilityService(registryOf(
        Set.of(required), Set.of()))
        .visibleFor(subject).isEmpty();
    boolean enforcer = enforcerAdmits(subject,
        () -> JCustosEnforcer.requireRole(required.value()));
    // SL023: the programmatic guard; SL025: the policy predicates and the policy factories
    boolean guard = PermissionGuard.hasRole(subject, required);
    boolean predicate = SubjectPredicates.hasRole(required.value())
        .test(policyContextFor(subject));
    boolean anyPredicate = SubjectPredicates.hasAnyRole(required.value())
        .test(policyContextFor(subject));
    boolean policy = JCustosPolicies.anyRoleOrPermission("parity", Set.of(required.value()),
        Set.of()).evaluate(policyContextFor(subject)) instanceof PolicyDecision.Allowed;
    boolean ownerOrAdmin = JCustosPolicies.ownerOrAdmin("document", "ownerId", required.value())
        .evaluate(policyContextFor(subject)) instanceof PolicyDecision.Allowed;

    String label = held + " -> " + required;
    assertEquals(expected, annotation, "@RequiresRole " + label);
    assertEquals(expected, visible, "OperationVisibilityService " + label);
    assertEquals(expected, enforcer, "JCustosEnforcer " + label);
    assertEquals(expected, guard, "PermissionGuard.hasRole " + label);
    assertEquals(expected, predicate, "SubjectPredicates.hasRole " + label);
    assertEquals(expected, anyPredicate, "SubjectPredicates.hasAnyRole " + label);
    assertEquals(expected, policy, "JCustosPolicies.anyRoleOrPermission " + label);
    assertEquals(expected, ownerOrAdmin, "JCustosPolicies.ownerOrAdmin " + label);
  }

  @Test
  @DisplayName("StaticRoleHierarchy ADMIN -> EDITOR, held ADMIN, required EDITOR: all admit")
  void inheritedRoleAdmittedEverywhere() {
    assertRoleParity(true, Set.of(ADMIN), EDITOR);
  }

  @Test
  @DisplayName("StaticRoleHierarchy ADMIN -> EDITOR, held EDITOR, required ADMIN: all refuse")
  void hierarchyIsTopDownEverywhere() {
    assertRoleParity(false, Set.of(EDITOR), ADMIN);
  }

  @Test
  @DisplayName("empty subject, required EDITOR: all refuse")
  void emptySubjectRefusedForRoles() {
    assertRoleParity(false, Set.of(), EDITOR);
  }

  // ── helpers ────────────────────────────────────────────────────

  /** A policy context of {@code subject} without a resource. */
  private static PolicyContext policyContextFor(JCustosSubject subject) {
    return new PolicyContext(contextFor(subject), "parity");
  }

  private static AccessContext contextFor(JCustosSubject subject) {
    return new AccessContext(Optional.of(subject), "rest-endpoint", "/docs", "read", Map.of());
  }

  private static SecuredOperationRegistry registryOf(Set<RoleName> roles,
                                                     Set<PermissionName> permissions) {
    SecuredOperationRegistry registry = new SecuredOperationRegistry();
    registry.register(new SecuredOperationDescriptor(
        "op", "Op", "", "rest-endpoint", "/docs", "read", roles, permissions, Map.of()));
    return registry;
  }

  private boolean enforcerAdmits(JCustosSubject subject, Runnable check) {
    store.setCurrentSubject(subject, JCustosSubject.class);
    try {
      check.run();
      return true;
    } catch (AccessDeniedException denied) {
      return false;
    } finally {
      store.deleteCurrentSubject(JCustosSubject.class);
    }
  }

  private static RequiresAnyPermission requiresAnyPermission(String... values) {
    return new RequiresAnyPermission() {
      @Override
      public Class<? extends Annotation> annotationType() {
        return RequiresAnyPermission.class;
      }

      @Override
      public String[] value() {
        return values;
      }
    };
  }

  private static RequiresRole requiresRole(String... values) {
    return new RequiresRole() {
      @Override
      public Class<? extends Annotation> annotationType() {
        return RequiresRole.class;
      }

      @Override
      public String[] value() {
        return values;
      }
    };
  }

  /** Authentication service that only names the subject type. */
  private static final class SubjectAuthentication
      implements AuthenticationService<String, JCustosSubject> {

    @Override
    public boolean checkCredentials(String credentials) {
      return false;
    }

    @Override
    public JCustosSubject loadSubject(String credentials) {
      return null;
    }

    @Override
    public Class<JCustosSubject> subjectType() {
      return JCustosSubject.class;
    }
  }

  /** In-memory subject store holding one subject per type. */
  private static final class HeapSubjectStore implements SubjectStore {

    private final Map<Class<?>, Object> subjects = new HashMap<>();

    @Override
    public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(subjects.get(subjectType)));
    }

    @Override
    public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      subjects.put(subjectType, subject);
    }

    @Override
    public <T> void deleteCurrentSubject(Class<T> subjectType) {
      subjects.remove(subjectType);
    }
  }
}
