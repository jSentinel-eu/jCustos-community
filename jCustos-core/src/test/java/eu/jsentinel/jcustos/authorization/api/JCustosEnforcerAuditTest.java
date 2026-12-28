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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.HeapSubjectStore;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.TestAuthn;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.TestAuthz;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.TestUser;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB13 (CWE-778): the method-level enforcement path - {@link JCustosEnforcer} and
 * {@link PermissionGuard} - publishes its decisions to the audit service. Up to 00.84.20 a
 * denial on this path was only an {@link AccessDeniedException}; the registered audit
 * service received nothing. Everything here is real: a hand-written collecting audit
 * service, the core {@link RingBufferAuditSink} behind a {@link CompositeAuditService}, an
 * {@link InMemoryPolicyRegistry}; no mocking framework.
 */
@DisplayName("SB13 — method-level authorisation decisions are audited")
class JCustosEnforcerAuditTest {

  private static final String SECRET_IN_FAILURE = "sink-secret-4711";

  @RequiresRole("ADMIN")
  static class AdminOps {
    public void wipe() {
    }
  }

  static class Unannotated {
    public void open() {
    }
  }

  /** Two restrictions on one element: the scanner refuses to pick one (R031). */
  static class Ambiguous {
    @RequiresRole("ADMIN")
    @RequiresPermission("doc:delete")
    public void both() {
    }
  }

  /** An evaluator the enforcer cannot instantiate: it has no no-argument constructor. */
  public static final class UninstantiableEvaluator implements AuthorizationEvaluator<Broken> {
    public UninstantiableEvaluator(String unused) {
    }

    @Override
    public AuthorizationDecision evaluate(AccessContext context, Broken annotation) {
      return AuthorizationDecision.granted();
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @JCustosAnnotation(UninstantiableEvaluator.class)
  @interface Broken {
  }

  /** An evaluator that asks for a step-up (SC096). */
  public static final class StepUpEvaluator implements AuthorizationEvaluator<NeedsStepUp> {
    @Override
    public AuthorizationDecision evaluate(AccessContext context, NeedsStepUp annotation) {
      return AuthorizationDecision.stepUpRequired("fresh-proof", "TOTP");
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @JCustosAnnotation(StepUpEvaluator.class)
  @interface NeedsStepUp {
  }

  static class StepUpOps {
    @NeedsStepUp
    public void transfer() {
    }
  }

  static class BrokenOps {
    @Broken
    public void run() {
    }
  }

  private HeapSubjectStore store;
  private CollectingAuditService audit;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new TestAuthn());
    JCustosServiceResolver.setAuthorizationService(new TestAuthz());
    JCustosServiceResolver.<TestUser>setSubjectIdResolver(user -> SubjectId.of("id-" + user.name));
    store = new HeapSubjectStore();
    SubjectStores.setSubjectStore(store);

    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(Policy.named("ops")
        .allowIf(SubjectPredicates.hasRole("OPS"))
        .build());
    JCustosServiceResolver.setPolicyRegistry(registry);

    audit = new CollectingAuditService();
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  // ── enforce ──────────────────────────────────────────────────────

  @Test
  @DisplayName("enforce: a denial publishes exactly one AccessDenied (Forbidden:...), no AccessGranted")
  void enforceDenialIsAudited() throws Exception {
    bind("ulla", Set.of("USER"), Set.of());
    Method wipe = AdminOps.class.getMethod("wipe");

    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(wipe, AdminOps.class));

    AccessDenied denied = single(AccessDenied.class);
    assertEquals("id-ulla", denied.subjectId());
    assertEquals(AdminOps.class.getName() + "#wipe", denied.route());
    assertTrue(denied.reason().startsWith("Forbidden:"), denied.reason());
    assertTrue(audit.events.stream().noneMatch(AccessGranted.class::isInstance), audit.events.toString());
  }

  @Test
  @DisplayName("enforce: a grant publishes exactly one AccessGranted")
  void enforceGrantIsAudited() throws Exception {
    bind("ada", Set.of("ADMIN"), Set.of());
    Method wipe = AdminOps.class.getMethod("wipe");

    assertDoesNotThrow(() -> JCustosEnforcer.enforce(wipe, AdminOps.class));

    AccessGranted granted = single(AccessGranted.class);
    assertEquals("id-ada", granted.subjectId());
    assertEquals(AdminOps.class.getName() + "#wipe", granted.route());
  }

  @Test
  @DisplayName("enforce: without a subject the denial is audited as Unauthenticated:...")
  void enforceWithoutSubjectIsAudited() throws Exception {
    Method wipe = AdminOps.class.getMethod("wipe");

    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(wipe, AdminOps.class));

    AccessDenied denied = single(AccessDenied.class);
    assertNull(denied.subjectId());
    assertTrue(denied.reason().startsWith("Unauthenticated:"), denied.reason());
  }

  @Test
  @DisplayName("enforce: the deny-by-default refusal of a signed-in caller carries the REST key (SC096)")
  void denyByDefaultIsAudited() throws Exception {
    JCustosServiceResolver.setDenyByDefault(true);
    bind("ada", Set.of("ADMIN"), Set.of());
    Method open = Unannotated.class.getMethod("open");

    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(open, Unannotated.class));

    AccessDenied denied = single(AccessDenied.class);
    assertEquals("Forbidden:deny-by-default:no-security-annotation", denied.reason(),
        "until 00.86.00 DeniedByDefault:no-annotation, a key no other adapter wrote");
    assertEquals(Unannotated.class.getName() + "#open", denied.route());
    assertEquals("id-ada", denied.subjectId());
  }

  @Test
  @DisplayName("enforce: the deny-by-default refusal of an anonymous caller is Unauthenticated (SC096)")
  void denyByDefaultAnonymousIsAudited() throws Exception {
    JCustosServiceResolver.setDenyByDefault(true);
    Method open = Unannotated.class.getMethod("open");

    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(open, Unannotated.class));

    AccessDenied denied = single(AccessDenied.class);
    assertEquals("Unauthenticated:deny-by-default:no-security-annotation", denied.reason());
    assertNull(denied.subjectId());
  }

  @Test
  @DisplayName("enforce: a step-up decision publishes AccessDenied and StepUpChallenged, as REST and Vaadin do (SC096)")
  void stepUpIsAuditedWithChallenge() throws Exception {
    bind("ada", Set.of("ADMIN"), Set.of());
    Method transfer = StepUpOps.class.getMethod("transfer");

    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(transfer, StepUpOps.class));

    assertEquals(2, audit.events.size(), audit.events.toString());
    AccessDenied denied = assertInstanceOf(AccessDenied.class, audit.events.get(0));
    assertEquals("StepUpRequired:TOTP:fresh-proof", denied.reason());
    StepUpChallenged challenged = assertInstanceOf(StepUpChallenged.class, audit.events.get(1),
        "until 00.86.00 the method path published no StepUpChallenged");
    assertEquals("TOTP", challenged.method());
    assertEquals("id-ada", challenged.subjectId());
  }

  @Test
  @DisplayName("enforce: an unrestricted element without deny-by-default publishes nothing")
  void unrestrictedElementIsNotAudited() throws Exception {
    Method open = Unannotated.class.getMethod("open");
    assertDoesNotThrow(() -> JCustosEnforcer.enforce(open, Unannotated.class));
    assertTrue(audit.events.isEmpty(), audit.events.toString());
  }

  @Test
  @DisplayName("enforce: an ambiguous restriction refuses the call and is audited as Misconfigured:<class>")
  void ambiguousRestrictionIsAudited() throws Exception {
    bind("ada", Set.of("ADMIN"), Set.of("doc:delete"));
    Method both = Ambiguous.class.getMethod("both");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosEnforcer.enforce(both, Ambiguous.class));

    AccessDenied denied = single(AccessDenied.class);
    assertEquals(Ambiguous.class.getName() + "#both", denied.route());
    assertEquals(MethodSecurityAudit.REASON_MISCONFIGURED_PREFIX
        + IllegalStateException.class.getName(), denied.reason());
    assertEquals("id-ada", denied.subjectId());
    assertFalse(denied.reason().contains(refused.getMessage()), denied.reason());
    assertTrue(audit.events.stream().noneMatch(AccessGranted.class::isInstance), audit.events.toString());
  }

  @Test
  @DisplayName("enforce: an evaluator that cannot be instantiated refuses the call and is audited")
  void uninstantiableEvaluatorIsAudited() throws Exception {
    bind("ada", Set.of("ADMIN"), Set.of());
    Method run = BrokenOps.class.getMethod("run");

    assertThrows(IllegalStateException.class, () -> JCustosEnforcer.enforce(run, BrokenOps.class));

    AccessDenied denied = single(AccessDenied.class);
    assertEquals(BrokenOps.class.getName() + "#run", denied.route());
    assertEquals(MethodSecurityAudit.REASON_MISCONFIGURED_PREFIX
        + IllegalStateException.class.getName(), denied.reason());
  }

  @Test
  @DisplayName("A subject lookup without an authentication service refuses enforce, require* and requirePolicy - audited")
  void failingSubjectLookupIsAudited() throws Exception {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    Method wipe = AdminOps.class.getMethod("wipe");

    assertThrows(IllegalStateException.class, () -> JCustosEnforcer.enforce(wipe, AdminOps.class));
    AccessDenied fromEnforce = single(AccessDenied.class);
    assertEquals(AdminOps.class.getName() + "#wipe", fromEnforce.route());
    assertTrue(fromEnforce.reason().startsWith(MethodSecurityAudit.REASON_MISCONFIGURED_PREFIX),
        fromEnforce.reason());
    audit.events.clear();

    assertThrows(IllegalStateException.class, () -> JCustosEnforcer.requireRole("ADMIN"));
    AccessDenied fromRequire = single(AccessDenied.class);
    assertEquals("requireRole:ADMIN", fromRequire.route());
    assertTrue(fromRequire.reason().startsWith(MethodSecurityAudit.REASON_MISCONFIGURED_PREFIX),
        fromRequire.reason());
    assertNull(fromRequire.subjectId());
    audit.events.clear();

    assertThrows(IllegalStateException.class, () -> JCustosEnforcer.requirePolicy("ops"));
    AccessDenied fromPolicy = single(AccessDenied.class);
    assertEquals("policy:ops", fromPolicy.route());
    assertTrue(fromPolicy.reason().startsWith(MethodSecurityAudit.REASON_MISCONFIGURED_PREFIX),
        fromPolicy.reason());
  }

  // ── explicit require* ────────────────────────────────────────────

  @Test
  @DisplayName("require*: each refusal publishes one AccessDenied with the check as route")
  void explicitChecksAreAudited() {
    bind("ulla", Set.of("USER"), Set.of("doc:read"));

    assertDenied(() -> JCustosEnforcer.requireRole("ADMIN"),
        "requireRole:ADMIN", MethodSecurityAudit.REASON_MISSING_ROLE, "id-ulla");
    assertDenied(() -> JCustosEnforcer.requireAnyRole("ADMIN", "AUDITOR"),
        "requireAnyRole:ADMIN,AUDITOR", MethodSecurityAudit.REASON_MISSING_ROLE, "id-ulla");
    assertDenied(() -> JCustosEnforcer.requirePermission("doc:delete"),
        "requirePermission:doc:delete", MethodSecurityAudit.REASON_MISSING_PERMISSION, "id-ulla");
    assertDenied(() -> JCustosEnforcer.requireAllPermissions("doc:read", "doc:delete"),
        "requireAllPermissions:doc:read,doc:delete",
        MethodSecurityAudit.REASON_MISSING_PERMISSION, "id-ulla");
    assertDenied(() -> JCustosEnforcer.requireAnyPermission("doc:write", "doc:delete"),
        "requireAnyPermission:doc:write,doc:delete",
        MethodSecurityAudit.REASON_MISSING_PERMISSION, "id-ulla");
  }

  @Test
  @DisplayName("require*: without a subject the refusal is audited as Unauthenticated:no-subject")
  void explicitChecksWithoutSubjectAreAudited() {
    assertDenied(() -> JCustosEnforcer.requireRole("ADMIN"),
        "requireRole:ADMIN", MethodSecurityAudit.REASON_NO_SUBJECT, null);
    assertDenied(() -> JCustosEnforcer.requireAllPermissions("doc:read"),
        "requireAllPermissions:doc:read", MethodSecurityAudit.REASON_NO_SUBJECT, null);
    assertDenied(() -> JCustosEnforcer.requireAnyPermission("doc:read"),
        "requireAnyPermission:doc:read", MethodSecurityAudit.REASON_NO_SUBJECT, null);
  }

  @Test
  @DisplayName("require*: a passing check publishes nothing")
  void passingExplicitChecksAreNotAudited() {
    bind("ada", Set.of("ADMIN"), Set.of("doc:read"));
    assertDoesNotThrow(() -> JCustosEnforcer.requireRole("ADMIN"));
    assertDoesNotThrow(() -> JCustosEnforcer.requirePermission("doc:read"));
    assertDoesNotThrow(() -> JCustosEnforcer.requireAnyPermission("doc:read", "doc:write"));
    assertTrue(audit.events.isEmpty(), audit.events.toString());
  }

  // ── requirePolicy ────────────────────────────────────────────────

  @Test
  @DisplayName("requirePolicy: a denial publishes PolicyEvaluated(Denied) and AccessDenied(policy:<name>)")
  void policyDenialIsAudited() {
    bind("ulla", Set.of("USER"), Set.of());

    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.requirePolicy("ops"));

    PolicyEvaluated evaluated = single(PolicyEvaluated.class);
    assertEquals("Denied", evaluated.decision());
    AccessDenied denied = single(AccessDenied.class);
    assertEquals("policy:ops", denied.route());
    assertEquals("id-ulla", denied.subjectId());
    assertTrue(denied.reason().startsWith("Forbidden:"), denied.reason());
    assertEquals(2, audit.events.size(), audit.events.toString());
  }

  @Test
  @DisplayName("requirePolicy: without a subject PolicyEvaluated carries no-subject, AccessDenied Unauthenticated:no-subject")
  void policyWithoutSubjectIsAudited() {
    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.requirePolicy("ops"));

    PolicyEvaluated evaluated = single(PolicyEvaluated.class);
    assertEquals(RequiresPolicyEvaluator.REASON_NO_SUBJECT, evaluated.reason());
    AccessDenied denied = single(AccessDenied.class);
    assertEquals(MethodSecurityAudit.REASON_NO_SUBJECT, denied.reason());
    assertNull(denied.subjectId());
  }

  @Test
  @DisplayName("requirePolicy: a grant publishes PolicyEvaluated only")
  void policyGrantPublishesPolicyEvaluatedOnly() {
    bind("otto", Set.of("OPS"), Set.of());
    assertDoesNotThrow(() -> JCustosEnforcer.requirePolicy("ops"));
    assertEquals("Allowed", single(PolicyEvaluated.class).decision());
    assertEquals(1, audit.events.size(), audit.events.toString());
  }

  // ── PermissionGuard ──────────────────────────────────────────────

  @Test
  @DisplayName("PermissionGuard: a missing role or permission publishes one AccessDenied")
  void permissionGuardIsAudited() {
    JCustosSubject subject = new JCustosSubject("guard-id", "Guarded", Set.of(), Set.of());

    assertDenied(() -> PermissionGuard.requireRole(subject, new RoleName("ADMIN")),
        "PermissionGuard:role:ADMIN", MethodSecurityAudit.REASON_MISSING_ROLE, "guard-id");
    assertDenied(() -> PermissionGuard.requirePermission(subject, new PermissionName("doc:delete")),
        "PermissionGuard:doc:delete", MethodSecurityAudit.REASON_MISSING_PERMISSION, "guard-id");

    // a roles view without an id that is not the bound subject: no id - the bound subject was
    // not checked, so the event must not name it (RF03; PermissionGuardAuditAttributionTest)
    bind("ulla", Set.of("USER"), Set.of());
    assertDenied(() -> PermissionGuard.requireRole(() -> List.of(), new RoleName("ADMIN")),
        "PermissionGuard:role:ADMIN", MethodSecurityAudit.REASON_MISSING_ROLE, null);
    // a null subject: no-subject and therefore no id, even though a subject is bound
    assertDenied(() -> PermissionGuard.requireRole(null, new RoleName("ADMIN")),
        "PermissionGuard:role:ADMIN", MethodSecurityAudit.REASON_NO_SUBJECT, null);
    assertDenied(() -> PermissionGuard.requirePermission(null, new PermissionName("doc:delete")),
        "PermissionGuard:doc:delete", MethodSecurityAudit.REASON_NO_SUBJECT, null);

    assertDoesNotThrow(() -> PermissionGuard.requireRole(
        new JCustosSubject("a", "A", Set.of(new RoleName("ADMIN")), Set.of()), new RoleName("ADMIN")));
    assertTrue(audit.events.isEmpty(), audit.events.toString());
  }

  @Test
  @DisplayName("PermissionGuard: works without any registered service; the audit falls back to no-op")
  void permissionGuardWithoutServices() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    assertThrows(AccessDeniedException.class, () -> PermissionGuard.requireRole(
        new JCustosSubject("x", "X", Set.of(), Set.of()), new RoleName("ADMIN")));
    assertThrows(AccessDeniedException.class, () -> PermissionGuard.requirePermission(
        () -> List.of(), new PermissionName("doc:delete")));
  }

  // ── robustness ───────────────────────────────────────────────────

  @Test
  @DisplayName("A failing audit service changes no decision and the log names only the exception class")
  void failingAuditServiceChangesNoDecision() throws Exception {
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        throw new IllegalStateException(SECRET_IN_FAILURE);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    });
    Method wipe = AdminOps.class.getMethod("wipe");

    String log = capturingStdErr(() -> {
      bind("ulla", Set.of("USER"), Set.of());
      assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(wipe, AdminOps.class));
      assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.requireRole("ADMIN"));
      assertThrows(AccessDeniedException.class,
          () -> PermissionGuard.requireRole(() -> List.of(), new RoleName("ADMIN")));
      bind("ada", Set.of("ADMIN"), Set.of());
      assertDoesNotThrow(() -> JCustosEnforcer.enforce(wipe, AdminOps.class));
    });

    assertTrue(log.contains("could not be published"), log);
    assertTrue(log.contains(IllegalStateException.class.getName()), log);
    assertFalse(log.contains(SECRET_IN_FAILURE), log);
    assertFalse(log.contains("id-ulla") || log.contains("id-ada"), log);
  }

  @Test
  @DisplayName("Ring buffer: after N refused calls N AccessDenied can be queried")
  void ringBufferHoldsEveryDenial() throws Exception {
    RingBufferAuditSink ring = new RingBufferAuditSink(64);
    CompositeAuditService service = new CompositeAuditService(ring);
    JCustosServiceResolver.setJCustosAuditService(service);
    bind("ulla", Set.of("USER"), Set.of());
    Method wipe = AdminOps.class.getMethod("wipe");

    int attempts = 12;
    for (int i = 0; i < attempts; i++) {
      assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(wipe, AdminOps.class));
    }

    List<AuditEvent> denials = service.query(AuditQuery.ofType(AccessDenied.class));
    assertEquals(attempts, denials.size());
    assertEquals(attempts, service.query(AuditQuery.forSubject("id-ulla")).size());
  }

  // ── helpers ──────────────────────────────────────────────────────

  private void bind(String name, Set<String> roles, Set<String> permissions) {
    store.setCurrentSubject(new TestUser(name, roles, permissions), TestUser.class);
  }

  private void assertDenied(Executable call, String route, String reason, String subjectId) {
    audit.events.clear();
    assertThrows(AccessDeniedException.class, call);
    assertEquals(1, audit.events.size(), "exactly one audit event expected: " + audit.events);
    AccessDenied denied = assertInstanceOf(AccessDenied.class, audit.events.getFirst());
    assertEquals(route, denied.route());
    assertEquals(reason, denied.reason());
    assertEquals(subjectId, denied.subjectId());
    audit.events.clear();
  }

  private <E extends AuditEvent> E single(Class<E> type) {
    List<E> matching = audit.events.stream().filter(type::isInstance).map(type::cast).toList();
    assertEquals(1, matching.size(), "exactly one " + type.getSimpleName() + ": " + audit.events);
    return matching.getFirst();
  }

  /** Runs {@code action} and returns what slf4j-simple wrote to {@code System.err} meanwhile. */
  private static String capturingStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  /** A real, minimal audit service that keeps what it receives. */
  private static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> events = new ArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }
}
