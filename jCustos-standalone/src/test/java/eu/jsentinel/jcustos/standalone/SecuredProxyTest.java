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
package eu.jsentinel.jcustos.standalone;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("SecuredProxy — dynamic-proxy enforcement")
class SecuredTest {

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    // V00.75.10 (H5): the resolver's static fields moved into JCustosContext;
    // install the stubs through the public setters instead of by reflection.
    JCustosServiceResolver.setAuthenticationService(new StubAuth());
    JCustosServiceResolver.setAuthorizationService(new StubAuthz());
    SubjectStores.reset();
    InMemoryStore.clear();
    SubjectStores.setSubjectStore(new InMemoryStore());
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    InMemoryStore.clear();
  }

  // ── wrap requires interface ────────────────────────────────────

  @Test
  @DisplayName("wrap() rejects a non-interface class")
  void wrapRejectsClass() {
    assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(String.class, "x"));
  }

  // ── Object methods bypass enforcement ─────────────────────────

  @Test
  @DisplayName("Object methods (equals/hashCode/toString) bypass enforcement entirely")
  void objectMethodsBypass() {
    Service delegate = new ServiceImpl();
    Service secured = SecuredProxy.wrap(Service.class, delegate);

    assertNotNull(secured.toString());
    assertEquals(secured.hashCode(), secured.hashCode());
    // No exception thrown — no subject bound, so if Object methods went
    // through enforcement they would throw AccessDeniedException.
  }

  // ── R007: Object methods resolve on proxy identity, not the delegate ──

  @Test
  @DisplayName("equals is reflexive and does NOT equal the wrapped delegate (R007)")
  void equalsIsProxyIdentity() {
    Service delegate = new ServiceImpl();
    Service secured = SecuredProxy.wrap(Service.class, delegate);
    Service other = SecuredProxy.wrap(Service.class, delegate);

    assertEquals(secured, secured, "proxy must equal itself");
    assertFalse(secured.equals(delegate),
        "proxy must NOT equal its wrapped delegate (identity, not delegation)");
    assertFalse(secured.equals(other),
        "two distinct proxies over the same delegate must not be equal");
    assertFalse(secured.equals(null), "proxy must not equal null");
  }

  @Test
  @DisplayName("hashCode is the proxy's identity hash, usable as a HashMap key (R007)")
  void usableAsHashMapKey() {
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());
    assertEquals(System.identityHashCode(secured), secured.hashCode());

    Map<Service, String> map = new HashMap<>();
    map.put(secured, "value");
    assertEquals("value", map.get(secured),
        "a proxy must round-trip as a HashMap key (identity hashCode + equals)");
  }

  @Test
  @DisplayName("toString is the proxy's own, never delegated to the impl (R007)")
  void toStringNotDelegated() {
    Service secured = SecuredProxy.wrap(Service.class, new NamedServiceImpl());

    String s = secured.toString();
    assertFalse(s.contains("IMPL_TOSTRING"),
        "the delegate's toString must not leak through the proxy");
    assertTrue(s.contains("SecuredProxy"),
        "the proxy must report its own toString; got: " + s);
    assertTrue(s.contains(Service.class.getName()),
        "the proxy toString should name the secured interface; got: " + s);
  }

  // ── Unannotated method passes through ─────────────────────────

  @Test
  @DisplayName("Unannotated method calls bypass enforcement and reach the delegate")
  void unannotatedPassesThrough() {
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());
    assertEquals("open", secured.openOperation(),
        "an unannotated method must run on the delegate without enforcement");
  }

  // ── Annotated method, no subject → Reroute / Unauthenticated ──

  @Test
  @DisplayName("Annotated method without a bound subject throws AccessDeniedException")
  void annotatedWithoutSubjectIsDenied() {
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());
    assertThrows(AccessDeniedException.class, secured::listItems,
        "@RequiresPermission must be enforced — anonymous call must throw");
  }

  // ── Annotated method, subject has permission → delegate runs ──

  @Test
  @DisplayName("@RequiresPermission allows a subject that holds the permission")
  void permissionGrantedReachesDelegate() {
    bindSubject("alice", Set.of(), Set.of(new PermissionName("test:list")));
    ServiceImpl impl = new ServiceImpl();
    Service secured = SecuredProxy.wrap(Service.class, impl);

    List<String> items = secured.listItems();

    assertEquals(List.of("a", "b"), items);
    assertEquals(1, impl.listCalls.get(),
        "the delegate must be called exactly once for a granted permission check");
  }

  // ── Annotated method, subject without permission → Forbidden → AccessDeniedException ──

  @Test
  @DisplayName("@RequiresPermission denies a subject without the permission (Forbidden branch)")
  void permissionForbidden() {
    bindSubject("alice", Set.of(), Set.of());
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());

    AccessDeniedException ex = assertThrows(AccessDeniedException.class,
        secured::listItems);
    assertTrue(ex.getMessage().contains("Missing required permission")
            || ex.getMessage().contains("Access denied"),
        "Forbidden branch must surface a meaningful message; got: " + ex.getMessage());
  }

  // ── @RequiresRole branch ──────────────────────────────────────

  @Test
  @DisplayName("@RequiresRole allows a subject that holds the role")
  void roleGranted() {
    bindSubject("admin", Set.of(new RoleName("ADMIN")), Set.of());
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());

    secured.adminAction();
  }

  @Test
  @DisplayName("@RequiresRole denies a subject without the role")
  void roleForbidden() {
    bindSubject("alice", Set.of(new RoleName("USER")), Set.of());
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());

    assertThrows(AccessDeniedException.class, secured::adminAction);
  }

  // ── Class-level annotation falls through to method-level scan ─

  @Test
  @DisplayName("Class-level annotation guards every method (even unannotated ones)")
  void classLevelAnnotation() {
    GuardedService secured = SecuredProxy.wrap(GuardedService.class, new GuardedServiceImpl());

    // Without a subject → denied
    assertThrows(AccessDeniedException.class, secured::ping);

    // With the right role → granted
    bindSubject("admin", Set.of(new RoleName("ADMIN")), Set.of());
    assertEquals("pong", secured.ping(),
        "class-level @RequiresRole must allow calls when the subject holds the role");
  }

  // ── Custom AccessEvaluator branch ─────────────────────────────

  @Test
  @DisplayName("Custom AccessEvaluator path returns Granted → delegate runs")
  void customAccessEvaluatorGrants() {
    SettableEvaluator.next = AccessDecision.granted();
    bindSubject("alice", Set.of(), Set.of());
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());

    secured.customCheck();
    assertEquals(1, SettableEvaluator.invocations,
        "the AccessEvaluator branch must run exactly once");
  }

  @Test
  @DisplayName("Custom AccessEvaluator path returns RerouteToError → AccessDeniedException")
  void customAccessEvaluatorRerouteToError() {
    SettableEvaluator.next = AccessDecision.rerouteToError(
        SecurityException.class, "nope");
    bindSubject("alice", Set.of(), Set.of());
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());

    AccessDeniedException ex = assertThrows(AccessDeniedException.class,
        secured::customCheck);
    assertEquals("nope", ex.getMessage());
  }

  @Test
  @DisplayName("Custom AccessEvaluator path returns Reroute → AccessDeniedException with target")
  void customAccessEvaluatorReroute() {
    SettableEvaluator.next = AccessDecision.reroute("home", false);
    bindSubject("alice", Set.of(), Set.of());
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());

    AccessDeniedException ex = assertThrows(AccessDeniedException.class,
        secured::customCheck);
    assertTrue(ex.getMessage().contains("home"),
        "Reroute decision must mention the target route in the exception message");
  }

  // ── AuthorizationEvaluator StepUp branch ──────────────────────

  @Test
  @DisplayName("AuthorizationEvaluator returns StepUpRequired → AccessDeniedException naming method + reason")
  void authorizationEvaluatorStepUpThrows() {
    bindSubject("alice", Set.of(), Set.of());
    Service secured = SecuredProxy.wrap(Service.class, new ServiceImpl());

    AccessDeniedException ex = assertThrows(AccessDeniedException.class,
        secured::sensitiveAction);
    assertEquals("Step-up required: method=MFA, reason=needs mfa", ex.getMessage(),
        "StepUpRequired must surface as AccessDeniedException whose message "
            + "names both the requested step-up method and the reason from the decision");
  }

  // ── Checked-exception propagation ─────────────────────────────

  @Test
  @DisplayName("Delegate exceptions propagate verbatim (no InvocationTargetException)")
  void delegateExceptionsPropagate() {
    bindSubject("alice", Set.of(), Set.of(new PermissionName("test:list")));
    Service secured = SecuredProxy.wrap(Service.class, new ThrowingService());

    IllegalStateException ex = assertThrows(IllegalStateException.class,
        secured::listItems);
    assertEquals("delegate-boom", ex.getMessage(),
        "the proxy must unwrap InvocationTargetException so callers see the original cause");
  }

  // ── requireAllowed(Class, methodName) ─────────────────────────

  @Test
  @DisplayName("requireAllowed throws for an unknown method name")
  void requireAllowedUnknownMethod() {
    assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.requireAllowed(Service.class, "doesNotExist"));
  }

  @Test
  @DisplayName("requireAllowed runs the matching evaluator and throws on deny")
  void requireAllowedDeny() {
    // No subject bound → @RequiresPermission on the interface method
    // → Unauthenticated → AccessDeniedException
    assertThrows(AccessDeniedException.class,
        () -> SecuredProxy.requireAllowed(Service.class, "listItems"));
  }

  @Test
  @DisplayName("requireAllowed is a no-op when neither method nor declaring class is annotated")
  void requireAllowedNoAnnotation() {
    // openOperation is unannotated — no enforcement, no exception
    SecuredProxy.requireAllowed(Service.class, "openOperation");
  }

  // ── ER41: overloaded names and the variant with parameter types ─

  @Test
  @DisplayName("ER41: requireAllowed(Class, name) refuses a name with overloads instead of picking one")
  void requireAllowedRefusesAmbiguousName() {
    IllegalArgumentException anonymous = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.requireAllowed(OverloadedOps.class, "m"));
    assertTrue(anonymous.getMessage().contains("Ambiguous method name 'm'"), anonymous.getMessage());
    assertTrue(anonymous.getMessage().contains(OverloadedOps.class.getName()), anonymous.getMessage());
    assertTrue(anonymous.getMessage().contains("2 overloads"), anonymous.getMessage());

    // The refusal must not depend on the subject: with the permission of the
    // guarded overload it is refused just the same, never silently allowed.
    bindSubject("alice", Set.of(), Set.of(new PermissionName(OVERLOAD_PERMISSION)));
    assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.requireAllowed(OverloadedOps.class, "m"));
  }

  @Test
  @DisplayName("ER41: requireAllowed(Class, name, types) enforces the guarded overload")
  void requireAllowedWithTypesEnforcesGuardedOverload() {
    assertThrows(AccessDeniedException.class,
        () -> SecuredProxy.requireAllowed(OverloadedOps.class, "m", String.class),
        "anonymous: the @RequiresPermission overload must be denied");

    bindSubject("alice", Set.of(), Set.of());
    assertThrows(AccessDeniedException.class,
        () -> SecuredProxy.requireAllowed(OverloadedOps.class, "m", String.class),
        "a subject without the permission must be denied");

    bindSubject("bob", Set.of(), Set.of(new PermissionName(OVERLOAD_PERMISSION)));
    SecuredProxy.requireAllowed(OverloadedOps.class, "m", String.class);
  }

  @Test
  @DisplayName("ER41: an empty parameter-type array selects the overload without parameters")
  void requireAllowedWithEmptyTypesSelectsNoArgOverload() {
    // m() is unannotated: no subject bound, no restriction, no exception.
    SecuredProxy.requireAllowed(OverloadedOps.class, "m", new Class<?>[0]);
  }

  @Test
  @DisplayName("ER41: an unknown signature is refused with the signature in the message")
  void requireAllowedWithTypesUnknownSignature() {
    IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.requireAllowed(OverloadedOps.class, "m", Integer.class));
    assertTrue(unknown.getMessage().contains(
            OverloadedOps.class.getName() + "#m(java.lang.Integer)"), unknown.getMessage());
    assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.requireAllowed(OverloadedOps.class, "doesNotExist", new Class<?>[0]));
  }

  @Test
  @DisplayName("ER41: a generic override with a bridge method still resolves to its one declared method")
  void requireAllowedIgnoresBridgeMethods() {
    assertTrue(Arrays.stream(StringHandler.class.getDeclaredMethods())
            .anyMatch(method -> method.getName().equals("handle") && method.isBridge()),
        "the fixture must carry a bridge method, otherwise this test proves nothing");

    assertThrows(AccessDeniedException.class,
        () -> SecuredProxy.requireAllowed(StringHandler.class, "handle"),
        "the bridge is no overload: the name is unique and the guard applies");
    assertThrows(AccessDeniedException.class,
        () -> SecuredProxy.requireAllowed(StringHandler.class, "handle", String.class));
    assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.requireAllowed(StringHandler.class, "handle", Object.class),
        "the erased signature names the bridge, which is refused");

    bindSubject("bob", Set.of(), Set.of(new PermissionName(HANDLE_PERMISSION)));
    SecuredProxy.requireAllowed(StringHandler.class, "handle");
    SecuredProxy.requireAllowed(StringHandler.class, "handle", String.class);
  }

  // ── JS-SEC-081: super-interface restrictions and deny-by-default ──

  @Test
  @DisplayName("JS-SEC-081: a restriction on a super-interface guards redeclared and added methods of the sub-interface")
  void superInterfaceRestrictionIsInherited() {
    ExtendedService secured = SecuredProxy.wrap(ExtendedService.class, new ExtendedServiceImpl());
    bindSubject("alice", Set.of(new RoleName("USER")), Set.of());
    assertThrows(AccessDeniedException.class, secured::ping,
        "a method redeclared on the sub-interface inherits @RequiresRole(ADMIN)");
    assertThrows(AccessDeniedException.class, secured::extra,
        "a method declared only on the sub-interface inherits the super-interface's class-level restriction");
    bindSubject("admin", Set.of(new RoleName("ADMIN")), Set.of());
    assertEquals("pong", secured.ping());
    assertEquals("extra", secured.extra());
  }

  @Test
  @DisplayName("JS-SEC-081: deny-by-default blocks an unannotated interface method; @PublicRoute opens it")
  void denyByDefaultBlocksUnannotatedMethod() {
    JCustosServiceResolver.setDenyByDefault(true);
    MixedService secured = SecuredProxy.wrap(MixedService.class, new MixedServiceImpl());
    bindSubject("alice", Set.of(), Set.of());
    assertThrows(AccessDeniedException.class, secured::unannotated,
        "deny-by-default: no restriction means no access");
    assertEquals("public", secured.publicOp(), "@PublicRoute is the explicit opt-out");
    JCustosServiceResolver.setDenyByDefault(false);
    assertEquals("plain", secured.unannotated(), "allow-by-omission keeps the previous behaviour");
  }

  // ── SB12: restrictions inherited from several super-interfaces ─

  @Test
  @DisplayName("SB12: a USER calling purge() through an interface that inherits USER and ADMIN never reaches the delegate")
  void ambiguousInheritedRestriction_neverReachesTheDelegate() {
    bindSubject("alice", Set.of(new RoleName("USER")), Set.of());
    CountingDocuments delegate = new CountingDocuments();
    DocumentService secured = SecuredProxy.wrap(DocumentService.class, delegate);

    for (boolean denyByDefault : new boolean[]{false, true}) {
      JCustosServiceResolver.setDenyByDefault(denyByDefault);
      IllegalStateException failure = assertThrows(IllegalStateException.class, secured::purge);
      assertTrue(failure.getMessage().contains(DocumentReader.class.getName()), failure.getMessage());
      assertTrue(failure.getMessage().contains(DocumentAdmin.class.getName()), failure.getMessage());
      assertThrows(IllegalStateException.class, secured::read);
    }
    assertEquals(0, delegate.calls.get(), "the delegate must never run");
  }

  // ── SB14: a repeatable restriction written twice ─────────────

  @Test
  @DisplayName("SB14: an anonymous call of a method carrying @RequiresScope twice never reaches the delegate")
  void repeatedRestriction_neverReachesTheDelegate() {
    CountingVault delegate = new CountingVault();
    ScopedVault secured = SecuredProxy.wrap(ScopedVault.class, delegate);

    for (boolean denyByDefault : new boolean[]{false, true}) {
      JCustosServiceResolver.setDenyByDefault(denyByDefault);
      assertThrows(AccessDeniedException.class, secured::one, "one scope: evaluated and denied");
      IllegalStateException failure = assertThrows(IllegalStateException.class, secured::two,
          "two scopes used to scan as unrestricted and ran for every caller");
      assertTrue(failure.getMessage().contains(RequiresScope.class.getName()), failure.getMessage());
    }
    assertEquals(0, delegate.calls.get(), "the delegate must never run");
  }

  // ── SL175: restrictions on the delegate class ─────────────────

  @Test
  @DisplayName("SL175: a class-level restriction on the delegate is refused at wrap(), naming class and annotation")
  void restrictionOnDelegateClass_isRefused() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(Payroll.class, new ClassRestrictedPayroll()));
    assertTrue(refused.getMessage().contains(ClassRestrictedPayroll.class.getName()),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("@RequiresRole"), refused.getMessage());
    assertTrue(refused.getMessage().contains(Payroll.class.getName()), refused.getMessage());
  }

  @Test
  @DisplayName("SL175: a restriction only on the implementing method is refused, naming the method")
  void restrictionOnDelegateMethod_isRefused() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(Payroll.class, new MethodRestrictedPayroll()));
    assertTrue(refused.getMessage().contains(MethodRestrictedPayroll.class.getName() + ".export"),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("@RequiresPermission"), refused.getMessage());
  }

  @Test
  @DisplayName("SL175: a restriction inherited from a delegate superclass is refused as well")
  void restrictionOnDelegateSuperclass_isRefused() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(Payroll.class, new InheritedRestrictionPayroll()));
    assertTrue(refused.getMessage().contains(ClassRestrictedPayroll.class.getName()),
        refused.getMessage());
  }

  @Test
  @DisplayName("SL175: a different restriction on the delegate than on the interface is refused")
  void differentRestrictionOnDelegate_isRefused() {
    assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(GuardedPayroll.class, new StricterGuardedPayroll()));
  }

  @Test
  @DisplayName("SL175: the same restriction on interface and delegate is allowed and enforced")
  void sameRestrictionOnBothSides_isAllowedAndEnforced() {
    CountingGuardedPayroll delegate = new CountingGuardedPayroll();
    GuardedPayroll secured = SecuredProxy.wrap(GuardedPayroll.class, delegate);

    assertThrows(AccessDeniedException.class, secured::payAll,
        "no subject: the restriction on the interface is enforced");
    assertThrows(AccessDeniedException.class, secured::export);
    assertEquals(0, delegate.calls.get());
  }

  @Test
  @DisplayName("SL175: a lambda and an annotation-free delegate are wrapped as before")
  void lambdaAndPlainDelegate_areUnaffected() {
    Runnable ran = SecuredProxy.wrap(Runnable.class, () -> { });
    ran.run();
    Payroll plain = SecuredProxy.wrap(Payroll.class, new PlainPayroll());
    assertEquals("PAID", plain.payAll(), "without restrictions anywhere the call reaches the delegate");
  }

  @Test
  @DisplayName("SL175: deny-by-default still refuses an unannotated method of a plain delegate")
  void denyByDefault_stillRefusesUnannotatedMethods() {
    JCustosServiceResolver.setDenyByDefault(true);
    Payroll plain = SecuredProxy.wrap(Payroll.class, new PlainPayroll());
    assertThrows(AccessDeniedException.class, plain::payAll);
  }

  @Test
  @DisplayName("SL175: a class-level restriction on a sub-interface the delegate implements is refused")
  void restrictionOnDelegateSubInterface_isRefused() {
    CountingAdminPayroll delegate = new CountingAdminPayroll();
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(Payroll.class, delegate));
    assertTrue(refused.getMessage().contains("the interface " + AdminPayroll.class.getName()),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("payAll()"), refused.getMessage());
    assertEquals(0, delegate.calls.get(), "the delegate must never run");
  }

  @Test
  @DisplayName("SL175: a restricted default method of a sub-interface that runs for the delegate is refused")
  void restrictedDefaultMethodOfSubInterface_isRefused() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(Payroll.class, new DefaultExportPayroll()));
    assertTrue(refused.getMessage().contains(
        "the method " + AdminExportPayroll.class.getName() + ".export"), refused.getMessage());
    assertTrue(refused.getMessage().contains("@RequiresRole"), refused.getMessage());
  }

  @Test
  @DisplayName("SL175: a delegate that mirrors the interface, class-level and per method, is wrapped and enforced")
  void delegateMirroringTheInterface_isAllowedAndEnforced() {
    MirroredDocs delegate = new MirroredDocs();
    Docs secured = SecuredProxy.wrap(Docs.class, delegate);

    bindSubject("alice", Set.of(new RoleName("USER")), Set.of());
    secured.read();
    assertThrows(AccessDeniedException.class, secured::delete,
        "the method-level ADMIN of the interface is enforced");
    secured.ping();
    assertEquals(2, delegate.calls.get(), "read and ping ran, delete did not");

    bindSubject("admin", Set.of(new RoleName("ADMIN")), Set.of());
    secured.delete();
    assertEquals(3, delegate.calls.get());
  }

  @Test
  @DisplayName("SL175: a mirror that misses one method-level restriction is refused for that method only")
  void mirrorMissingAMethodRestriction_isRefusedForThatMethod() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> SecuredProxy.wrap(Docs.class, new StaleMirroredDocs()));
    assertTrue(refused.getMessage().contains(
        "the class " + StaleMirroredDocs.class.getName() + " is not enforced for delete()"),
        refused.getMessage());
    assertFalse(refused.getMessage().contains("read()"), refused.getMessage());
    assertFalse(refused.getMessage().contains("ping()"), refused.getMessage());
  }

  @Test
  @DisplayName("SL175: the restriction of an unrelated interface of the delegate does not cover the wrapped methods")
  void restrictionOfUnrelatedInterface_doesNotCoverWrappedMethods() {
    Payroll secured = SecuredProxy.wrap(Payroll.class, new AuditedPayroll());
    assertEquals("PAID", secured.payAll());
  }

  // ── Helpers ────────────────────────────────────────────────────

  private static void bindSubject(String id, Set<RoleName> roles, Set<PermissionName> perms) {
    InMemoryStore.STORE.put(String.class, id);
    StubAuthz.ROLES.put(id, roles);
    StubAuthz.PERMS.put(id, perms);
  }

  // ── Fixtures ──────────────────────────────────────────────────

  private static final String OVERLOAD_PERMISSION = "test:overload";
  private static final String HANDLE_PERMISSION = "test:handle";

  /** ER41: only one of two overloads carries a restriction. */
  public static class OverloadedOps {
    public void m() { /* unrestricted */ }

    @RequiresPermission(OVERLOAD_PERMISSION)
    public void m(String argument) { /* restricted */ }
  }

  /** ER41: a generic interface whose implementation gets a bridge method handle(Object). */
  public interface Handler<T> {
    void handle(T value);
  }

  public static class StringHandler implements Handler<String> {
    @RequiresPermission(HANDLE_PERMISSION)
    @Override public void handle(String value) { /* restricted */ }
  }

  /** SL175: an interface without restrictions, as an IDE extracts it from a secured class. */
  public interface Payroll {
    String payAll();

    String export();
  }

  public static class PlainPayroll implements Payroll {
    @Override public String payAll() { return "PAID"; }

    @Override public String export() { return "EXPORTED"; }
  }

  @RequiresRole("ADMIN")
  public static class ClassRestrictedPayroll implements Payroll {
    @Override public String payAll() { return "PAID"; }

    @Override public String export() { return "EXPORTED"; }
  }

  public static class MethodRestrictedPayroll implements Payroll {
    @Override public String payAll() { return "PAID"; }

    @RequiresPermission("payroll:export")
    @Override public String export() { return "EXPORTED"; }
  }

  public static class InheritedRestrictionPayroll extends ClassRestrictedPayroll {
  }

  /** SL175: the restrictions are declared where the proxy reads them. */
  public interface GuardedPayroll {
    @RequiresRole("ADMIN")
    void payAll();

    @RequiresPermission("payroll:export")
    void export();
  }

  public static class CountingGuardedPayroll implements GuardedPayroll {
    final AtomicInteger calls = new AtomicInteger();

    @RequiresRole("ADMIN")
    @Override public void payAll() { calls.incrementAndGet(); }

    @RequiresPermission("payroll:export")
    @Override public void export() { calls.incrementAndGet(); }
  }

  public static class StricterGuardedPayroll implements GuardedPayroll {
    @RequiresRole("SUPERADMIN")
    @Override public void payAll() { }

    @Override public void export() { }
  }

  /** SL175: a sub-interface the proxy does not implement, restricted class-level. */
  @RequiresRole("ADMIN")
  public interface AdminPayroll extends Payroll {
  }

  public static class CountingAdminPayroll implements AdminPayroll {
    final AtomicInteger calls = new AtomicInteger();

    @Override public String payAll() { calls.incrementAndGet(); return "PAID"; }

    @Override public String export() { calls.incrementAndGet(); return "EXPORTED"; }
  }

  /** SL175: a sub-interface that supplies the body of {@link Payroll#export()} as a restricted default. */
  public interface AdminExportPayroll extends Payroll {
    @RequiresRole("ADMIN")
    @Override
    default String export() { return "EXPORTED-BY-DEFAULT"; }
  }

  public static class DefaultExportPayroll implements AdminExportPayroll {
    @Override public String payAll() { return "PAID"; }
  }

  /** SL175: an interface of the delegate that does not declare the wrapped methods. */
  @RequiresRole("AUDITOR")
  public interface AuditTrail {
    String trail();
  }

  public static class AuditedPayroll implements Payroll, AuditTrail {
    @Override public String payAll() { return "PAID"; }

    @Override public String export() { return "EXPORTED"; }

    @Override public String trail() { return "TRAIL"; }
  }

  /**
   * SL175: class-level USER and a stricter method. {@code @PublicRoute} on a method does not lift
   * the class-level restriction in the enforcer, so ping() requires USER as well.
   */
  @RequiresRole("USER")
  public interface Docs {
    void read();

    @RequiresRole("ADMIN")
    void delete();

    @PublicRoute
    void ping();
  }

  /** SL175: repeats every restriction of {@link Docs} where the interface declares it. */
  @RequiresRole("USER")
  public static class MirroredDocs implements Docs {
    final AtomicInteger calls = new AtomicInteger();

    @Override public void read() { calls.incrementAndGet(); }

    @RequiresRole("ADMIN")
    @Override public void delete() { calls.incrementAndGet(); }

    @PublicRoute
    @Override public void ping() { calls.incrementAndGet(); }
  }

  /** SL175: as {@link MirroredDocs}, but without the method-level ADMIN on delete(). */
  @RequiresRole("USER")
  public static class StaleMirroredDocs implements Docs {
    @Override public void read() { }

    @Override public void delete() { }

    @PublicRoute
    @Override public void ping() { }
  }

  @RequiresRole("USER")
  public interface DocumentReader {
    void read();
  }

  @RequiresRole("ADMIN")
  public interface DocumentAdmin {
    void purge();
  }

  /** SB12: inherits USER and ADMIN; the first one used to win for every method. */
  public interface DocumentService extends DocumentReader, DocumentAdmin {
  }

  public static class CountingDocuments implements DocumentService {
    final AtomicInteger calls = new AtomicInteger();

    @Override public void read() { calls.incrementAndGet(); }

    @Override public void purge() { calls.incrementAndGet(); }
  }

  /** SB14: a consumer-defined, repeatable restriction; nobody holds a scope here. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @Repeatable(RequiresScopes.class)
  @JCustosAnnotation(DenyAllScopes.class)
  public @interface RequiresScope {
    String value();
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  public @interface RequiresScopes {
    RequiresScope[] value();
  }

  public static class DenyAllScopes implements AccessEvaluator<RequiresScope> {
    @Override public AccessDecision evaluate(AccessContext context, RequiresScope annotation) {
      return AccessDecision.deniedWithError(AccessDeniedException.class,
          "scope " + annotation.value() + " not granted");
    }
  }

  public interface ScopedVault {
    @RequiresScope("vault:open")
    String one();

    @RequiresScope("vault:open")
    @RequiresScope("vault:audit")
    String two();
  }

  public static class CountingVault implements ScopedVault {
    final AtomicInteger calls = new AtomicInteger();

    @Override public String one() { calls.incrementAndGet(); return "one"; }

    @Override public String two() { calls.incrementAndGet(); return "two"; }
  }

  public interface Service {
    @RequiresPermission("test:list")
    List<String> listItems();

    @RequiresRole("ADMIN")
    void adminAction();

    @CustomCheck
    void customCheck();

    @DemandsStepUp
    void sensitiveAction();

    String openOperation();
  }

  public static class ServiceImpl implements Service {
    final AtomicInteger listCalls = new AtomicInteger();

    @Override public List<String> listItems() {
      listCalls.incrementAndGet();
      return List.of("a", "b");
    }

    @Override public void adminAction() { /* noop */ }

    @Override public void customCheck() { /* noop */ }

    @Override public void sensitiveAction() { /* noop */ }

    @Override public String openOperation() { return "open"; }
  }

  /** Delegate with a recognizable toString to prove the proxy never delegates it (R007). */
  public static class NamedServiceImpl extends ServiceImpl {
    @Override public String toString() { return "IMPL_TOSTRING"; }
  }

  public static class ThrowingService implements Service {
    @Override public List<String> listItems() {
      throw new IllegalStateException("delegate-boom");
    }
    @Override public void adminAction() { }
    @Override public void customCheck() { }
    @Override public void sensitiveAction() { }
    @Override public String openOperation() { return ""; }
  }

  // Custom annotation + AuthorizationEvaluator that always returns
  // StepUpRequired — exercises the AuthorizationDecision branch of
  // SecuredProxy.run().
  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @JCustosAnnotation(StepUpDemandingEvaluator.class)
  public @interface DemandsStepUp { }

  public static class StepUpDemandingEvaluator
      implements eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator<DemandsStepUp> {
    @Override
    public eu.jsentinel.jcustos.authorization.api.AuthorizationDecision evaluate(
        AccessContext context, DemandsStepUp annotation) {
      return eu.jsentinel.jcustos.authorization.api.AuthorizationDecision
          .stepUpRequired("needs mfa", "MFA");
    }
  }

  @RequiresRole("ADMIN")
  public interface GuardedService {
    String ping();
  }

  public static class GuardedServiceImpl implements GuardedService {
    @Override public String ping() { return "pong"; }
  }

  /** JS-SEC-081 fixture: redeclares ping() and adds extra(); the restriction sits on the super-interface. */
  public interface ExtendedService extends GuardedService {
    @Override String ping();
    String extra();
  }

  public static class ExtendedServiceImpl implements ExtendedService {
    @Override public String ping() { return "pong"; }
    @Override public String extra() { return "extra"; }
  }

  /** JS-SEC-081 fixture: no restriction anywhere, one explicit opt-out. */
  public interface MixedService {
    String unannotated();

    @PublicRoute
    String publicOp();
  }

  public static class MixedServiceImpl implements MixedService {
    @Override public String unannotated() { return "plain"; }
    @Override public String publicOp() { return "public"; }
  }

  // Custom annotation + AccessEvaluator to exercise the AccessEvaluator branch
  // (the SettableEvaluator returns whatever the test stages in `next`).
  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @JCustosAnnotation(SettableEvaluator.class)
  public @interface CustomCheck { }

  public static class SettableEvaluator implements AccessEvaluator<CustomCheck> {
    static AccessDecision next = AccessDecision.granted();
    static int invocations = 0;

    @Override public AccessDecision evaluate(AccessContext context, CustomCheck annotation) {
      invocations++;
      return next;
    }
  }

  // ── Stub services ─────────────────────────────────────────────

  public static class StubAuth implements AuthenticationService<String, String> {
    @Override public boolean checkCredentials(String credentials) { return true; }
    @Override public String loadSubject(String credentials) { return credentials; }
    @Override public Class<String> subjectType() { return String.class; }
  }

  public static class StubAuthz implements AuthorizationService<String> {
    static final Map<String, Set<RoleName>> ROLES = new HashMap<>();
    static final Map<String, Set<PermissionName>> PERMS = new HashMap<>();

    @Override public HasRoles rolesFor(String subject) {
      return () -> List.copyOf(ROLES.getOrDefault(subject, Set.of()));
    }
    @Override public HasPermissions permissionsFor(String subject) {
      return () -> List.copyOf(PERMS.getOrDefault(subject, Set.of()));
    }
  }

  static final class InMemoryStore implements eu.jsentinel.jcustos.authorization.api.SubjectStore {
    static final Map<Class<?>, Object> STORE = new HashMap<>();

    static void clear() { STORE.clear(); StubAuthz.ROLES.clear(); StubAuthz.PERMS.clear(); SettableEvaluator.invocations = 0; SettableEvaluator.next = AccessDecision.granted(); }

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(STORE.get(subjectType)));
    }
    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      STORE.put(subjectType, subject);
    }
    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
      STORE.remove(subjectType);
    }
  }
}
