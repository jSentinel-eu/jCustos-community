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
package eu.jsentinel.jcustos.processor;

import com.google.testing.compile.JavaFileObjects;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.standalone.SecuredProxy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.tools.JavaFileObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB13 (CWE-778): {@code SecuredProxy} and the wrapper {@code jCustos-processor}
 * generates leave the same audit trail for the same annotation - the four
 * annotations that were lowered into {@code JCustosEnforcer.requireRole(..)} and its
 * siblings until 00.84.30 included.
 *
 * <p>Before the fix a generated wrapper published nothing for a granted call and, for a
 * refused one, an {@code AccessDenied} under the route {@code requireRole:ADMIN}, which
 * names neither the class nor the method; {@code SecuredProxy} published
 * {@code AccessGranted} or {@code AccessDenied} under {@code <class>#<method>}. Now each
 * call leaves exactly one access-level event on every path, with the same type, subject
 * id and reason; the route names the guarded type and the method - the interface for
 * {@code SecuredProxy.wrap}, the {@code @Secured} class for the wrapper and for
 * {@link SecuredProxy#requireAllowed(Class, String, Class[])}, whose events must be identical to
 * the wrapper's.</p>
 *
 * <p>Everything is real: the processor runs in {@code javac}, the subject sits in an
 * in-memory store, and the audit service is a hand-written collecting implementation.</p>
 */
@DisplayName("SB13 — native restrictions: SecuredProxy and the generated wrapper audit alike")
class SecuredWrapperAuditParityTest {

  private static final String ADMIN = "ada";
  private static final String READER = "rita";
  private static final String ANONYMOUS = "anonymous";
  /** The fixture methods take no parameters; ER41 resolves them by their exact signature. */
  private static final Class<?>[] NO_PARAMETERS = new Class<?>[0];

  private static final JavaFileObject STAFF_OPS = JavaFileObjects.forSourceLines(
      "fixture.StaffOps",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.*;",
      "",
      "public interface StaffOps {",
      "    @RequiresRole(\"ADMIN\")",
      "    String purge();",
      "    @RequiresRole({\"ADMIN\", \"AUDITOR\"})",
      "    String review();",
      "    @RequiresPermission(\"staff:read\")",
      "    String list();",
      "    @RequiresPermission({\"staff:read\", \"staff:export\"})",
      "    String exportAll();",
      "    @RequiresAllPermissions({\"staff:read\", \"staff:write\"})",
      "    String update();",
      "    @RequiresAnyPermission({\"staff:write\", \"staff:read\"})",
      "    String touch();",
      "}");

  private static final JavaFileObject STAFF_SERVICE = JavaFileObjects.forSourceLines(
      "fixture.StaffService",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.*;",
      "",
      "@Secured",
      "public class StaffService implements StaffOps {",
      "    @RequiresRole(\"ADMIN\")",
      "    public String purge() { return \"ok\"; }",
      "    @RequiresRole({\"ADMIN\", \"AUDITOR\"})",
      "    public String review() { return \"ok\"; }",
      "    @RequiresPermission(\"staff:read\")",
      "    public String list() { return \"ok\"; }",
      "    @RequiresPermission({\"staff:read\", \"staff:export\"})",
      "    public String exportAll() { return \"ok\"; }",
      "    @RequiresAllPermissions({\"staff:read\", \"staff:write\"})",
      "    public String update() { return \"ok\"; }",
      "    @RequiresAnyPermission({\"staff:write\", \"staff:read\"})",
      "    public String touch() { return \"ok\"; }",
      "}");

  /** The class-level variant: the native restriction sits on the type only. */
  private static final JavaFileObject CLASS_STAFF_OPS = JavaFileObjects.forSourceLines(
      "fixture.ClassStaffOps",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.*;",
      "",
      "@RequiresRole(\"ADMIN\")",
      "public interface ClassStaffOps {",
      "    String purge();",
      "}");

  private static final JavaFileObject CLASS_STAFF_SERVICE = JavaFileObjects.forSourceLines(
      "fixture.ClassStaffService",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.*;",
      "",
      "@Secured",
      "@RequiresRole(\"ADMIN\")",
      "public class ClassStaffService implements ClassStaffOps {",
      "    public String purge() { return \"ok\"; }",
      "}");

  private static final List<String> STAFF_METHODS =
      List.of("purge", "review", "list", "exportAll", "update", "touch");

  private GeneratedWrapperHarness harness;
  private CollectingAuditService audit;

  @BeforeEach
  void setUp() {
    GeneratedWrapperHarness.installServices();
    harness = GeneratedWrapperHarness.compile(
        STAFF_OPS, STAFF_SERVICE, CLASS_STAFF_OPS, CLASS_STAFF_SERVICE);
    audit = new CollectingAuditService();
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void tearDown() {
    GeneratedWrapperHarness.resetServices();
  }

  @Test
  @DisplayName("Method-level @RequiresRole / @RequiresPermission / @RequiresAll|AnyPermission: one event per call, same type, subject, reason and method on both paths")
  void methodLevelNativeRestrictions() {
    List<String> wrong = new ArrayList<>();
    int grants = 0;
    int denials = 0;
    for (String subject : List.of(ADMIN, READER, ANONYMOUS)) {
      for (String method : STAFF_METHODS) {
        String type = check(wrong, "fixture.StaffOps", "fixture.StaffService", subject, method);
        if ("AccessGranted".equals(type)) {
          grants++;
        } else if ("AccessDenied".equals(type)) {
          denials++;
        }
      }
    }
    assertTrue(wrong.isEmpty(), String.join("\n", wrong));
    // the matrix is not trivial: both outcomes occur
    assertTrue(grants > 0 && denials > 0, "grants=" + grants + " denials=" + denials);
  }

  @Test
  @DisplayName("Class-level @RequiresRole: the same events on both paths")
  void classLevelNativeRestriction() {
    List<String> wrong = new ArrayList<>();
    for (String subject : List.of(ADMIN, READER, ANONYMOUS)) {
      check(wrong, "fixture.ClassStaffOps", "fixture.ClassStaffService", subject, "purge");
    }
    assertTrue(wrong.isEmpty(), String.join("\n", wrong));
  }

  // ── helpers ──────────────────────────────────────────────────────

  /**
   * Calls {@code method} as {@code subject} through {@code SecuredProxy.wrap}, through
   * {@code SecuredProxy.requireAllowed} and through the generated wrapper, and records
   * every deviation from "the same decision, exactly one AccessGranted or AccessDenied,
   * the same type, subject id and reason, a route naming the guarded type and the
   * method".
   *
   * @return the simple name of the wrapper's event type
   */
  private String check(List<String> wrong,
                       String interfaceName,
                       String implName,
                       String subject,
                       String method) {
    bind(subject);
    String where = implName + "#" + method + " subject=" + subject;

    AuditEvent viaWrap = single(wrong, where + " [SecuredProxy.wrap]",
        () -> GeneratedWrapperHarness.call(proxy(interfaceName, implName), method));
    AuditEvent viaRequireAllowed = single(wrong, where + " [SecuredProxy.requireAllowed]",
        () -> SecuredProxy.requireAllowed(harness.load(implName), method, NO_PARAMETERS));
    AuditEvent viaWrapper = single(wrong, where + " [generated wrapper]",
        () -> GeneratedWrapperHarness.call(harness.newWrapper(implName), method));
    if (viaWrap == null || viaRequireAllowed == null || viaWrapper == null) {
      return null;
    }

    String expectedWrapperRoute = implName + "#" + method;
    if (!expectedWrapperRoute.equals(route(viaWrapper))) {
      wrong.add(where + ": wrapper route " + route(viaWrapper) + ", expected "
          + expectedWrapperRoute);
    }
    if (!(interfaceName + "#" + method).equals(route(viaWrap))) {
      wrong.add(where + ": proxy route " + route(viaWrap) + ", expected "
          + interfaceName + "#" + method);
    }
    if (!describe(viaRequireAllowed, true).equals(describe(viaWrapper, true))) {
      wrong.add(where + ": requireAllowed " + describe(viaRequireAllowed, true)
          + " but wrapper " + describe(viaWrapper, true));
    }
    if (!describe(viaWrap, false).equals(describe(viaWrapper, false))) {
      wrong.add(where + ": SecuredProxy.wrap " + describe(viaWrap, false)
          + " but wrapper " + describe(viaWrapper, false));
    }
    return viaWrapper.getClass().getSimpleName();
  }

  /**
   * Runs {@code call} and returns its single access-level event; a decision without one,
   * or with more than one, is recorded as wrong.
   */
  private AuditEvent single(List<String> wrong, String where, ThrowingAction call) {
    audit.events.clear();
    boolean allowed;
    try {
      call.run();
      allowed = true;
    } catch (AccessDeniedException denied) {
      allowed = false;
    } catch (Throwable other) {
      wrong.add(where + ": unexpected " + other);
      return null;
    }
    List<AuditEvent> access = audit.events.stream()
        .filter(event -> event instanceof AccessGranted || event instanceof AccessDenied)
        .toList();
    if (access.size() != 1 || access.size() != audit.events.size()) {
      wrong.add(where + ": expected exactly one access event, got " + audit.events);
      return null;
    }
    AuditEvent event = access.getFirst();
    if (allowed != (event instanceof AccessGranted)) {
      wrong.add(where + ": " + (allowed ? "allowed" : "denied") + " call audited as " + event);
    }
    return event;
  }

  /** Type, subject id, reason and - when {@code withRoute} - route of an access event. */
  private static String describe(AuditEvent event, boolean withRoute) {
    return switch (event) {
      case AccessGranted granted -> "AccessGranted(subject=" + granted.subjectId()
          + (withRoute ? ", route=" + granted.route() : "") + ")";
      case AccessDenied denied -> "AccessDenied(subject=" + denied.subjectId()
          + (withRoute ? ", route=" + denied.route() : "") + ", reason=" + denied.reason() + ")";
      default -> event.toString();
    };
  }

  private static String route(AuditEvent event) {
    return switch (event) {
      case AccessGranted granted -> granted.route();
      case AccessDenied denied -> denied.route();
      default -> null;
    };
  }

  @SuppressWarnings("unchecked")
  private Object proxy(String interfaceName, String implName) {
    Class<Object> contract = (Class<Object>) harness.load(interfaceName);
    try {
      Object impl = harness.load(implName).getDeclaredConstructor().newInstance();
      return SecuredProxy.wrap(contract, impl);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError("cannot instantiate " + implName, e);
    }
  }

  private static void bind(String subject) {
    switch (subject) {
      case ADMIN -> GeneratedWrapperHarness.bindSubject(ADMIN, Set.of("ADMIN"),
          Set.of("staff:read", "staff:write", "staff:export"));
      case READER -> GeneratedWrapperHarness.bindSubject(READER, Set.of("USER"),
          Set.of("staff:read"));
      default -> GeneratedWrapperHarness.unbindSubject();
    }
  }

  @FunctionalInterface
  private interface ThrowingAction {
    void run() throws Throwable;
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
