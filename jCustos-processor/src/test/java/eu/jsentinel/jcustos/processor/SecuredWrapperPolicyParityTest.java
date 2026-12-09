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
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.policy.api.ContextPredicates;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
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
 * SB11 (CWE-863, CWE-778): {@code @RequiresPolicy} must decide alike, and be
 * audited alike, whether the call is checked by {@code SecuredProxy.wrap(..)} or
 * by the wrapper {@code jCustos-processor} generates for a {@code @Secured} class.
 *
 * <p>Up to 00.84.20 the wrapper lowered {@code @RequiresPolicy} into
 * {@code JCustosEnforcer.requirePolicy(name)}: the policy saw the operation
 * {@code "invoke"} for every method, so a rule built on
 * {@code ContextPredicates.operationEquals(..)} never matched, and no
 * {@code PolicyEvaluated} event was published. Everything here is real: the
 * processor runs in {@code javac}, the policies live in an
 * {@link InMemoryPolicyRegistry}, and the audit service is a hand-written
 * collecting implementation.</p>
 *
 * <p>SB13 (CWE-778): besides {@code PolicyEvaluated}, both paths leave exactly one
 * {@code AccessGranted} or {@code AccessDenied} per call.</p>
 */
@DisplayName("SB11 — @RequiresPolicy: SecuredProxy and the generated wrapper decide and audit alike")
class SecuredWrapperPolicyParityTest {

  private static final String ALLOWED = "ALLOWED";
  private static final String DENIED = "DENIED";
  private static final String STEP_UP = "STEP_UP";

  private static final String CLERK = "carla";
  private static final String ANONYMOUS = "anonymous";

  /** The method-level variant: interface and @Secured class carry the same restrictions. */
  private static final JavaFileObject ORDER_OPS = JavaFileObjects.forSourceLines(
      "fixture.OrderOps",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;",
      "",
      "public interface OrderOps {",
      "    @RequiresPolicy(\"orders.write\")",
      "    String update();",
      "    @RequiresPolicy(\"orders.write\")",
      "    String purge();",
      "}");

  private static final JavaFileObject ORDER_SERVICE = JavaFileObjects.forSourceLines(
      "fixture.OrderService",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.*;",
      "",
      "@Secured",
      "public class OrderService implements OrderOps {",
      "    @RequiresPolicy(\"orders.write\")",
      "    public String update() { return \"updated\"; }",
      "    @RequiresPolicy(\"orders.write\")",
      "    public String purge() { return \"purged\"; }",
      "}");

  /** The class-level variant: the restriction sits on the type only. */
  private static final JavaFileObject CLASS_ORDER_OPS = JavaFileObjects.forSourceLines(
      "fixture.ClassOrderOps",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;",
      "",
      "@RequiresPolicy(\"orders.write\")",
      "public interface ClassOrderOps {",
      "    String update();",
      "    String purge();",
      "}");

  private static final JavaFileObject CLASS_ORDER_SERVICE = JavaFileObjects.forSourceLines(
      "fixture.ClassOrderService",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.*;",
      "",
      "@Secured",
      "@RequiresPolicy(\"orders.write\")",
      "public class ClassOrderService implements ClassOrderOps {",
      "    public String update() { return \"updated\"; }",
      "    public String purge() { return \"purged\"; }",
      "}");

  /** The step-up variant: an operation-bound step-up rule. */
  private static final JavaFileObject PAYMENT_OPS = JavaFileObjects.forSourceLines(
      "fixture.PaymentOps",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;",
      "",
      "public interface PaymentOps {",
      "    @RequiresPolicy(\"payments\")",
      "    String transfer();",
      "    @RequiresPolicy(\"payments\")",
      "    String read();",
      "}");

  private static final JavaFileObject PAYMENT_SERVICE = JavaFileObjects.forSourceLines(
      "fixture.PaymentService",
      "package fixture;",
      "import eu.jsentinel.jcustos.authorization.annotations.*;",
      "",
      "@Secured",
      "public class PaymentService implements PaymentOps {",
      "    @RequiresPolicy(\"payments\")",
      "    public String transfer() { return \"transferred\"; }",
      "    @RequiresPolicy(\"payments\")",
      "    public String read() { return \"read\"; }",
      "}");

  private GeneratedWrapperHarness harness;
  private CollectingAuditService audit;

  @BeforeEach
  void setUp() {
    GeneratedWrapperHarness.installServices();
    harness = GeneratedWrapperHarness.compile(
        ORDER_OPS, ORDER_SERVICE, CLASS_ORDER_OPS, CLASS_ORDER_SERVICE,
        PAYMENT_OPS, PAYMENT_SERVICE);

    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    // clerks may change orders, but not purge them
    registry.register(Policy.named("orders.write")
        .denyIf(ContextPredicates.operationEquals("purge"))
        .allowIf(SubjectPredicates.hasRole("CLERK"))
        .build());
    // a transfer needs a second factor, reading does not
    registry.register(Policy.named("payments")
        .stepUpRequiredIf(ContextPredicates.operationEquals("transfer"),
            PolicyDecision.StepUpMethod.MFA, "high-value operation")
        .allowIf(SubjectPredicates.hasRole("CLERK"))
        .build());
    JCustosServiceResolver.setPolicyRegistry(registry);

    audit = new CollectingAuditService();
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void tearDown() {
    GeneratedWrapperHarness.resetServices();
  }

  @Test
  @DisplayName("Method-level @RequiresPolicy: operation-bound deny applies in the wrapper, one PolicyEvaluated per call on both paths")
  void methodLevelPolicy() {
    List<String> wrong = check("fixture.OrderOps", "fixture.OrderService", List.of(
        // method, subject, expected decision, expected audit label
        new String[] {"update", CLERK, ALLOWED, "Allowed"},
        new String[] {"purge", CLERK, DENIED, "Denied"},
        new String[] {"update", ANONYMOUS, DENIED, "Denied"},
        new String[] {"purge", ANONYMOUS, DENIED, "Denied"}));
    assertTrue(wrong.isEmpty(), String.join("\n", wrong));
  }

  @Test
  @DisplayName("Class-level @RequiresPolicy: the same decisions and audit events on both paths")
  void classLevelPolicy() {
    List<String> wrong = check("fixture.ClassOrderOps", "fixture.ClassOrderService", List.of(
        new String[] {"update", CLERK, ALLOWED, "Allowed"},
        new String[] {"purge", CLERK, DENIED, "Denied"},
        new String[] {"update", ANONYMOUS, DENIED, "Denied"},
        new String[] {"purge", ANONYMOUS, DENIED, "Denied"}));
    assertTrue(wrong.isEmpty(), String.join("\n", wrong));
  }

  @Test
  @DisplayName("Operation-bound step-up: transfer() demands MFA on both paths, read() is allowed")
  void operationBoundStepUp() {
    List<String> wrong = check("fixture.PaymentOps", "fixture.PaymentService", List.of(
        new String[] {"transfer", CLERK, STEP_UP, "StepUpRequired"},
        new String[] {"read", CLERK, ALLOWED, "Allowed"},
        new String[] {"transfer", ANONYMOUS, DENIED, "Denied"}));
    assertTrue(wrong.isEmpty(), String.join("\n", wrong));
  }

  // ── helpers ──────────────────────────────────────────────────────

  /**
   * Runs every expectation through {@code SecuredProxy.wrap(interfaceName, new impl)}
   * and through the generated {@code <impl>Secured}, and collects every deviation
   * from the expected decision and from "exactly one PolicyEvaluated with the
   * expected label".
   */
  private List<String> check(String interfaceName, String implName, List<String[]> expectations) {
    Object proxy = proxy(interfaceName, implName);
    Object wrapper = harness.newWrapper(implName);
    List<String> wrong = new ArrayList<>();
    for (String[] expectation : expectations) {
      bind(expectation[1]);
      verify(wrong, "SecuredProxy", proxy, expectation);
      verify(wrong, "generated wrapper", wrapper, expectation);
    }
    return wrong;
  }

  private void verify(List<String> wrong, String path, Object target, String[] expectation) {
    String where = path + " " + target.getClass().getSimpleName() + "#" + expectation[0]
        + " subject=" + expectation[1];
    audit.events.clear();
    String decision = decide(target, expectation[0]);
    if (!expectation[2].equals(decision)) {
      wrong.add(where + ": decision " + decision + ", expected " + expectation[2]);
    }
    List<PolicyEvaluated> evaluated = audit.events.stream()
        .filter(PolicyEvaluated.class::isInstance)
        .map(PolicyEvaluated.class::cast)
        .toList();
    if (evaluated.size() != 1) {
      wrong.add(where + ": " + evaluated.size() + " PolicyEvaluated events, expected exactly 1");
    } else if (!expectation[3].equals(evaluated.getFirst().decision())) {
      wrong.add(where + ": audited as " + evaluated.getFirst().decision()
          + ", expected " + expectation[3]);
    }
    // SB13 (CWE-778): both paths run through JCustosEnforcer.enforce, so each call also
    // leaves exactly one access-level event - AccessGranted for an allowed call,
    // AccessDenied otherwise
    long granted = audit.events.stream().filter(AccessGranted.class::isInstance).count();
    long denied = audit.events.stream().filter(AccessDenied.class::isInstance).count();
    boolean allowed = ALLOWED.equals(expectation[2]);
    if (granted != (allowed ? 1 : 0) || denied != (allowed ? 0 : 1)) {
      wrong.add(where + ": " + granted + " AccessGranted and " + denied
          + " AccessDenied events, expected " + (allowed ? "1 and 0" : "0 and 1"));
    }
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
    if (ANONYMOUS.equals(subject)) {
      GeneratedWrapperHarness.unbindSubject();
    } else {
      GeneratedWrapperHarness.bindSubject(subject, Set.of("CLERK"), Set.of());
    }
  }

  private static String decide(Object target, String method) {
    try {
      GeneratedWrapperHarness.call(target, method);
      return ALLOWED;
    } catch (AccessDeniedException denied) {
      return denied.getMessage().contains("method=MFA") ? STEP_UP : DENIED;
    } catch (Throwable other) {
      return other.getClass().getName() + ": " + other.getMessage();
    }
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
