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
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.HeapSubjectStore;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.TestAuthn;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.TestAuthz;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.TestUser;
import eu.jsentinel.jcustos.policy.api.ContextPredicates;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB11 (CWE-778): the explicit policy checks of {@link JCustosEnforcer} publish
 * exactly one {@link PolicyEvaluated} audit event per call - for a grant, a
 * denial, a step-up demand and the refusal of a call without a subject - as
 * {@code @RequiresPolicy} does. Up to 00.84.20 they published none. A failing
 * audit service does not change the decision. Real {@link InMemoryPolicyRegistry},
 * hand-written collecting audit service, no mocking framework.
 */
@DisplayName("SB11 — JCustosEnforcer.requirePolicy publishes PolicyEvaluated")
class JCustosEnforcerPolicyAuditTest {

  private HeapSubjectStore store;
  private CollectingAuditService audit;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new TestAuthn());
    JCustosServiceResolver.setAuthorizationService(new TestAuthz());
    store = new HeapSubjectStore();
    SubjectStores.setSubjectStore(store);

    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(Policy.named("orders.write")
        .denyIf(ContextPredicates.operationEquals("purge"))
        .allowIf(SubjectPredicates.hasRole("CLERK"))
        .build());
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
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("Four-argument overload: one PolicyEvaluated for allowed, denied and step-up")
  void fourArgumentOverloadIsAudited() {
    bindClerk();

    assertDoesNotThrow(() -> JCustosEnforcer.requirePolicy("orders.write", "order", "o-1", "update"));
    assertAudited("orders.write", "Allowed", true);

    AccessDeniedException denied = assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.requirePolicy("orders.write", "order", "o-1", "purge"));
    assertTrue(denied.getMessage().contains("orders.write"), denied.getMessage());
    assertAudited("orders.write", "Denied", true);

    AccessDeniedException stepUp = assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.requirePolicy("payments", "account", "a-1", "transfer"));
    assertTrue(stepUp.getMessage().contains("step-up"), stepUp.getMessage());
    assertTrue(stepUp.getMessage().contains("MFA"), stepUp.getMessage());
    assertTrue(stepUp.getMessage().contains("high-value operation"), stepUp.getMessage());
    assertAudited("payments", "StepUpRequired", true);
  }

  @Test
  @DisplayName("Single-argument overload: audited; operation stays \"invoke\" (context-free check)")
  void singleArgumentOverloadIsAudited() {
    bindClerk();
    assertDoesNotThrow(() -> JCustosEnforcer.requirePolicy("orders.write"));
    assertAudited("orders.write", "Allowed", true);

    store.setCurrentSubject(new TestUser("nora", Set.of(), Set.of()), TestUser.class);
    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.requirePolicy("orders.write"));
    assertAudited("orders.write", "Denied", true);
  }

  @Test
  @DisplayName("Without a subject: refused and audited as Denied(no-subject), on both overloads")
  void refusalWithoutSubjectIsAudited() {
    for (Executable call : List.<Executable>of(
        () -> JCustosEnforcer.requirePolicy("orders.write"),
        () -> JCustosEnforcer.requirePolicy("orders.write", "order", "o-1", "update"))) {
      AccessDeniedException ex = assertThrows(AccessDeniedException.class, call);
      assertTrue(ex.getMessage().contains("no subject"), ex.getMessage());
      PolicyEvaluated event = assertAudited("orders.write", "Denied", false);
      assertEquals(RequiresPolicyEvaluator.REASON_NO_SUBJECT, event.reason());
    }
  }

  @Test
  @DisplayName("A failing audit service changes no decision")
  void failingAuditServiceDoesNotChangeTheDecision() {
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        throw new IllegalStateException("audit sink down");
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    });
    bindClerk();

    assertDoesNotThrow(() -> JCustosEnforcer.requirePolicy("orders.write", "order", "o-1", "update"));
    assertDoesNotThrow(() -> JCustosEnforcer.requirePolicy("orders.write"));
    AccessDeniedException denied = assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.requirePolicy("orders.write", "order", "o-1", "purge"));
    assertTrue(denied.getMessage().contains("denied"), denied.getMessage());
    store.deleteCurrentSubject(TestUser.class);
    assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.requirePolicy("orders.write"));
  }

  // ── helpers ──────────────────────────────────────────────────────

  private void bindClerk() {
    store.setCurrentSubject(new TestUser("carla", Set.of("CLERK"), Set.of()), TestUser.class);
  }

  /**
   * Exactly one PolicyEvaluated since the last call, with the given data. The subject id is
   * the identity handle of the bound subject (no SubjectIdResolver here). SB13: a decision
   * other than {@code Allowed} is accompanied by exactly one {@code AccessDenied} with route
   * {@code policy:<name>}; an allowed call publishes nothing else. SC096: a step-up decision
   * adds one {@code StepUpChallenged}.
   */
  private PolicyEvaluated assertAudited(String policyName, String decision, boolean withSubject) {
    List<AuditEvent> events = List.copyOf(audit.events);
    audit.events.clear();
    List<AccessDenied> denials = events.stream()
        .filter(AccessDenied.class::isInstance)
        .map(AccessDenied.class::cast)
        .toList();
    if ("Allowed".equals(decision)) {
      assertEquals(1, events.size(), "exactly one audit event expected: " + events);
    } else if ("StepUpRequired".equals(decision)) {
      // SC096: a step-up denial is followed by StepUpChallenged, as on REST and Vaadin
      assertEquals(3, events.size(), "PolicyEvaluated, AccessDenied and StepUpChallenged expected: "
          + events);
      assertEquals(1, events.stream().filter(StepUpChallenged.class::isInstance).count(), events.toString());
      assertEquals(1, denials.size(), "exactly one AccessDenied expected: " + events);
      assertEquals("policy:" + policyName, denials.getFirst().route());
    } else {
      assertEquals(2, events.size(), "PolicyEvaluated and AccessDenied expected: " + events);
      assertEquals(1, denials.size(), "exactly one AccessDenied expected: " + events);
      assertEquals("policy:" + policyName, denials.getFirst().route());
    }
    PolicyEvaluated event = assertInstanceOfPolicyEvaluated(events.stream()
        .filter(PolicyEvaluated.class::isInstance)
        .findFirst()
        .orElseThrow(() -> new AssertionError("no PolicyEvaluated: " + events)));
    assertEquals(policyName, event.policyName());
    assertEquals(decision, event.decision());
    assertEquals(withSubject, event.subjectId() != null, "subject id: " + event.subjectId());
    return event;
  }

  private static PolicyEvaluated assertInstanceOfPolicyEvaluated(AuditEvent event) {
    if (event instanceof PolicyEvaluated evaluated) {
      return evaluated;
    }
    throw new AssertionError("expected PolicyEvaluated, got " + event);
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
