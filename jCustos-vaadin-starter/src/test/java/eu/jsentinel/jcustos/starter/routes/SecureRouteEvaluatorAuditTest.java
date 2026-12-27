/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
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
package eu.jsentinel.jcustos.starter.routes;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL218 (CWE-778): {@code @SecureRoute(policy = ...)} writes one {@link PolicyEvaluated} per
 * evaluation, as {@code @RequiresPolicy} does. Real {@link InMemoryPolicyRegistry}, real
 * policies and the recording audit sink of {@code jCustos-test}; no mocks.
 */
@DisplayName("SL218 — @SecureRoute(policy = ...) is audited as PolicyEvaluated")
class SecureRouteEvaluatorAuditTest {

  private static final StepUpRequirement KEY_ONLY = StepUpRequirement.securityKey(Duration.ofMinutes(5));

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final SecureRouteEvaluator evaluator = new SecureRouteEvaluator();

  @BeforeEach
  void registerPolicies() {
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(Policy.named("open").allowIf(context -> true).build());
    registry.register(Policy.named("closed").allowIf(context -> false).deny("closed for all").build());
    registry.register(JCustosPolicies.requireFreshProof("key-only", KEY_ONLY));
    JCustosServiceResolver.setPolicyRegistry(registry);
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("evaluate and assess each write exactly one PolicyEvaluated with policy name, label and subject")
  void eachEvaluationIsAuditedOnce() {
    assertInstanceOf(AuthorizationDecision.Granted.class, evaluator.evaluate(ctx(), route("open")));
    assertSingleEvaluation("open", "Allowed");

    assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.assess(ctx(), route("closed")).decision());
    PolicyEvaluated denied = assertSingleEvaluation("closed", "Denied");
    assertEquals("closed for all", denied.reason());

    SecureRouteEvaluator.Assessment stepUp = evaluator.assess(ctx(), route("key-only"));
    assertEquals(Optional.of(KEY_ONLY), stepUp.requirement(), "the requirement still travels with the step-up");
    assertSingleEvaluation("key-only", "StepUpRequired");
  }

  @Test
  @DisplayName("a policy the registry does not know is audited as Denied with the former reason")
  void unknownPolicy_isAuditedAsDenied() {
    AuthorizationDecision decision = evaluator.evaluate(ctx(), route("nowhere"));

    AuthorizationDecision.Forbidden forbidden = assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
    PolicyEvaluated event = assertSingleEvaluation("nowhere", "Denied");
    assertEquals(forbidden.reason(), event.reason());
    assertTrue(event.reason().contains("PolicyRegistry has no entry"), event.reason());
  }

  @Test
  @DisplayName("preview decides alike and writes its event only on publishAudit, once (the step-up guard)")
  void preview_defersTheEvent() {
    SecureRouteEvaluator.Preview preview = evaluator.preview(ctx(), route("key-only"));
    SecureRouteEvaluator.Preview unknown = evaluator.preview(ctx(), route("nowhere"));

    assertEquals(Optional.of(KEY_ONLY), preview.assessment().requirement());
    assertInstanceOf(AuthorizationDecision.Forbidden.class, unknown.assessment().decision());
    assertTrue(audit.all(PolicyEvaluated.class).isEmpty(), audit.events().toString());

    preview.publishAudit();
    preview.publishAudit();
    assertSingleEvaluation("key-only", "StepUpRequired");
    unknown.publishAudit();
    assertSingleEvaluation("nowhere", "Denied");

    assertEquals(evaluator.assess(ctx(), route("key-only")).decision(),
        preview.assessment().decision());
  }

  @Test
  @DisplayName("publishAudit writes the decision taken, without evaluating the policy again")
  void publishAudit_doesNotEvaluateAgain() {
    java.util.concurrent.atomic.AtomicInteger runs = new java.util.concurrent.atomic.AtomicInteger();
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(Policy.named("counted").allowIf(context -> runs.incrementAndGet() == 1)
        .deny("second run").build());
    JCustosServiceResolver.setPolicyRegistry(registry);

    SecureRouteEvaluator.Preview preview = evaluator.preview(ctx(), route("counted"));
    preview.publishAudit();

    assertEquals(1, runs.get());
    assertSingleEvaluation("counted", "Allowed");
  }

  @Test
  @DisplayName("parity: @RequiresPolicy and @SecureRoute(policy = ...) write the same event for the same policy")
  void parityWithRequiresPolicy() {
    for (String policy : List.of("open", "closed", "key-only")) {
      audit.clear();
      new RequiresPolicyEvaluator().evaluate(ctx(), policy);
      PolicyEvaluated annotated = audit.single(PolicyEvaluated.class);
      audit.clear();
      evaluator.evaluate(ctx(), route(policy));
      PolicyEvaluated route = audit.single(PolicyEvaluated.class);

      assertEquals(annotated.policyName(), route.policyName());
      assertEquals(annotated.decision(), route.decision(), policy);
      assertEquals(annotated.reason(), route.reason(), policy);
      assertEquals(annotated.subjectId(), route.subjectId(), policy);
    }
  }

  @Test
  @DisplayName("a sink that throws changes no decision")
  void failingSink_changesNoDecision() {
    JCustosServiceResolver.setJCustosAuditService(new FailingSink());

    assertInstanceOf(AuthorizationDecision.Granted.class, evaluator.evaluate(ctx(), route("open")));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(ctx(), route("closed")));
    assertInstanceOf(AuthorizationDecision.StepUpRequired.class, evaluator.evaluate(ctx(), route("key-only")));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(ctx(), route("nowhere")));
  }

  private PolicyEvaluated assertSingleEvaluation(String policy, String label) {
    PolicyEvaluated event = audit.single(PolicyEvaluated.class);
    assertEquals(policy, event.policyName());
    assertEquals(label, event.decision());
    assertEquals("u1", event.subjectId());
    audit.clear();
    return event;
  }

  private static SecureRoute route(String policy) {
    return new SecureRoute() {
      @Override public Class<? extends java.lang.annotation.Annotation> annotationType() {
        return SecureRoute.class;
      }

      @Override public String[] roles() {
        return new String[0];
      }

      @Override public String[] permissions() {
        return new String[0];
      }

      @Override public String policy() {
        return policy;
      }
    };
  }

  private static AccessContext ctx() {
    return new AccessContext(Optional.of(new JCustosSubject("u1", "Test User", Set.of(), Set.of())),
        "vaadin-route", "/documents", "view", Map.of());
  }

  /** An audit store that is down. */
  private static final class FailingSink implements JCustosAuditService {
    @Override public void publish(AuditEvent event) {
      throw new IllegalStateException("audit store down");
    }

    @Override public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }
}
