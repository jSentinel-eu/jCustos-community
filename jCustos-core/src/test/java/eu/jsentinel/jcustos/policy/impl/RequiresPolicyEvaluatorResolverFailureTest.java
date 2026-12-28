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
package eu.jsentinel.jcustos.policy.impl;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.ContextPredicates;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.ResourcePredicates;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * SC064 (CWE-636, CWE-755): a resolver or a policy that fails never turns a deny rule over
 * resource attributes into a grant, and never lets an exception out of
 * {@link RequiresPolicyEvaluator}. The policies exclude {@code secret} documents with
 * {@code denyIf(..)} and grant everybody else - the shape of the PoCs c129 and x06.
 *
 * <p>Real {@link InMemoryResourceResolverRegistry} and {@link InMemoryPolicyRegistry}, a
 * resolver over a map, a collecting audit sink; no mocking framework.
 */
@DisplayName("SC064 - a failing resolver or policy is refused, never granted")
class RequiresPolicyEvaluatorResolverFailureTest {

  private static final List<String> DENY_RULE_POLICIES = List.of("doc-read", "doc-read-rp");

  private final List<AuditEvent> events = new ArrayList<>();
  private InMemoryPolicyRegistry policies;

  /** Throws for ids starting with {@code boom}; {@code pub*} is public, everything else secret. */
  private static final class ClassifiedDocuments implements ResourceResolver<String> {
    @Override
    public String resourceType() {
      return "doc";
    }

    @Override
    public Optional<String> resolve(String id) {
      if (id.startsWith("boom")) {
        throw new IllegalStateException("metadata store unavailable");
      }
      return Optional.of(id);
    }

    @Override
    public Map<String, Object> attributes(String id) {
      return Map.of("classification", id.startsWith("pub") ? "public" : "secret");
    }
  }

  /**
   * An application registry that keeps its resolvers out of {@code find(..)} - so the tenant
   * question answers "no resolver" - and whose attribute lookup fails.
   */
  private static final class FailingApplicationRegistry implements ResourceResolverRegistry {
    @Override
    public void register(ResourceResolver<?> resolver) {
      // the backing store is down
    }

    @Override
    public Optional<ResourceResolver<?>> find(String resourceType) {
      return Optional.empty();
    }

    @Override
    public Optional<Map<String, Object>> resolveAttributes(ResourceRef ref) {
      throw new IllegalStateException("metadata store unavailable");
    }
  }

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    policies = new InMemoryPolicyRegistry();
    policies.register(Policy.named("doc-read")
        .denyIf(ContextPredicates.resourceAttributeEquals("classification", "secret"))
        .allowIf(ctx -> true)
        .build());
    policies.register(Policy.named("doc-read-rp")
        .denyIf(ResourcePredicates.resourceAttributeEquals("doc", "classification", "secret"))
        .allowIf(ctx -> true)
        .build());
    policies.register(Policy.named("doc-allow-public")
        .allowIf(ContextPredicates.resourceAttributeEquals("classification", "public"))
        .build());
    JCustosServiceResolver.setPolicyRegistry(policies);

    InMemoryResourceResolverRegistry resources = new InMemoryResourceResolverRegistry();
    resources.register(new ClassifiedDocuments());
    JCustosServiceResolver.setResourceResolverRegistry(resources);

    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        events.add(event);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.copyOf(events);
      }
    });
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  private static AccessContext ctxFor(String id) {
    return new AccessContext(
        Optional.of(new JCustosSubject("alice", "alice", Set.of(), Set.of())),
        "rest-endpoint", "/docs/" + id, "read",
        Map.of(ResourceRef.ATTRIBUTE_KEY, new ResourceRef("doc", id)));
  }

  private AuthorizationDecision evaluate(String policy, String id) {
    return assertDoesNotThrow(() -> new RequiresPolicyEvaluator().evaluate(ctxFor(id), policy),
        "the evaluator never throws");
  }

  private PolicyEvaluated singlePolicyEvent() {
    List<PolicyEvaluated> policyEvents = events.stream()
        .filter(PolicyEvaluated.class::isInstance)
        .map(PolicyEvaluated.class::cast)
        .toList();
    events.clear();
    assertEquals(1, policyEvents.size(), "exactly one PolicyEvaluated expected");
    return policyEvents.getFirst();
  }

  @Test
  @DisplayName("a throwing resolver is refused as not found for a deny rule over ContextPredicates and ResourcePredicates")
  void throwingResolverIsRefused() {
    for (String policy : DENY_RULE_POLICIES) {
      assertEquals(new AuthorizationDecision.Forbidden(
              RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND), evaluate(policy, "boom-1"),
          policy + ": c129 granted with doc-read, and threw with doc-read-rp");
      PolicyEvaluated event = singlePolicyEvent();
      assertEquals("Denied", event.decision());
      assertEquals(RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND, event.reason());
    }
  }

  @Test
  @DisplayName("the control cases: a secret document meets the deny rule, a public one is granted")
  void controlCases() {
    for (String policy : DENY_RULE_POLICIES) {
      assertEquals(new AuthorizationDecision.Forbidden("policy '" + policy + "' explicit-deny"),
          evaluate(policy, "d1"));
      assertEquals("Denied", singlePolicyEvent().decision());

      assertInstanceOf(AuthorizationDecision.Granted.class, evaluate(policy, "pub-1"));
      assertEquals("Allowed", singlePolicyEvent().decision());
    }
  }

  @Test
  @DisplayName("an allow rule over resource attributes stays refused for a throwing resolver")
  void allowFormStaysRefused() {
    assertEquals(new AuthorizationDecision.Forbidden(
        RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND), evaluate("doc-allow-public", "boom-1"));
    assertEquals("Denied", singlePolicyEvent().decision());
  }

  @Test
  @DisplayName("the policy is not consulted when the resolver throws")
  void policyNotConsulted() {
    AtomicReference<PolicyContext> seen = new AtomicReference<>();
    policies.register(Policy.named("recording").allowIf(ctx -> {
      seen.set(ctx);
      return true;
    }).build());

    assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluate("recording", "boom-1"));
    assertNull(seen.get(), "the policy must not run without the resource's attributes");
  }

  @Test
  @DisplayName("an application registry that answers no resolver and then fails is refused, not passed on without attributes")
  void failingApplicationRegistryIsRefused() {
    JCustosServiceResolver.setResourceResolverRegistry(new FailingApplicationRegistry());
    AtomicReference<PolicyContext> seen = new AtomicReference<>();
    policies.register(Policy.named("recording")
        .denyIf(ctx -> {
          seen.set(ctx);
          return "secret".equals(ctx.resourceAttributes().get("classification"));
        })
        .allowIf(ctx -> true)
        .build());

    assertEquals(new AuthorizationDecision.Forbidden(
            RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND), evaluate("recording", "d1"),
        "up to now the deny rule saw empty attributes and the allow rule granted");
    assertEquals("Denied", singlePolicyEvent().decision());
    assertNull(seen.get(), "the policy is not consulted");
  }

  @Test
  @DisplayName("a policy that throws is refused with policy-evaluation-failed and audited")
  void throwingPolicyIsRefused() {
    policies.register(Policy.named("throwing")
        .denyIf(ctx -> {
          throw new IllegalStateException("classification service unavailable");
        })
        .allowIf(ctx -> true)
        .build());

    assertEquals(new AuthorizationDecision.Forbidden(
            RequiresPolicyEvaluator.REASON_EVALUATION_FAILED), evaluate("throwing", "pub-1"),
        "the exception used to leave the evaluator - a 500 without an audit event");
    PolicyEvaluated event = singlePolicyEvent();
    assertEquals("Denied", event.decision());
    assertEquals(RequiresPolicyEvaluator.REASON_EVALUATION_FAILED, event.reason());
    assertEquals("policy-evaluation-failed", RequiresPolicyEvaluator.REASON_EVALUATION_FAILED);
  }

  @Test
  @DisplayName("a name-only registry that answers no decision, or throws, is refused with policy-evaluation-failed")
  void nameOnlyRegistryFailuresAreRefused() {
    JCustosServiceResolver.setPolicyRegistry(new PolicyRegistry() {
      @Override
      public void register(Policy policy) {
        throw new UnsupportedOperationException("read-only");
      }

      @Override
      public Optional<Policy> find(String name) {
        return Optional.empty();
      }

      @Override
      public PolicyDecision evaluate(String name, PolicyContext context) {
        if ("throwing".equals(name)) {
          throw new IllegalStateException("policy store unavailable");
        }
        return null;
      }
    });

    assertEquals(new AuthorizationDecision.Forbidden(
        RequiresPolicyEvaluator.REASON_EVALUATION_FAILED), evaluate("throwing", "pub-1"));
    assertEquals("Denied", singlePolicyEvent().decision());
    assertEquals(new AuthorizationDecision.Forbidden(
        RequiresPolicyEvaluator.REASON_EVALUATION_FAILED), evaluate("silent", "pub-1"));
    assertEquals("Denied", singlePolicyEvent().decision());
  }

  @Test
  @DisplayName("evaluateDecision answers Denied for a throwing policy as well")
  void rawDecisionOfThrowingPolicy() {
    policies.register(Policy.named("throwing")
        .allowIf(ctx -> {
          throw new IllegalArgumentException("bad id");
        })
        .build());

    PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class,
        assertDoesNotThrow(() -> new RequiresPolicyEvaluator()
            .evaluateDecision(ctxFor("pub-1"), "throwing")));
    assertEquals(RequiresPolicyEvaluator.REASON_EVALUATION_FAILED, denied.reason());
    assertEquals("Denied", singlePolicyEvent().decision());
  }
}
