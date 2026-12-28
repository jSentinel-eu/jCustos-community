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
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.impl.InMemoryResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC064 (CWE-636, CWE-755): {@link JCustosEnforcer#requirePolicy(String, String, String, String,
 * ResourceRef)} takes the decision of {@code RequiresPolicyEvaluator}, so a throwing resolver and
 * a throwing policy end in {@link AccessDeniedException} with one audited denial - never in a
 * grant of a secret document. Real registries, a bound subject in a real subject store, a
 * collecting audit service, no mocking framework.
 */
@DisplayName("SC064 - JCustosEnforcer.requirePolicy refuses a failing resolver or policy")
class JCustosEnforcerPolicyFailureTest {

  private final List<AuditEvent> events = new ArrayList<>();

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

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new TestAuthn());
    JCustosServiceResolver.setAuthorizationService(new TestAuthz());
    HeapSubjectStore store = new HeapSubjectStore();
    SubjectStores.setSubjectStore(store);
    store.setCurrentSubject(new TestUser("alice", Set.of("EMPLOYEE"), Set.of()), TestUser.class);

    InMemoryPolicyRegistry policies = new InMemoryPolicyRegistry();
    policies.register(Policy.named("doc-read")
        .denyIf(ContextPredicates.resourceAttributeEquals("classification", "secret"))
        .allowIf(SubjectPredicates.hasRole("EMPLOYEE"))
        .build());
    policies.register(Policy.named("doc-throwing")
        .denyIf(ctx -> {
          throw new IllegalStateException("classification service unavailable");
        })
        .allowIf(SubjectPredicates.hasRole("EMPLOYEE"))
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
    SubjectStores.reset();
  }

  private static void require(String policy, String id) {
    JCustosEnforcer.requirePolicy(policy, "doc", id, "read", new ResourceRef("doc", id));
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
  @DisplayName("a throwing resolver is refused; the secret and the public document behave as before")
  void throwingResolver() {
    AccessDeniedException refused = assertThrows(AccessDeniedException.class,
        () -> require("doc-read", "boom-1"), "passed up to the fix of SC010/SC064");
    assertTrue(refused.getMessage().contains(RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND),
        refused.getMessage());
    assertEquals("Denied", singlePolicyEvent().decision());

    assertThrows(AccessDeniedException.class, () -> require("doc-read", "d1"));
    assertEquals("Denied", singlePolicyEvent().decision());

    assertDoesNotThrow(() -> require("doc-read", "pub-1"));
    assertEquals("Allowed", singlePolicyEvent().decision());
  }

  @Test
  @DisplayName("a throwing policy is an AccessDeniedException with policy-evaluation-failed")
  void throwingPolicy() {
    AccessDeniedException refused = assertThrows(AccessDeniedException.class,
        () -> require("doc-throwing", "pub-1"));
    assertTrue(refused.getMessage().contains(RequiresPolicyEvaluator.REASON_EVALUATION_FAILED),
        refused.getMessage());
    PolicyEvaluated event = singlePolicyEvent();
    assertEquals("Denied", event.decision());
    assertEquals(RequiresPolicyEvaluator.REASON_EVALUATION_FAILED, event.reason());
  }
}
