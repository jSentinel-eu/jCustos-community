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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.policy.api.ContextPredicates;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.ResourcePredicates;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC010 (CWE-863, CWE-639, CWE-636): {@link JCustosEnforcer#requirePolicy(String, String,
 * String, String, ResourceRef)} refuses a reference that denotes nothing before the policy runs,
 * as {@code @RequiresPolicy} does. The policy excludes archived documents with
 * {@code denyIf(..)} and grants editors by role; document 7 is archived and stored under acme.
 * Up to 00.86.00 a reference that claimed globex passed. Real registries, a bound subject in a
 * real subject store, a collecting audit service, no mocking framework.
 */
@DisplayName("SC010 - JCustosEnforcer.requirePolicy refuses a reference that denotes nothing")
class JCustosEnforcerUnresolvedResourceTest {

  private static final TenantId ACME = TenantId.of("acme");
  private static final List<String> POLICIES = List.of("docs.edit", "docs.edit.rp");

  private final List<AuditEvent> events = new ArrayList<>();

  /** Document 7: acme, ARCHIVED; document 8: acme, OPEN. */
  private static final class Documents implements ResourceResolver<String[]> {
    private final Map<String, String[]> documents = Map.of(
        "7", new String[]{"acme", "ARCHIVED"},
        "8", new String[]{"acme", "OPEN"});

    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<String[]> resolve(String id) {
      return Optional.ofNullable(documents.get(id));
    }

    @Override
    public Optional<TenantId> tenantOf(String[] resource) {
      return Optional.of(TenantId.of(resource[0]));
    }

    @Override
    public Map<String, Object> attributes(String[] resource) {
      return Map.of("status", resource[1]);
    }
  }

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new TestAuthn());
    JCustosServiceResolver.setAuthorizationService(new TestAuthz());
    HeapSubjectStore store = new HeapSubjectStore();
    SubjectStores.setSubjectStore(store);
    store.setCurrentSubject(new TestUser("alice", Set.of("ROLE_EDITOR"), Set.of()), TestUser.class);

    InMemoryPolicyRegistry policies = new InMemoryPolicyRegistry();
    policies.register(Policy.named("docs.edit")
        .denyIf(ContextPredicates.resourceAttributeEquals("status", "ARCHIVED"))
        .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR"))
        .build());
    policies.register(Policy.named("docs.edit.rp")
        .denyIf(ResourcePredicates.resourceAttributeEquals("document", "status", "ARCHIVED"))
        .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR"))
        .build());
    JCustosServiceResolver.setPolicyRegistry(policies);

    InMemoryResourceResolverRegistry resources = new InMemoryResourceResolverRegistry();
    resources.register(new Documents());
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

  private static void require(String policy, ResourceRef ref) {
    JCustosEnforcer.requirePolicy(policy, "document", ref.resourceId(), "edit", ref);
  }

  private PolicyEvaluated lastPolicyEvent() {
    List<PolicyEvaluated> policyEvents = events.stream()
        .filter(PolicyEvaluated.class::isInstance)
        .map(PolicyEvaluated.class::cast)
        .toList();
    events.clear();
    assertEquals(1, policyEvents.size(), "exactly one PolicyEvaluated expected");
    return policyEvents.getFirst();
  }

  @Test
  @DisplayName("a contradicting or DEFAULT tenant claim is refused with resource-tenant-mismatch")
  void contradictingClaimsAreRefused() {
    for (String policy : POLICIES) {
      for (ResourceRef claim : List.of(
          new ResourceRef("document", "7", TenantId.of("globex")),
          new ResourceRef("document", "7", TenantId.of("nobody")),
          new ResourceRef("document", "7"))) {
        AccessDeniedException refused = assertThrows(AccessDeniedException.class,
            () -> require(policy, claim), policy + " " + claim + ": passed up to 00.86.00");
        assertTrue(refused.getMessage().contains(
            RequiresPolicyEvaluator.REASON_RESOURCE_TENANT_MISMATCH), refused.getMessage());
        assertFalse(refused.getMessage().contains("acme"), refused.getMessage());
        PolicyEvaluated event = lastPolicyEvent();
        assertEquals("Denied", event.decision());
        assertEquals(RequiresPolicyEvaluator.REASON_RESOURCE_TENANT_MISMATCH, event.reason());
      }
    }
  }

  @Test
  @DisplayName("the own tenant: the archived document is denied by the rule, the open one passes, an unknown id is not found")
  void ownTenant() {
    for (String policy : POLICIES) {
      assertThrows(AccessDeniedException.class,
          () -> require(policy, new ResourceRef("document", "7", ACME)));
      assertEquals("policy '" + policy + "' explicit-deny", lastPolicyEvent().reason());

      assertDoesNotThrow(() -> require(policy, new ResourceRef("document", "8", ACME)));
      assertEquals("Allowed", lastPolicyEvent().decision());

      AccessDeniedException unknown = assertThrows(AccessDeniedException.class,
          () -> require(policy, new ResourceRef("document", "99", ACME)));
      assertTrue(unknown.getMessage().contains(RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND),
          unknown.getMessage());
      assertEquals(RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND, lastPolicyEvent().reason());
    }
  }
}
