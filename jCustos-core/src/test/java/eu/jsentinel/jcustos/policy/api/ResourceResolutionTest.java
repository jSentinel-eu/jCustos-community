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
package eu.jsentinel.jcustos.policy.api;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.impl.InMemoryResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.StoredTenant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC010 (CWE-863, CWE-639, CWE-636): {@link ResourceResolution} and
 * {@link PolicyBuilder#denyIfUnresolved()} on hand-built {@link PolicyContext}s - the paths
 * that do not run through {@code RequiresPolicyEvaluator} (a direct
 * {@code PolicyRegistry.evaluate(..)}, component visibility, route checks). Real
 * {@link InMemoryResourceResolverRegistry}, a resolver over a map, no mocking framework.
 */
@DisplayName("SC010 - ResourceResolution and denyIfUnresolved on hand-built contexts")
class ResourceResolutionTest {

  private static final TenantId ACME = TenantId.of("acme");
  private static final String STATUS = "status";

  /** Document 7: acme, ARCHIVED; document 8: acme, OPEN; document 13 throws. */
  private static final class Documents implements ResourceResolver<String[]> {
    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<String[]> resolve(String id) {
      return switch (id) {
        case "7" -> Optional.of(new String[]{"acme", "ARCHIVED"});
        case "8" -> Optional.of(new String[]{"acme", "OPEN"});
        case "13" -> Optional.of(new String[]{"acme", null});
        default -> Optional.empty();
      };
    }

    @Override
    public Optional<TenantId> tenantOf(String[] resource) {
      return Optional.of(TenantId.of(resource[0]));
    }

    @Override
    public Map<String, Object> attributes(String[] resource) {
      if (resource[1] == null) {
        throw new IllegalStateException("attribute store down");
      }
      return Map.of(STATUS, resource[1]);
    }
  }

  private final JCustosSubject alice = new JCustosSubject(
      "alice", "alice", Set.of(new RoleName("ROLE_EDITOR")), Set.of());

  private final Policy guarded = Policy.named("docs.edit.guarded")
      .denyIfUnresolved()
      .denyIf(ContextPredicates.resourceAttributeEquals(STATUS, "ARCHIVED"))
      .denyIf(ResourcePredicates.resourceAttributeEquals("document", STATUS, "ARCHIVED"))
      .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR"))
      .build();

  private final Policy unguarded = Policy.named("docs.edit")
      .denyIf(ResourcePredicates.resourceAttributeEquals("document", STATUS, "ARCHIVED"))
      .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR"))
      .build();

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    InMemoryResourceResolverRegistry resources = new InMemoryResourceResolverRegistry();
    resources.register(new Documents());
    JCustosServiceResolver.setResourceResolverRegistry(resources);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  private PolicyContext handBuilt(ResourceRef ref) {
    return handBuilt(ref, Map.of());
  }

  private PolicyContext handBuilt(ResourceRef ref, Map<String, Object> attributes) {
    return new PolicyContext(new AccessContext(Optional.of(alice), "vaadin-component", "edit",
        "click", attributes), "docs.edit", ref);
  }

  @Test
  @DisplayName("of(..): matching tenant resolves, a contradicting or DEFAULT tenant does not, an unknown id is not found")
  void ofClassifiesTheReference() {
    ResourceResolution own = ResourceResolution.of(new ResourceRef("document", "7", ACME));
    ResourceResolution.Resolved resolved = assertInstanceOf(ResourceResolution.Resolved.class, own);
    assertEquals(Map.of(STATUS, "ARCHIVED"), resolved.attributes());
    assertEquals(Optional.of(ACME), resolved.tenant());

    for (ResourceRef claim : new ResourceRef[]{
        new ResourceRef("document", "7", TenantId.of("globex")),
        new ResourceRef("document", "7")}) {
      ResourceResolution.Unresolved mismatch = assertInstanceOf(
          ResourceResolution.Unresolved.class, ResourceResolution.of(claim));
      assertEquals(ResourceResolution.REASON_TENANT_MISMATCH, mismatch.reason());
      assertFalse(mismatch.reason().contains("acme"));
    }

    assertEquals(ResourceResolution.REASON_NOT_FOUND, assertInstanceOf(
        ResourceResolution.Unresolved.class,
        ResourceResolution.of(new ResourceRef("document", "99", ACME))).reason());
    assertEquals(ResourceResolution.REASON_NO_RESOLVER, assertInstanceOf(
        ResourceResolution.Unresolved.class,
        ResourceResolution.of(new ResourceRef("invoice", "7", ACME))).reason());
  }

  @Test
  @DisplayName("c129/x06: attributes that cannot be read after a matching tenant make the reference not found")
  void failingAttributesAreNotFound() {
    ResourceResolution.Unresolved unresolved = assertInstanceOf(ResourceResolution.Unresolved.class,
        ResourceResolution.of(new ResourceRef("document", "13", ACME)));
    assertEquals(ResourceResolution.REASON_NOT_FOUND, unresolved.reason());
    assertInstanceOf(StoredTenant.Stored.class, unresolved.storedTenant());
  }

  @Test
  @DisplayName("a registry that throws on every call yields Unresolved(not-found), never an exception")
  void throwingRegistryFailsClosed() {
    ResourceResolverRegistry broken = new ResourceResolverRegistry() {
      @Override
      public void register(ResourceResolver<?> resolver) {
        throw new IllegalStateException("down");
      }

      @Override
      public Optional<ResourceResolver<?>> find(String resourceType) {
        throw new IllegalStateException("down");
      }

      @Override
      public Optional<Map<String, Object>> resolveAttributes(ResourceRef ref) {
        throw new IllegalStateException("down");
      }

      @Override
      public StoredTenant resolveTenant(ResourceRef ref) {
        throw new IllegalStateException("down");
      }
    };
    assertEquals(ResourceResolution.REASON_NOT_FOUND, assertInstanceOf(
        ResourceResolution.Unresolved.class,
        ResourceResolution.of(new ResourceRef("document", "7", ACME), broken)).reason());
  }

  @Test
  @DisplayName("denyIfUnresolved: a contradicting claim on a hand-built context is Denied(resource-unresolved)")
  void denyIfUnresolvedDeniesUnresolvedReferences() {
    for (ResourceRef claim : new ResourceRef[]{
        new ResourceRef("document", "7", TenantId.of("globex")),
        new ResourceRef("document", "7"),
        new ResourceRef("document", "99", ACME),
        new ResourceRef("invoice", "1", ACME)}) {
      assertEquals(PolicyDecision.denied(PolicyBuilder.REASON_RESOURCE_UNRESOLVED),
          guarded.evaluate(handBuilt(claim)), claim.toString());
      assertInstanceOf(PolicyDecision.Allowed.class, unguarded.evaluate(handBuilt(claim)),
          "without the rule the deny rule does not apply for " + claim
              + " - the trap SC010 describes");
    }
  }

  @Test
  @DisplayName("denyIfUnresolved: no reference does not trigger it; a resolved reference reaches the other rules")
  void denyIfUnresolvedLeavesResolvedAndAbsentReferences() {
    PolicyContext noReference = new PolicyContext(new AccessContext(Optional.of(alice),
        "vaadin-component", "edit", "click", Map.of()), "docs.edit");
    assertInstanceOf(ResourceResolution.NoReference.class, noReference.resourceResolution());
    assertInstanceOf(PolicyDecision.Allowed.class, guarded.evaluate(noReference));

    assertEquals(PolicyDecision.denied("policy 'docs.edit.guarded' explicit-deny"),
        guarded.evaluate(handBuilt(new ResourceRef("document", "7", ACME))));
    assertInstanceOf(PolicyDecision.Allowed.class,
        guarded.evaluate(handBuilt(new ResourceRef("document", "8", ACME))));
  }

  @Test
  @DisplayName("a handed-over resolution counts only for its own reference")
  void handedOverResolutionMustBelongToTheReference() {
    ResourceRef open = new ResourceRef("document", "8", ACME);
    ResourceRef archived = new ResourceRef("document", "7", ACME);
    ResourceResolution ofOpen = ResourceResolution.of(open);
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(ResourceResolution.ATTRIBUTE_KEY, ofOpen);

    assertEquals(ofOpen, handBuilt(open, attributes).resourceResolution());
    assertTrue(ofOpen.refersTo(open));
    assertFalse(ofOpen.refersTo(archived));
    PolicyContext mismatched = handBuilt(archived, attributes);
    assertEquals(Map.of(STATUS, "ARCHIVED"), assertInstanceOf(ResourceResolution.Resolved.class,
        mismatched.resourceResolution()).attributes(),
        "a resolution of another reference is ignored and the context resolves its own");
    assertEquals(PolicyDecision.denied("policy 'docs.edit' explicit-deny"),
        unguarded.evaluate(mismatched));
  }
}
