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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.StoredTenant;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemoryResourceResolverRegistryTest {

  @Test
  @DisplayName("register rejects null resolver")
  void registerRejectsNull() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    assertThrows(NullPointerException.class, () -> registry.register(null));
  }

  @Test
  @DisplayName("register rejects resolver with blank resourceType")
  void registerRejectsBlankResourceType() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    assertThrows(IllegalArgumentException.class,
        () -> registry.register(new BlankTypeResolver()));
  }

  @Test
  @DisplayName("find returns empty for null and unknown types")
  void findEmpty() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    assertTrue(registry.find(null).isEmpty());
    assertTrue(registry.find("nope").isEmpty());
  }

  @Test
  @DisplayName("register then find returns the registered resolver")
  void registerThenFind() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    DocumentResolver resolver = new DocumentResolver();
    registry.register(resolver);

    Optional<ResourceResolver<?>> found = registry.find("document");
    assertTrue(found.isPresent());
    assertSame(resolver, found.orElseThrow());
  }

  @Test
  @DisplayName("SL024: a second resolver of a resourceType is refused and the first stays")
  void reRegisterIsRefused() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    DocumentResolver first = new DocumentResolver();
    DocumentResolver second = new DocumentResolver();
    registry.register(first);

    IllegalStateException refused =
        assertThrows(IllegalStateException.class, () -> registry.register(second));

    assertTrue(refused.getMessage().contains("type: document"), refused.getMessage());
    assertSame(first, registry.find("document").orElseThrow());
  }

  @Test
  @DisplayName("SL024: replace exchanges a resolver on purpose and answers the previous one")
  void replaceExchangesOnPurpose() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    DocumentResolver first = new DocumentResolver();
    DocumentResolver second = new DocumentResolver();

    assertTrue(registry.replace(first).isEmpty(), "a free type has nothing to replace");
    assertSame(first, registry.replace(second).orElseThrow());
    assertSame(second, registry.find("document").orElseThrow());
  }

  @Test
  @DisplayName("SL024: replace writes the WARN line policy/resource-resolver-replaced")
  void replaceWritesWarnLine() throws Exception {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new DocumentResolver());

    String log = InMemoryPolicyRegistryTest.captureStdErr(
        () -> registry.replace(new DocumentResolver()));

    assertTrue(log.contains("WARN"), log);
    assertTrue(log.contains("policy/resource-resolver-replaced: the resolver for type "
        + "'document' was replaced"), log);
  }

  @Test
  @DisplayName("resolveAttributes rejects null ref")
  void resolveAttributesRejectsNullRef() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    assertThrows(NullPointerException.class, () -> registry.resolveAttributes(null));
  }

  @Test
  @DisplayName("resolveAttributes returns empty when no resolver is registered")
  void resolveAttributesUnknownType() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    assertTrue(registry.resolveAttributes(new ResourceRef("document", "42")).isEmpty());
  }

  @Test
  @DisplayName("resolveAttributes returns empty when the resolver does not know the id")
  void resolveAttributesUnknownId() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new DocumentResolver()); // empty store
    assertTrue(registry.resolveAttributes(new ResourceRef("document", "42")).isEmpty());
  }

  @Test
  @DisplayName("resolveAttributes returns the resolver's attribute map for known refs")
  void resolveAttributesHit() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    DocumentResolver resolver = new DocumentResolver();
    resolver.add("42", new Document("alice"));
    registry.register(resolver);

    Map<String, Object> attributes = registry.resolveAttributes(
        new ResourceRef("document", "42")).orElseThrow();
    assertEquals("alice", attributes.get("ownerId"));
  }

  @Test
  @DisplayName("resolveAttributes maps null resolver attributes to an empty map")
  void resolveAttributesNullAttributesBecomeEmptyMap() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new NullAttributesResolver());

    Map<String, Object> attributes = registry.resolveAttributes(
        new ResourceRef("noisy", "ignored")).orElseThrow();
    assertTrue(attributes.isEmpty());
  }

  // ── SB16: tenant of the reference vs. stored tenant ─────────────

  @Test
  @DisplayName("SB16: the resolver receives the full reference, tenant included")
  void resolverReceivesFullReference() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    TenantDocuments documents = new TenantDocuments(true);
    registry.register(documents);

    ResourceRef ref = new ResourceRef("document", "42", TenantId.of("acme"));
    registry.resolveAttributes(ref);

    assertEquals(List.of(ref), documents.lookups,
        "the tenant of the reference used to be dropped - resolve(String) saw only the id");
  }

  @Test
  @DisplayName("SB16: a reference whose tenant contradicts the stored tenant resolves to nothing")
  void contradictingTenantDoesNotResolve() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new TenantDocuments(true));

    assertTrue(registry.resolveAttributes(
        new ResourceRef("document", "42", TenantId.of("acme"))).isEmpty());
    assertEquals("bob", registry.resolveAttributes(
        new ResourceRef("document", "42", TenantId.of("globex"))).orElseThrow().get("ownerId"));
  }

  @Test
  @DisplayName("SB16: without tenantOf the claimed tenant is not checked (unchanged behaviour)")
  void undeclaredTenantStillResolves() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new TenantDocuments(false));

    assertEquals("bob", registry.resolveAttributes(
        new ResourceRef("document", "42", TenantId.of("acme"))).orElseThrow().get("ownerId"));
  }

  @Test
  @DisplayName("SB16: resolveTenant tells stored, not found, not declared and no resolver apart")
  void resolveTenantOutcomes() {
    InMemoryResourceResolverRegistry declaring = new InMemoryResourceResolverRegistry();
    declaring.register(new TenantDocuments(true));
    InMemoryResourceResolverRegistry silent = new InMemoryResourceResolverRegistry();
    silent.register(new TenantDocuments(false));

    StoredTenant stored = declaring.resolveTenant(
        new ResourceRef("document", "42", TenantId.of("acme")));
    assertEquals(TenantId.of("globex"), assertInstanceOf(StoredTenant.Stored.class, stored).tenant(),
        "the stored tenant is reported even when the reference claims another one");
    assertInstanceOf(StoredTenant.NotFound.class,
        declaring.resolveTenant(new ResourceRef("document", "99", TenantId.of("acme"))));
    assertInstanceOf(StoredTenant.NotDeclared.class,
        silent.resolveTenant(new ResourceRef("document", "42", TenantId.of("acme"))));
    assertInstanceOf(StoredTenant.NoResolver.class,
        declaring.resolveTenant(new ResourceRef("invoice", "42", TenantId.of("acme"))));
    assertThrows(NullPointerException.class, () -> declaring.resolveTenant(null));
  }

  @Test
  @DisplayName("SB16: a resolver that throws while the tenant is asked for counts as not found")
  void throwingResolverIsNotFound() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new ThrowingResolver());

    assertInstanceOf(StoredTenant.NotFound.class,
        registry.resolveTenant(new ResourceRef("broken", "1", TenantId.of("acme"))));
  }

  // ── ER32: never-throws contract of resolveAttributes ─────────────

  @Test
  @DisplayName("ER32: a resolver that throws in resolve(..) yields empty attributes, no exception")
  void throwingResolveYieldsEmptyAttributes() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new ThrowingResolver());

    assertTrue(registry.resolveAttributes(new ResourceRef("broken", "not-a-number")).isEmpty());
  }

  @Test
  @DisplayName("ER32: a resolver that throws in tenantOf(..) or attributes(..) yields empty attributes")
  void throwingTenantOfOrAttributesYieldsEmptyAttributes() {
    InMemoryResourceResolverRegistry registry = new InMemoryResourceResolverRegistry();
    registry.register(new FailingStepResolver("tenant-broken", true));
    registry.register(new FailingStepResolver("attributes-broken", false));

    assertTrue(registry.resolveAttributes(new ResourceRef("tenant-broken", "1")).isEmpty());
    assertTrue(registry.resolveAttributes(new ResourceRef("attributes-broken", "1")).isEmpty());
  }

  @Test
  @DisplayName("SB16: a foreign registry inherits a working resolveTenant through find(..)")
  void foreignRegistryInheritsResolveTenant() {
    InMemoryResourceResolverRegistry delegate = new InMemoryResourceResolverRegistry();
    delegate.register(new TenantDocuments(true));
    ResourceResolverRegistry foreign = new ResourceResolverRegistry() {
      @Override
      public void register(ResourceResolver<?> resolver) {
        delegate.register(resolver);
      }

      @Override
      public Optional<ResourceResolver<?>> find(String resourceType) {
        return delegate.find(resourceType);
      }

      @Override
      public Optional<Map<String, Object>> resolveAttributes(ResourceRef ref) {
        return delegate.resolveAttributes(ref);
      }
    };

    assertEquals(TenantId.of("globex"), assertInstanceOf(StoredTenant.Stored.class,
        foreign.resolveTenant(new ResourceRef("document", "42", TenantId.of("globex")))).tenant());
  }

  // ── Fixtures ──────────────────────────────────────────────────

  private record Document(String ownerId) {
  }

  private static final class DocumentResolver implements ResourceResolver<Document> {
    private final java.util.Map<String, Document> store = new java.util.HashMap<>();

    void add(String id, Document doc) {
      store.put(id, doc);
    }

    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<Document> resolve(String id) {
      return Optional.ofNullable(store.get(id));
    }

    @Override
    public Map<String, Object> attributes(Document resource) {
      return Map.of("ownerId", resource.ownerId());
    }
  }

  private record TenantDocument(TenantId tenant, String ownerId) {
  }

  /** Document 42 is stored under globex (owner bob), document 7 under acme (owner alice). */
  private static final class TenantDocuments implements ResourceResolver<TenantDocument> {
    private final Map<String, TenantDocument> store = new HashMap<>();
    private final boolean declaresTenant;
    private final List<ResourceRef> lookups = new ArrayList<>();

    TenantDocuments(boolean declaresTenant) {
      this.declaresTenant = declaresTenant;
      store.put("42", new TenantDocument(TenantId.of("globex"), "bob"));
      store.put("7", new TenantDocument(TenantId.of("acme"), "alice"));
    }

    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<TenantDocument> resolve(String id) {
      return Optional.ofNullable(store.get(id));
    }

    @Override
    public Optional<TenantDocument> resolve(ResourceRef ref) {
      lookups.add(ref);
      return resolve(ref.resourceId());
    }

    @Override
    public Optional<TenantId> tenantOf(TenantDocument resource) {
      return declaresTenant ? Optional.of(resource.tenant()) : Optional.empty();
    }

    @Override
    public Map<String, Object> attributes(TenantDocument resource) {
      return Map.of("ownerId", resource.ownerId());
    }
  }

  private static final class ThrowingResolver implements ResourceResolver<Object> {
    @Override public String resourceType() { return "broken"; }
    @Override public Optional<Object> resolve(String id) { throw new IllegalStateException("store down"); }
    @Override public Map<String, Object> attributes(Object resource) { return Map.of(); }
  }

  /** Resolves every id, then fails in tenantOf(..) or in attributes(..). */
  private static final class FailingStepResolver implements ResourceResolver<Object> {
    private final String type;
    private final boolean failInTenant;

    FailingStepResolver(String type, boolean failInTenant) {
      this.type = type;
      this.failInTenant = failInTenant;
    }

    @Override public String resourceType() { return type; }
    @Override public Optional<Object> resolve(String id) { return Optional.of(id); }

    @Override
    public Optional<TenantId> tenantOf(Object resource) {
      if (failInTenant) {
        throw new IllegalArgumentException("tenant column unreadable");
      }
      return Optional.empty();
    }

    @Override
    public Map<String, Object> attributes(Object resource) {
      throw new IllegalStateException("attribute mapping failed");
    }
  }

  private static final class BlankTypeResolver implements ResourceResolver<Object> {
    @Override public String resourceType() { return "  "; }
    @Override public Optional<Object> resolve(String id) { return Optional.empty(); }
    @Override public Map<String, Object> attributes(Object resource) { return Map.of(); }
  }

  private static final class NullAttributesResolver implements ResourceResolver<Object> {
    @Override public String resourceType() { return "noisy"; }
    @Override public Optional<Object> resolve(String id) { return Optional.of(new Object()); }
    @Override public Map<String, Object> attributes(Object resource) { return null; }
  }
}
