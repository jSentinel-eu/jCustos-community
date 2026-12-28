/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.policy.api;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.InMemorySubjectStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("JCustosPolicies common-pattern factories")
class JCustosPoliciesTest {

  // ── ownerOrAdmin ─────────────────────────────────────────────────

  @Test
  @DisplayName("ownerOrAdmin grants when subject holds an admin role")
  void ownerOrAdminAllowsAdmin() {
    Policy p = JCustosPolicies.ownerOrAdmin("document", "ownerId");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of("ROLE_ADMIN"), Set.of(), Map.of()));
    assertInstanceOf(PolicyDecision.Allowed.class, d);
  }

  @Test
  @DisplayName("ownerOrAdmin denies non-admin non-owner")
  void ownerOrAdminDeniesOther() {
    Policy p = JCustosPolicies.ownerOrAdmin("document", "ownerId");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of("ROLE_USER"), Set.of(), Map.of()));
    assertInstanceOf(PolicyDecision.Denied.class, d);
  }

  @Test
  @DisplayName("ownerOrAdmin accepts custom admin roles")
  void ownerOrAdminCustomRole() {
    Policy p = JCustosPolicies.ownerOrAdmin("document", "ownerId", "ROLE_OPS", "ROLE_SUPER");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of("ROLE_OPS"), Set.of(), Map.of()));
    assertInstanceOf(PolicyDecision.Allowed.class, d);
  }

  @Test
  @DisplayName("policy name follows the resourceType.owner-or-admin convention")
  void ownerOrAdminPolicyName() {
    Policy p = JCustosPolicies.ownerOrAdmin("invoice", "ownerId");
    assertEquals("invoice.owner-or-admin", p.name());
  }

  // ── timeWindow ──────────────────────────────────────────────────

  @Test
  @DisplayName("timeWindow allows inside the window")
  void timeWindowInside() {
    Clock fixed = Clock.fixed(Instant.parse("2026-06-09T11:00:00Z"), ZoneId.of("UTC"));
    Policy p = JCustosPolicies.timeWindow("business-hours",
        LocalTime.of(9, 0), LocalTime.of(17, 0),
        ZoneId.of("UTC"), fixed);
    assertInstanceOf(PolicyDecision.Allowed.class,
        p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  @Test
  @DisplayName("timeWindow denies before window")
  void timeWindowBefore() {
    Clock fixed = Clock.fixed(Instant.parse("2026-06-09T05:00:00Z"), ZoneId.of("UTC"));
    Policy p = JCustosPolicies.timeWindow("business-hours",
        LocalTime.of(9, 0), LocalTime.of(17, 0),
        ZoneId.of("UTC"), fixed);
    assertInstanceOf(PolicyDecision.Denied.class,
        p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  @Test
  @DisplayName("timeWindow denies after window (exclusive upper bound)")
  void timeWindowAfter() {
    Clock fixed = Clock.fixed(Instant.parse("2026-06-09T17:00:00Z"), ZoneId.of("UTC"));
    Policy p = JCustosPolicies.timeWindow("business-hours",
        LocalTime.of(9, 0), LocalTime.of(17, 0),
        ZoneId.of("UTC"), fixed);
    assertInstanceOf(PolicyDecision.Denied.class,
        p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  // ── sameTenant ──────────────────────────────────────────────────

  private static PolicyContext ctxWithResource(String subjectId, Map<String, Object> attributes,
                                               ResourceRef resourceRef) {
    PolicyContext base = ctxWithSubject(subjectId, Set.of(), Set.of(), attributes);
    return new PolicyContext(base.accessContext(), base.policyName(), resourceRef);
  }

  @Test
  @DisplayName("sameTenant grants when the explicit subject tenant equals the ResourceRef tenant")
  void sameTenantMatching() {
    Policy p = JCustosPolicies.sameTenant("docs.same-tenant");
    PolicyDecision d = p.evaluate(ctxWithResource("alice",
        Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "acme"),
        new ResourceRef("document", "42", TenantId.of("acme"))));
    assertInstanceOf(PolicyDecision.Allowed.class, d);
  }

  @Test
  @DisplayName("sameTenant denies on mismatch (different keys, mismatching values)")
  void sameTenantMismatch() {
    Policy p = JCustosPolicies.sameTenant("docs.same-tenant",
        "subjectTenantId", "resourceTenantId");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(),
        Map.of("subjectTenantId", "acme", "resourceTenantId", "globex")));
    assertInstanceOf(PolicyDecision.Denied.class, d);
  }

  @Test
  @DisplayName("JS-SEC-069: a single tenantId attribute no longer admits the request")
  void sameTenantIsNoTautology() {
    Policy p = JCustosPolicies.sameTenant("docs.same-tenant");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(),
        Map.of("tenantId", "acme")));
    assertInstanceOf(PolicyDecision.Denied.class, d,
        "neither side is known — the old behaviour compared the attribute with itself");
  }

  @Test
  @DisplayName("JS-SEC-069: equal keys on both sides are rejected at construction")
  void sameTenantEqualKeysRejected() {
    assertThrows(IllegalArgumentException.class,
        () -> JCustosPolicies.sameTenant("docs.same-tenant", "tenantId", "tenantId"));
  }

  @Test
  @DisplayName("sameTenant: the ResourceRef tenant is authoritative over a resource attribute")
  void sameTenantResourceRefWins() {
    Policy p = JCustosPolicies.sameTenant("docs.same-tenant");
    PolicyDecision d = p.evaluate(ctxWithResource("alice",
        Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "acme",
            JCustosPolicies.RESOURCE_TENANT_KEY, "acme"),
        new ResourceRef("document", "42", TenantId.of("globex"))));
    assertInstanceOf(PolicyDecision.Denied.class, d);
  }

  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  /** Binds {@code subject} as the current subject and lets the resolver answer {@code tenant} for it. */
  private static void bindSubjectWithTenant(String subject, TenantId tenant) {
    JCustosServiceResolver.setAuthenticationService(new AuthenticationService<String, String>() {
      @Override public boolean checkCredentials(String credentials) { return false; }
      @Override public String loadSubject(String credentials) { return credentials; }
      @Override public Class<String> subjectType() { return String.class; }
    });
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String s) { return new SubjectId(s); }
      @Override public TenantId tenantFor(String s) { return tenant; }
    });
    InMemorySubjectStore store = new InMemorySubjectStore();
    store.setCurrentSubject(subject, String.class);
    SubjectStores.setSubjectStore(store);
  }

  @Test
  @DisplayName("sameTenant resolves the subject tenant through SubjectIdResolver when no attribute is set")
  void sameTenantResolverPathGrants() {
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    Policy p = JCustosPolicies.sameTenant("docs.same-tenant");
    assertInstanceOf(PolicyDecision.Allowed.class, p.evaluate(ctxWithResource("alice", Map.of(),
        new ResourceRef("document", "42", TenantId.of("acme")))));
    assertInstanceOf(PolicyDecision.Denied.class, p.evaluate(ctxWithResource("alice", Map.of(),
        new ResourceRef("document", "43", TenantId.of("globex")))));
  }

  @Test
  @DisplayName("sameTenant denies when the subject tenant is unknown and no resolver is registered")
  void sameTenantUnknownSubjectDenies() {
    Policy p = JCustosPolicies.sameTenant("docs.same-tenant");
    PolicyDecision d = p.evaluate(ctxWithResource("alice", Map.of(),
        new ResourceRef("document", "42", TenantId.of("acme"))));
    assertInstanceOf(PolicyDecision.Denied.class, d);
  }

  @Test
  @DisplayName("sameTenant denies when attribute is missing")
  void sameTenantMissing() {
    Policy p = JCustosPolicies.sameTenant("docs.same-tenant");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of()));
    assertInstanceOf(PolicyDecision.Denied.class, d);
  }

  // ── sameTenant against the stored tenant (SB16) ─────────────────

  /** Document 42 is stored under globex (owner bob), document 7 under acme (owner alice). */
  private record StoredDocument(TenantId tenant, String ownerId) {
  }

  /** A real resolver over a HashMap; {@code declaresTenant} switches {@code tenantOf} on. */
  private static final class DocumentStore implements ResourceResolver<StoredDocument> {
    private final Map<String, StoredDocument> documents = new java.util.HashMap<>();
    private final boolean declaresTenant;
    private final java.util.List<ResourceRef> lookups = new java.util.ArrayList<>();

    DocumentStore(boolean declaresTenant) {
      this.declaresTenant = declaresTenant;
      documents.put("42", new StoredDocument(TenantId.of("globex"), "bob"));
      documents.put("7", new StoredDocument(TenantId.of("acme"), "alice"));
    }

    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<StoredDocument> resolve(String id) {
      return Optional.ofNullable(documents.get(id));
    }

    @Override
    public Optional<StoredDocument> resolve(ResourceRef ref) {
      lookups.add(ref);
      return resolve(ref.resourceId());
    }

    @Override
    public Optional<TenantId> tenantOf(StoredDocument resource) {
      return declaresTenant ? Optional.of(resource.tenant()) : Optional.empty();
    }

    @Override
    public Map<String, Object> attributes(StoredDocument resource) {
      return Map.of("ownerId", resource.ownerId());
    }
  }

  private static DocumentStore registerDocuments(boolean declaresTenant) {
    DocumentStore store = new DocumentStore(declaresTenant);
    eu.jsentinel.jcustos.policy.impl.InMemoryResourceResolverRegistry registry =
        new eu.jsentinel.jcustos.policy.impl.InMemoryResourceResolverRegistry();
    registry.register(store);
    JCustosServiceResolver.setResourceResolverRegistry(registry);
    return store;
  }

  private static PolicyContext ctxFor(String subjectId, Set<String> roles, ResourceRef ref) {
    PolicyContext base = ctxWithSubject(subjectId, roles, Set.of(), Map.of());
    return new PolicyContext(base.accessContext(), base.policyName(), ref);
  }

  @Test
  @DisplayName("SB16: a reference that claims the subject's tenant for a foreign document is denied")
  void sameTenantDeniesForeignDocumentClaimedAsOwn() {
    DocumentStore store = registerDocuments(true);
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    ResourceRef claimed = new ResourceRef("document", "42", TenantId.of("acme"));

    assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("docs.same-tenant").evaluate(ctxFor("alice", Set.of(), claimed)),
        "document 42 is stored under globex; the acme claim of the reference used to decide");
    assertFalse(store.lookups.isEmpty(), "sameTenant must consult the resolver");
    assertEquals(claimed, store.lookups.getFirst(), "the resolver receives the full reference");

    Policy tenantAndOwner = JCustosPolicies.allOf("docs.tenant-and-owner",
        JCustosPolicies.sameTenant("docs.same-tenant"),
        JCustosPolicies.ownerOrAdmin("document", "ownerId"));
    assertInstanceOf(PolicyDecision.Denied.class,
        tenantAndOwner.evaluate(ctxFor("alice", Set.of("ROLE_ADMIN"), claimed)),
        "the acme administrator must not reach the globex document");
  }

  @Test
  @DisplayName("SB16: the subject of the stored tenant is admitted")
  void sameTenantAllowsStoredTenant() {
    registerDocuments(true);
    bindSubjectWithTenant("bob", TenantId.of("globex"));

    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenant("docs.same-tenant").evaluate(
            ctxFor("bob", Set.of(), new ResourceRef("document", "42", TenantId.of("globex")))));
  }

  @Test
  @DisplayName("SB16: a reference the resolver does not know is denied")
  void sameTenantDeniesUnknownDocument() {
    registerDocuments(true);
    bindSubjectWithTenant("alice", TenantId.of("acme"));

    assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("docs.same-tenant").evaluate(
            ctxFor("alice", Set.of(), new ResourceRef("document", "99", TenantId.of("acme")))));
  }

  @Test
  @DisplayName("SB16: without tenantOf the claimed tenant counts under CLAIMED_ALLOWED, never under STORED_REQUIRED")
  void sameTenantClaimedTenantOnlyWhenAllowed() {
    registerDocuments(false);
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    PolicyContext claimed = ctxFor("alice", Set.of(),
        new ResourceRef("document", "42", TenantId.of("acme")));

    // the claimed tenant: the resolver makes no statement, so the reference's tenant is trusted
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenant("docs.same-tenant").evaluate(claimed));
    assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("docs.same-tenant",
            JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY,
            JCustosPolicies.TenantEvidence.STORED_REQUIRED).evaluate(claimed));
  }

  @Test
  @DisplayName("SB16: STORED_REQUIRED denies when no resolver is registered")
  void sameTenantStoredRequiredWithoutResolverDenies() {
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    PolicyContext claimed = ctxFor("alice", Set.of(),
        new ResourceRef("document", "42", TenantId.of("acme")));

    assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("docs.same-tenant",
            JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY,
            JCustosPolicies.TenantEvidence.STORED_REQUIRED).evaluate(claimed));
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenant("docs.same-tenant").evaluate(claimed),
        "CLAIMED_ALLOWED keeps the behaviour of applications without a resolver");
  }

  @Test
  @DisplayName("SB16: with a resolver the stored tenant wins over the ResourceRef and over every attribute")
  void sameTenantStoredTenantWinsOverResourceRef() {
    registerDocuments(true);
    // document 7 is stored under acme; the reference claims globex
    PolicyDecision contradicted = JCustosPolicies.sameTenant("docs.same-tenant").evaluate(
        ctxWithResource("carol", Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "globex",
                JCustosPolicies.RESOURCE_TENANT_KEY, "globex"),
            new ResourceRef("document", "7", TenantId.of("globex"))));
    assertInstanceOf(PolicyDecision.Denied.class, contradicted);

    PolicyDecision matching = JCustosPolicies.sameTenant("docs.same-tenant").evaluate(
        ctxWithResource("alice", Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "acme",
                JCustosPolicies.RESOURCE_TENANT_KEY, "globex"),
            new ResourceRef("document", "7", TenantId.of("acme"))));
    assertInstanceOf(PolicyDecision.Allowed.class, matching);
  }

  @Test
  @DisplayName("SB16: ownerOrAdmin does not resolve the owner through a reference with the wrong tenant")
  void ownerOrAdminDeniesContradictingTenant() {
    registerDocuments(true);
    Policy owner = JCustosPolicies.ownerOrAdmin("document", "ownerId");

    assertInstanceOf(PolicyDecision.Denied.class, owner.evaluate(
        ctxFor("bob", Set.of(), new ResourceRef("document", "42", TenantId.of("acme")))));
    assertInstanceOf(PolicyDecision.Allowed.class, owner.evaluate(
        ctxFor("bob", Set.of(), new ResourceRef("document", "42", TenantId.of("globex")))));
  }

  @Test
  @DisplayName("SB16: without a reference STORED_REQUIRED reads resolved attributes, never access attributes")
  void sameTenantStoredRequiredWithoutReference() {
    Policy stored = JCustosPolicies.sameTenant("docs.same-tenant",
        JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY,
        JCustosPolicies.TenantEvidence.STORED_REQUIRED);
    PolicyContext claimedOnly = ctxWithSubject("alice", Set.of(), Set.of(),
        Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "acme",
            JCustosPolicies.RESOURCE_TENANT_KEY, "acme"));
    assertInstanceOf(PolicyDecision.Denied.class, stored.evaluate(claimedOnly));
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenant("docs.same-tenant").evaluate(claimedOnly));

    PolicyContext resolved = new PolicyContext(claimedOnly.accessContext(), "docs.same-tenant",
        Map.of(JCustosPolicies.RESOURCE_TENANT_KEY, TenantId.of("globex")));
    assertInstanceOf(PolicyDecision.Denied.class, stored.evaluate(resolved),
        "the resolved globex tenant decides against the claimed acme");
    assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("docs.same-tenant").evaluate(resolved),
        "resolved attributes come before access attributes under CLAIMED_ALLOWED as well");
  }

  // ── sameTenant and the DEFAULT fallback (SB69) ──────────────────

  /** Binds {@code subject} with a resolver written as a lambda: {@code tenantFor} stays DEFAULT. */
  private static void bindSubjectWithLambdaResolver(String subject) {
    bindSubjectWithTenant(subject, TenantId.of("unused"));
    SubjectIdResolver<String> lambda = SubjectId::new;
    JCustosServiceResolver.setSubjectIdResolver(lambda);
  }

  @Test
  @DisplayName("SB69: a lambda resolver and a ResourceRef without tenant no longer match")
  void sameTenantDeniesTwoDefaultFallbacks() {
    bindSubjectWithLambdaResolver("alice");
    PolicyContext ctx = ctxFor("alice", Set.of(), new ResourceRef("document", "42"));

    PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("p").evaluate(ctx),
        "both sides fell back to DEFAULT - the policy used to admit every subject of every tenant");
    assertEquals(JCustosPolicies.DEFAULT_TENANT_DENY_REASON, denied.reason());
    assertEquals("tenant could not be established (DEFAULT)", denied.reason());

    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenantAllowingDefault("p").evaluate(ctx),
        "the single-tenant variant keeps the former behaviour");
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenantAllowingDefault("p",
            JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY).evaluate(ctx));
  }

  @Test
  @DisplayName("SB69: a resolver with tenantFor keeps real tenants working")
  void sameTenantRealTenantsUnchanged() {
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    Policy p = JCustosPolicies.sameTenant("p");

    assertInstanceOf(PolicyDecision.Allowed.class, p.evaluate(
        ctxFor("alice", Set.of(), new ResourceRef("document", "42", TenantId.of("acme")))));
    PolicyDecision.Denied foreign = assertInstanceOf(PolicyDecision.Denied.class, p.evaluate(
        ctxFor("alice", Set.of(), new ResourceRef("document", "42", TenantId.of("globex")))));
    assertEquals(JCustosPolicies.TENANT_MISMATCH_DENY_REASON, foreign.reason());

    PolicyDecision.Denied tenantless = assertInstanceOf(PolicyDecision.Denied.class, p.evaluate(
        ctxFor("alice", Set.of(), new ResourceRef("document", "42"))));
    assertEquals(JCustosPolicies.DEFAULT_TENANT_DENY_REASON, tenantless.reason(),
        "a reference built without tenant is named as the cause");
  }

  @Test
  @DisplayName("SB69: an explicit subject tenant 'default' or TenantId.DEFAULT is denied")
  void sameTenantDeniesExplicitDefaultSubject() {
    Policy p = JCustosPolicies.sameTenant("p");
    for (Object explicit : new Object[]{"default", " Default ", "DEFAULT", TenantId.DEFAULT}) {
      PolicyDecision d = p.evaluate(ctxWithResource("alice",
          Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, explicit),
          new ResourceRef("document", "42")));
      PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class, d,
          "subject tenant " + explicit);
      assertEquals(JCustosPolicies.DEFAULT_TENANT_DENY_REASON, denied.reason());
    }
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenantAllowingDefault("p").evaluate(ctxWithResource("alice",
            Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "default"),
            new ResourceRef("document", "42"))),
        "single-tenant applications keep the 'default' attribute");
  }

  @Test
  @DisplayName("SB69: the reserved string never falls through to the resolver's tenant")
  void sameTenantReservedAttributeDoesNotFallThrough() {
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    PolicyDecision d = JCustosPolicies.sameTenant("p").evaluate(ctxWithResource("alice",
        Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "default"),
        new ResourceRef("document", "42", TenantId.of("acme"))));
    assertInstanceOf(PolicyDecision.Denied.class, d,
        "an adapter that claims the reserved tenant is refused, not silently replaced");
  }

  @Test
  @DisplayName("SB69: without a reference DEFAULT on both attribute sides is denied")
  void sameTenantDeniesDefaultAttributesWithoutReference() {
    PolicyContext ctx = ctxWithSubject("alice", Set.of(), Set.of(),
        Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, TenantId.DEFAULT,
            JCustosPolicies.RESOURCE_TENANT_KEY, "default"));
    PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("p").evaluate(ctx));
    assertEquals(JCustosPolicies.DEFAULT_TENANT_DENY_REASON, denied.reason());
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenantAllowingDefault("p").evaluate(ctx));

    PolicyContext acmeVsDefault = ctxWithSubject("alice", Set.of(), Set.of(),
        Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "acme",
            JCustosPolicies.RESOURCE_TENANT_KEY, TenantId.DEFAULT));
    PolicyDecision.Denied resourceSide = assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("p").evaluate(acmeVsDefault));
    assertEquals(JCustosPolicies.DEFAULT_TENANT_DENY_REASON, resourceSide.reason());
  }

  @Test
  @DisplayName("SB69: a stored DEFAULT tenant is denied under STORED_REQUIRED, admitted only by the single-tenant variant")
  void sameTenantStoredDefaultTenant() {
    PolicyContext ctx = new PolicyContext(
        ctxWithSubject("alice", Set.of(), Set.of(),
            Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, TenantId.DEFAULT)).accessContext(),
        "p", Map.of(JCustosPolicies.RESOURCE_TENANT_KEY, TenantId.DEFAULT));
    assertInstanceOf(PolicyDecision.Denied.class, JCustosPolicies.sameTenant("p",
        JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY,
        JCustosPolicies.TenantEvidence.STORED_REQUIRED).evaluate(ctx));
    assertInstanceOf(PolicyDecision.Allowed.class, JCustosPolicies.sameTenantAllowingDefault("p",
        JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY,
        JCustosPolicies.TenantEvidence.STORED_REQUIRED).evaluate(ctx));
  }

  @Test
  @DisplayName("SB69: the DEFAULT check does not consult the resource resolver a second time")
  void sameTenantResolvesStoredTenantOnce() {
    DocumentStore store = registerDocuments(true);
    bindSubjectWithTenant("bob", TenantId.of("globex"));
    assertInstanceOf(PolicyDecision.Allowed.class, JCustosPolicies.sameTenant("p").evaluate(
        ctxFor("bob", Set.of(), new ResourceRef("document", "42", TenantId.of("globex")))));
    assertEquals(1, store.lookups.size());
  }

  // ── sameTenant: the subject-tenant attribute against the resolver (SC062) ──

  private static PolicyContext ctxWithSubjectTenant(Object subjectTenant, ResourceRef ref) {
    return ctxWithResource("alice", Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, subjectTenant), ref);
  }

  @Test
  @DisplayName("SC062: an attribute contradicting the resolver's real tenant is denied by every variant")
  void sameTenantDeniesSubjectAttributeContradictingResolver() {
    registerDocuments(true);
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    PolicyContext foreign = ctxWithSubjectTenant("globex",
        new ResourceRef("document", "42", TenantId.of("globex")));

    for (Policy p : new Policy[]{
        JCustosPolicies.sameTenant("p"),
        JCustosPolicies.sameTenant("p", JCustosPolicies.SUBJECT_TENANT_KEY,
            JCustosPolicies.RESOURCE_TENANT_KEY, JCustosPolicies.TenantEvidence.STORED_REQUIRED),
        JCustosPolicies.sameTenantAllowingDefault("p")}) {
      PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class,
          p.evaluate(foreign),
          "alice of acme names globex in the request - the attribute used to override the resolver");
      assertEquals(JCustosPolicies.SUBJECT_TENANT_CONFLICT_DENY_REASON, denied.reason());
    }
    assertEquals("subject tenant attribute contradicts the resolved subject tenant",
        JCustosPolicies.SUBJECT_TENANT_CONFLICT_DENY_REASON);
  }

  @Test
  @DisplayName("SC062: an attribute agreeing with the resolver keeps granting")
  void sameTenantAgreeingSubjectAttributeGrants() {
    registerDocuments(true);
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    PolicyContext own = ctxWithSubjectTenant("acme",
        new ResourceRef("document", "7", TenantId.of("acme")));

    assertInstanceOf(PolicyDecision.Allowed.class, JCustosPolicies.sameTenant("p").evaluate(own));
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.sameTenantAllowingDefault("p").evaluate(own));
  }

  @Test
  @DisplayName("SC062: a TenantId attribute is checked like a String attribute")
  void sameTenantDeniesContradictingTenantIdAttribute() {
    registerDocuments(true);
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("p").evaluate(ctxWithSubjectTenant(TenantId.of("globex"),
            new ResourceRef("document", "42", TenantId.of("globex")))));
    assertEquals(JCustosPolicies.SUBJECT_TENANT_CONFLICT_DENY_REASON, denied.reason());
  }

  @Test
  @DisplayName("SC062: a resolver answering DEFAULT leaves the decision to the attribute")
  void sameTenantDefaultResolverKeepsAttribute() {
    registerDocuments(true);
    bindSubjectWithLambdaResolver("alice");

    assertInstanceOf(PolicyDecision.Allowed.class, JCustosPolicies.sameTenant("p").evaluate(
        ctxWithSubjectTenant("acme", new ResourceRef("document", "7", TenantId.of("acme")))),
        "RestSecurity.bootstrap() and lambda resolvers rely on the attribute");
    PolicyDecision.Denied foreign = assertInstanceOf(PolicyDecision.Denied.class,
        JCustosPolicies.sameTenant("p").evaluate(ctxWithSubjectTenant("acme",
            new ResourceRef("document", "42", TenantId.of("globex")))));
    assertEquals(JCustosPolicies.TENANT_MISMATCH_DENY_REASON, foreign.reason());
  }

  @Test
  @DisplayName("SC062: without a resolver and without a bound subject the attribute decides as before")
  void sameTenantAttributeWithoutResolver() {
    registerDocuments(true);
    assertInstanceOf(PolicyDecision.Allowed.class, JCustosPolicies.sameTenant("p").evaluate(
        ctxWithSubjectTenant("acme", new ResourceRef("document", "7", TenantId.of("acme")))));
  }

  @Test
  @DisplayName("SC062: without an attribute the resolver path is unchanged")
  void sameTenantResolverPathWithoutAttribute() {
    registerDocuments(true);
    bindSubjectWithTenant("alice", TenantId.of("acme"));
    Policy p = JCustosPolicies.sameTenant("p");
    assertInstanceOf(PolicyDecision.Denied.class, p.evaluate(ctxWithResource("alice", Map.of(),
        new ResourceRef("document", "42", TenantId.of("globex")))));
    assertInstanceOf(PolicyDecision.Allowed.class, p.evaluate(ctxWithResource("alice", Map.of(),
        new ResourceRef("document", "7", TenantId.of("acme")))));
  }

  @Test
  @DisplayName("SB69: sameTenantAllowingDefault keeps the key check")
  void sameTenantAllowingDefaultRejectsEqualKeys() {
    assertThrows(IllegalArgumentException.class,
        () -> JCustosPolicies.sameTenantAllowingDefault("p", "tenantId", "tenantId"));
  }

  // ── requireStepUp / requireMfa ──────────────────────────────────

  @Test
  @DisplayName("requireMfa always returns StepUpRequired with the MFA method")
  void requireMfaAlwaysStepsUp() {
    Policy p = JCustosPolicies.requireMfa("sensitive.mfa");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of("ROLE_ADMIN"), Set.of(), Map.of()));
    PolicyDecision.StepUpRequired step = assertInstanceOf(PolicyDecision.StepUpRequired.class, d);
    assertEquals(PolicyDecision.StepUpMethod.MFA, step.method());
  }

  // ── anyRoleOrPermission ─────────────────────────────────────────

  @Test
  @DisplayName("anyRoleOrPermission grants on role match")
  void anyRoleOrPermissionRoleMatch() {
    Policy p = JCustosPolicies.anyRoleOrPermission("doc.editor",
        Set.of("ROLE_EDITOR"), Set.of("doc:write"));
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of("ROLE_EDITOR"), Set.of(), Map.of()));
    assertInstanceOf(PolicyDecision.Allowed.class, d);
  }

  @Test
  @DisplayName("anyRoleOrPermission grants on permission match")
  void anyRoleOrPermissionPermissionMatch() {
    Policy p = JCustosPolicies.anyRoleOrPermission("doc.editor",
        Set.of("ROLE_EDITOR"), Set.of("doc:write"));
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of("ROLE_USER"),
        Set.of("doc:write"), Map.of()));
    assertInstanceOf(PolicyDecision.Allowed.class, d);
  }

  @Test
  @DisplayName("anyRoleOrPermission denies on no match")
  void anyRoleOrPermissionNoMatch() {
    Policy p = JCustosPolicies.anyRoleOrPermission("doc.editor",
        Set.of("ROLE_EDITOR"), Set.of("doc:write"));
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of("ROLE_USER"),
        Set.of("doc:read"), Map.of()));
    assertInstanceOf(PolicyDecision.Denied.class, d);
  }

  @Test
  @DisplayName("anyRoleOrPermission rejects empty roles AND empty permissions")
  void anyRoleOrPermissionEmpty() {
    assertThrows(IllegalArgumentException.class, () ->
        JCustosPolicies.anyRoleOrPermission("x", Set.of(), Set.of()));
  }

  // ── ipAllowList ─────────────────────────────────────────────────

  @Test
  @DisplayName("ipAllowList grants for IPs inside the CIDR")
  void ipAllowListInside() {
    Policy p = JCustosPolicies.ipAllowList("intranet", "clientAddress", "10.0.0.0/8");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(),
        Map.of("clientAddress", "10.20.30.40")));
    assertInstanceOf(PolicyDecision.Allowed.class, d);
  }

  @Test
  @DisplayName("ipAllowList denies for IPs outside any CIDR")
  void ipAllowListOutside() {
    Policy p = JCustosPolicies.ipAllowList("intranet", "clientAddress",
        "10.0.0.0/8", "192.168.0.0/16");
    PolicyDecision d = p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(),
        Map.of("clientAddress", "8.8.8.8")));
    assertInstanceOf(PolicyDecision.Denied.class, d);
  }

  @Test
  @DisplayName("ipAllowList denies when attribute is missing or non-string")
  void ipAllowListMissing() {
    Policy p = JCustosPolicies.ipAllowList("intranet", "clientAddress", "10.0.0.0/8");
    assertInstanceOf(PolicyDecision.Denied.class,
        p.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  // ── allOf / anyOf combinators ──────────────────────────────────

  @Test
  @DisplayName("allOf passes only if every child policy allows")
  void allOfHappy() {
    Policy alwaysAllow = Policy.named("ok1").allowIf(c -> true).deny("never").build();
    Policy alsoAllow = Policy.named("ok2").allowIf(c -> true).deny("never").build();
    Policy combined = JCustosPolicies.allOf("combined.all", alwaysAllow, alsoAllow);
    assertInstanceOf(PolicyDecision.Allowed.class,
        combined.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  @Test
  @DisplayName("allOf denies if any child policy denies")
  void allOfShortCircuitsOnDeny() {
    Policy allow = Policy.named("ok").allowIf(c -> true).deny("never").build();
    Policy deny = Policy.named("nope").allowIf(c -> false).deny("always").build();
    Policy combined = JCustosPolicies.allOf("combined.all", allow, deny);
    assertInstanceOf(PolicyDecision.Denied.class,
        combined.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  @Test
  @DisplayName("anyOf grants if at least one child allows")
  void anyOfShortCircuitsOnAllow() {
    Policy deny = Policy.named("nope").allowIf(c -> false).deny("always").build();
    Policy allow = Policy.named("ok").allowIf(c -> true).deny("never").build();
    Policy combined = JCustosPolicies.anyOf("combined.any", deny, allow);
    assertInstanceOf(PolicyDecision.Allowed.class,
        combined.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  @Test
  @DisplayName("anyOf denies if every child denies")
  void anyOfAllDeny() {
    Policy deny1 = Policy.named("n1").allowIf(c -> false).deny("always").build();
    Policy deny2 = Policy.named("n2").allowIf(c -> false).deny("always").build();
    Policy combined = JCustosPolicies.anyOf("combined.any", deny1, deny2);
    assertInstanceOf(PolicyDecision.Denied.class,
        combined.evaluate(ctxWithSubject("alice", Set.of(), Set.of(), Map.of())));
  }

  @Test
  @DisplayName("allOf / anyOf reject empty children")
  void combinatorsRejectEmpty() {
    assertThrows(IllegalArgumentException.class, () -> JCustosPolicies.allOf("x"));
    assertThrows(IllegalArgumentException.class, () -> JCustosPolicies.anyOf("x"));
  }

  // ── ER39 (CWE-684): combinators pass the child's decision on ──────

  private static Policy allowing(String name) {
    return Policy.named(name).allowIf(c -> true).deny("never").build();
  }

  private static Policy denying(String name, String reason) {
    return Policy.named(name).allowIf(c -> false).deny(reason).build();
  }

  private static Policy adminOnly() {
    return Policy.named("admin-only")
        .allowIf(SubjectPredicates.hasRole("ROLE_ADMIN"))
        .deny("must be ROLE_ADMIN")
        .build();
  }

  private static PolicyContext admin() {
    return ctxWithSubject("alice", Set.of("ROLE_ADMIN"), Set.of(), Map.of());
  }

  @Test
  @DisplayName("ER39: allOf(p, requireMfa, hasRole) answers the child's StepUpRequired(MFA)")
  void allOfPassesStepUpOn() {
    Policy combined = JCustosPolicies.allOf("combined.mfa",
        allowing("ok"), JCustosPolicies.requireMfa("mfa"), adminOnly());

    PolicyDecision.StepUpRequired stepUp =
        assertInstanceOf(PolicyDecision.StepUpRequired.class, combined.evaluate(admin()));
    assertEquals(PolicyDecision.StepUpMethod.MFA, stepUp.method());
    assertEquals("Multi-factor authentication required", stepUp.reason());
    assertEquals(Optional.empty(), stepUp.requirement());
  }

  @Test
  @DisplayName("ER39: allOf keeps the requirement of a fresh-proof child")
  void allOfKeepsFreshProofRequirement() {
    StepUpRequirement requirement =
        StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE);
    Policy combined = JCustosPolicies.allOf("combined.fresh",
        adminOnly(), JCustosPolicies.requireFreshProof("fresh", requirement));

    PolicyDecision.StepUpRequired stepUp =
        assertInstanceOf(PolicyDecision.StepUpRequired.class, combined.evaluate(admin()));
    assertEquals(Optional.of(requirement), stepUp.requirement());
    assertEquals(StepUpRequirement.METHOD_HARDWARE, stepUp.methodToken());
  }

  @Test
  @DisplayName("ER39: allOf answers the reason of the first denying child")
  void allOfKeepsDenyReason() {
    Policy combined = JCustosPolicies.allOf("combined.all",
        allowing("ok"), denying("first", "first refusal"), denying("second", "second refusal"));

    PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class,
        combined.evaluate(admin()));
    assertEquals("first refusal", denied.reason());
  }

  @Test
  @DisplayName("ER39-D1: in allOf a Denied takes precedence over an earlier StepUpRequired")
  void allOfDenyBeatsStepUp() {
    PolicyContext user = ctxWithSubject("bob", Set.of("ROLE_USER"), Set.of(), Map.of());

    Policy stepUpFirst = JCustosPolicies.allOf("combined.order1",
        JCustosPolicies.requireMfa("mfa"), adminOnly());
    Policy denyFirst = JCustosPolicies.allOf("combined.order2",
        adminOnly(), JCustosPolicies.requireMfa("mfa"));

    for (Policy combined : new Policy[]{stepUpFirst, denyFirst}) {
      PolicyDecision.Denied denied = assertInstanceOf(PolicyDecision.Denied.class,
          combined.evaluate(user), combined.name());
      assertEquals("must be ROLE_ADMIN", denied.reason(), combined.name());
    }
  }

  @Test
  @DisplayName("ER39: allOf answers the first of several StepUpRequired children")
  void allOfFirstStepUpWins() {
    Policy combined = JCustosPolicies.allOf("combined.two-step-ups",
        JCustosPolicies.requireStepUp("reauth", PolicyDecision.StepUpMethod.REAUTH, "sign in again"),
        JCustosPolicies.requireMfa("mfa"));

    PolicyDecision.StepUpRequired stepUp =
        assertInstanceOf(PolicyDecision.StepUpRequired.class, combined.evaluate(admin()));
    assertEquals(PolicyDecision.StepUpMethod.REAUTH, stepUp.method());
    assertEquals("sign in again", stepUp.reason());
  }

  @Test
  @DisplayName("ER39: allOf evaluates each child once and stops at the first Denied")
  void allOfEvaluatesChildrenOnce() {
    int[] calls = new int[3];
    Policy first = Policy.named("c1").allowIf(c -> ++calls[0] > 0).build();
    Policy second = Policy.named("c2").allowIf(c -> ++calls[1] < 0).deny("no").build();
    Policy third = Policy.named("c3").allowIf(c -> ++calls[2] > 0).build();

    JCustosPolicies.allOf("combined.count", first, second, third).evaluate(admin());

    assertEquals(1, calls[0]);
    assertEquals(1, calls[1]);
    assertEquals(0, calls[2], "after a Denied no further child is evaluated");
  }

  @Test
  @DisplayName("ER39-D2: anyOf(deny, requireMfa) answers the child's StepUpRequired")
  void anyOfPassesStepUpOn() {
    Policy combined = JCustosPolicies.anyOf("combined.any",
        denying("nope", "always"), JCustosPolicies.requireMfa("mfa"));

    PolicyDecision.StepUpRequired stepUp =
        assertInstanceOf(PolicyDecision.StepUpRequired.class, combined.evaluate(admin()));
    assertEquals(PolicyDecision.StepUpMethod.MFA, stepUp.method());
  }

  @Test
  @DisplayName("ER39-D2: anyOf prefers an allowing child to a step-up child")
  void anyOfAllowBeatsStepUp() {
    Policy combined = JCustosPolicies.anyOf("combined.any",
        JCustosPolicies.requireMfa("mfa"), allowing("ok"));

    PolicyDecision.Allowed allowed =
        assertInstanceOf(PolicyDecision.Allowed.class, combined.evaluate(admin()));
    assertEquals("policy 'combined.any' allow", allowed.reason());
  }

  @Test
  @DisplayName("ER39: anyOf with only denying children keeps the generic reason")
  void anyOfAllDenyKeepsReason() {
    Policy combined = JCustosPolicies.anyOf("combined.any",
        denying("n1", "one"), denying("n2", "two"));

    PolicyDecision.Denied denied =
        assertInstanceOf(PolicyDecision.Denied.class, combined.evaluate(admin()));
    assertEquals(CompositePolicy.ANY_OF_DENY_REASON, denied.reason());
  }

  @Test
  @DisplayName("ER39: allOf answers Allowed with the combined policy's name")
  void allOfAllowedReason() {
    PolicyDecision.Allowed allowed = assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.allOf("combined.all", allowing("a"), allowing("b")).evaluate(admin()));
    assertEquals("policy 'combined.all' allow", allowed.reason());
  }

  @Test
  @DisplayName("ER39: combinators reject null children and a null context")
  void combinatorsRejectNulls() {
    assertThrows(NullPointerException.class,
        () -> JCustosPolicies.allOf("x", allowing("a"), null));
    assertThrows(NullPointerException.class,
        () -> JCustosPolicies.anyOf("x", null, allowing("a")));
    assertThrows(IllegalArgumentException.class,
        () -> JCustosPolicies.allOf(" ", allowing("a")));
    assertThrows(NullPointerException.class,
        () -> JCustosPolicies.allOf("x", allowing("a")).evaluate(null));
  }

  @Test
  @DisplayName("ER39 / JS-SEC-157: anonymous() opens a combined policy, its children's flags do not")
  void anonymousCombinedPolicy() {
    Policy openChild = JCustosPolicies.anonymous(allowing("open"));
    Policy combined = JCustosPolicies.allOf("combined.all", openChild);
    assertFalse(combined.allowsAnonymous(), "a child's opt-in does not open the combination");

    Policy opened = JCustosPolicies.anonymous(combined);
    assertTrue(opened.allowsAnonymous());
    assertEquals("combined.all", opened.name());
    assertInstanceOf(PolicyDecision.Allowed.class, opened.evaluate(admin()));
    assertFalse(combined.allowsAnonymous(), "anonymous() returns a copy");

    Policy openedAny = JCustosPolicies.anonymous(JCustosPolicies.anyOf("combined.any",
        denying("nope", "always"), JCustosPolicies.requireMfa("mfa")));
    assertTrue(openedAny.allowsAnonymous());
    assertInstanceOf(PolicyDecision.StepUpRequired.class, openedAny.evaluate(admin()),
        "the copy keeps the combination mode");
  }

  // ── helpers ─────────────────────────────────────────────────────

  private static PolicyContext ctxWithSubject(String subjectId,
                                              Set<String> roles,
                                              Set<String> permissions,
                                              Map<String, Object> attributes) {
    JCustosSubject subject = new JCustosSubject(
        subjectId,
        subjectId,
        toRoleNames(roles),
        toPermissionNames(permissions));
    AccessContext ac = new AccessContext(
        Optional.of(subject),
        "test",
        "test-resource",
        "evaluate",
        attributes == null ? Map.of() : new LinkedHashMap<>(attributes));
    return new PolicyContext(ac, "test-policy");
  }

  private static Set<RoleName> toRoleNames(Set<String> roles) {
    java.util.LinkedHashSet<RoleName> out = new java.util.LinkedHashSet<>();
    for (String r : roles) out.add(new RoleName(r));
    return out;
  }

  private static Set<PermissionName> toPermissionNames(Set<String> perms) {
    java.util.LinkedHashSet<PermissionName> out = new java.util.LinkedHashSet<>();
    for (String p : perms) out.add(new PermissionName(p));
    return out;
  }
}
