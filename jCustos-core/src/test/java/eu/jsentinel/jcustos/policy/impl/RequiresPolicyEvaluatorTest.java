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
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.ContextPredicates;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.PolicyDecisions;
import eu.jsentinel.jcustos.policy.api.ResourcePredicates;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.annotation.Annotation;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RequiresPolicyEvaluatorTest {

  private InMemoryPolicyRegistry registry;
  private RecordingAuditSink auditSink;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    registry = new InMemoryPolicyRegistry();
    JCustosServiceResolver.setPolicyRegistry(registry);
    auditSink = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(auditSink);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  private static AccessContext ctxWithSubject(JCustosSubject subject) {
    return new AccessContext(
        Optional.of(subject), "rest-endpoint", "/documents", "read", Map.of());
  }

  private static AccessContext anonymousCtx() {
    return new AccessContext(
        Optional.empty(), "rest-endpoint", "/documents", "read", Map.of());
  }

  private static RequiresPolicy annotationFor(String policyName) {
    return new RequiresPolicy() {
      @Override
      public Class<? extends Annotation> annotationType() {
        return RequiresPolicy.class;
      }

      @Override
      public String value() {
        return policyName;
      }
    };
  }

  @Test
  @DisplayName("Allowed → Granted and emits PolicyEvaluated(Allowed)")
  void allowedDecisionGrantsAndAuditsAllowed() {
    registry.register(Policy.named("p")
        .allowIf(SubjectPredicates.hasRole("ADMIN"))
        .deny("must be ADMIN")
        .build());

    JCustosSubject admin = new JCustosSubject(
        "u-admin", "admin", Set.of(new RoleName("ADMIN")), Set.of());

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(admin), annotationFor("p"));

    assertInstanceOf(AuthorizationDecision.Granted.class, decision);
    PolicyEvaluated audit = auditSink.singlePolicyEvent();
    assertEquals("u-admin", audit.subjectId());
    assertEquals("p", audit.policyName());
    assertEquals("Allowed", audit.decision());
  }

  @Test
  @DisplayName("Denied → Forbidden(reason) and emits PolicyEvaluated(Denied)")
  void deniedDecisionForbidsAndAuditsDenied() {
    registry.register(Policy.named("p")
        .allowIf(SubjectPredicates.hasRole("ADMIN"))
        .deny("must be ADMIN")
        .build());

    JCustosSubject user = new JCustosSubject(
        "u-user", "user", Set.of(new RoleName("USER")), Set.of());

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(user), annotationFor("p"));

    AuthorizationDecision.Forbidden forbidden =
        assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
    assertEquals("must be ADMIN", forbidden.reason());

    PolicyEvaluated audit = auditSink.singlePolicyEvent();
    assertEquals("u-user", audit.subjectId());
    assertEquals("Denied", audit.decision());
    assertEquals("must be ADMIN", audit.reason());
  }

  @Test
  @DisplayName("JS-SEC-157: anonymous subject → Unauthenticated(no-subject), audited with empty subjectId")
  void anonymousSubjectAudited() {
    registry.register(Policy.named("p")
        .allowIf(SubjectPredicates.hasRole("ADMIN"))
        .deny("must be ADMIN")
        .build());

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("p"));

    // Up to 00.83.00 this was Forbidden: the policy ran with an empty subject. A missing
    // subject is a missing authentication, whatever the policy would have said.
    AuthorizationDecision.Unauthenticated unauthenticated =
        assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision);
    assertEquals(RequiresPolicyEvaluator.REASON_NO_SUBJECT, unauthenticated.reason());

    PolicyEvaluated audit = auditSink.singlePolicyEvent();
    // JCustosSubject is absent, subjectId reflects that.
    assertNull(audit.subjectId());
    assertEquals("p", audit.policyName());
    assertEquals("Denied", audit.decision());
    assertEquals(RequiresPolicyEvaluator.REASON_NO_SUBJECT, audit.reason());
  }

  // ── JS-SEC-157 (CWE-306, CWE-684): policy paths require authentication ──

  /** 12:00 UTC, inside the window of {@link #businessHours()}. */
  private static final Clock NOON = Clock.fixed(Instant.parse("2026-11-10T12:00:00Z"), ZoneOffset.UTC);

  private static Policy businessHours() {
    return JCustosPolicies.timeWindow(
        "business-hours", LocalTime.of(9, 0), LocalTime.of(17, 0), ZoneOffset.UTC, NOON);
  }

  private static AccessContext ctxFromAddress(Optional<JCustosSubject> subject, String address) {
    return new AccessContext(
        subject, "rest-endpoint", "/reports", "read", Map.of("clientAddress", address));
  }

  @Test
  @DisplayName("JS-SEC-157: timeWindow inside the window grants no anonymous request")
  void timeWindowDoesNotGrantAnonymously() {
    registry.register(businessHours());

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("business-hours"));

    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision);
  }

  @Test
  @DisplayName("JS-SEC-157: ipAllowList with a matching address grants no anonymous request")
  void ipAllowListDoesNotGrantAnonymously() {
    registry.register(JCustosPolicies.ipAllowList("office", "clientAddress", "10.0.0.0/8"));

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(ctxFromAddress(Optional.empty(), "10.66.66.66"), annotationFor("office"));

    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision);
  }

  @Test
  @DisplayName("JS-SEC-157: without a subject the policy is not consulted at all")
  void anonymousRequestDoesNotEvaluateThePolicy() {
    AtomicInteger evaluations = new AtomicInteger();
    registry.register(Policy.named("p")
        .allowIf(c -> {
          evaluations.incrementAndGet();
          return true;
        })
        .build());

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("p"));

    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision);
    assertEquals(0, evaluations.get(), "an anonymous request must not reach the predicates");
  }

  @Test
  @DisplayName("JS-SEC-157: with a subject the subject-free policies decide as before")
  void subjectFreePoliciesUnchangedWithSubject() {
    registry.register(businessHours());
    registry.register(JCustosPolicies.ipAllowList("office", "clientAddress", "10.0.0.0/8"));
    JCustosSubject user = new JCustosSubject("u-1", "user", Set.of(), Set.of());

    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(user), annotationFor("business-hours")));
    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(ctxFromAddress(Optional.of(user), "10.1.2.3"), annotationFor("office")));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, new RequiresPolicyEvaluator()
        .evaluate(ctxFromAddress(Optional.of(user), "203.0.113.50"), annotationFor("office")));
  }

  @Test
  @DisplayName("JS-SEC-157: a policy that opted in through JCustosPolicies.anonymous grants anonymously")
  void optInThroughWrapperGrantsAnonymously() {
    registry.register(JCustosPolicies.anonymous(businessHours()));
    registry.register(JCustosPolicies.anonymous(
        JCustosPolicies.ipAllowList("office", "clientAddress", "10.0.0.0/8")));

    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("business-hours")));
    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(ctxFromAddress(Optional.empty(), "10.1.2.3"), annotationFor("office")));
    // opted in means "evaluated", not "granted": outside the allow-list the policy still denies
    assertInstanceOf(AuthorizationDecision.Forbidden.class, new RequiresPolicyEvaluator()
        .evaluate(ctxFromAddress(Optional.empty(), "203.0.113.50"), annotationFor("office")));
  }

  @Test
  @DisplayName("JS-SEC-157: a policy that opted in through PolicyBuilder.allowAnonymous grants anonymously")
  void optInThroughBuilderGrantsAnonymously() {
    registry.register(Policy.named("status.public").allowIf(c -> true).allowAnonymous().build());

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("status.public"));

    assertInstanceOf(AuthorizationDecision.Granted.class, decision);
    assertEquals("Allowed", auditSink.singlePolicyEvent().decision());
  }

  @Test
  @DisplayName("JS-SEC-157: the opt-in is explicit — default false, the wrapper copies and leaves the original closed")
  void optInIsExplicit() {
    Policy closed = businessHours();
    Policy open = JCustosPolicies.anonymous(closed);

    assertFalse(closed.allowsAnonymous(), "a shipped subject-free policy is not anonymous by default");
    assertTrue(open.allowsAnonymous());
    assertEquals(closed.name(), open.name());
    assertFalse(Policy.named("p").allowIf(c -> true).build().allowsAnonymous());
    assertFalse(registry.allowsAnonymous("not-registered"), "an unknown policy never allows anonymous");
  }

  @Test
  @DisplayName("SL024: the anonymous flag and the rules come from the same policy instance")
  void anonymousFlagAndRulesComeFromOnePolicy() {
    // an anonymous status policy that never grants, exchanged right after the first lookup for
    // an authenticated-only policy that grants everybody: the flag of the first must not open
    // the rules of the second to an anonymous request
    Policy anonymousClosed = Policy.named("status").allowIf(c -> false).deny("closed")
        .allowAnonymous().build();
    Policy authenticatedOpen = Policy.named("status").allowIf(c -> true).build();
    InMemoryPolicyRegistry backing = new InMemoryPolicyRegistry();
    backing.register(anonymousClosed);
    JCustosServiceResolver.setPolicyRegistry(
        new ExchangingPolicyRegistry(backing, authenticatedOpen));

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("status"));

    // the registry's own answer, asked after the exchange, refuses as well: fail closed
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision,
        "the rules of the authenticated-only policy never meet the anonymous request");
    assertSame(authenticatedOpen, backing.find("status").orElseThrow(),
        "the exchange did happen during the evaluation");
  }

  @Test
  @DisplayName("SL024: both instances opt in - the rules of the instance read once decide")
  void rulesComeFromThePolicyReadOnce() {
    Policy anonymousClosed = Policy.named("status").allowIf(c -> false).deny("closed")
        .allowAnonymous().build();
    Policy anonymousOpen = Policy.named("status").allowIf(c -> true).allowAnonymous().build();
    InMemoryPolicyRegistry backing = new InMemoryPolicyRegistry();
    backing.register(anonymousClosed);
    JCustosServiceResolver.setPolicyRegistry(new ExchangingPolicyRegistry(backing, anonymousOpen));

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("status"));

    assertInstanceOf(AuthorizationDecision.Forbidden.class, decision,
        "the policy read before the exchange decides, not the one exchanged in meanwhile");
    assertSame(anonymousOpen, backing.find("status").orElseThrow());
  }

  @Test
  @DisplayName("SL024: a registry whose find knows nothing keeps evaluating by name")
  void registryWithoutFindStillEvaluatesByName() {
    JCustosServiceResolver.setPolicyRegistry(new NameOnlyPolicyRegistry());
    JCustosSubject user = new JCustosSubject("u-1", "user", Set.of(), Set.of());

    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(user), annotationFor("external")));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("external")));
  }

  @Test
  @DisplayName("SL024: a registry that refuses anonymous evaluation keeps an opted-in, found "
      + "policy closed to anonymous requests")
  void registryRefusalOfAnonymousIsHonoured() {
    // a subject-free policy that grants everybody and opted in: only the registry's own
    // allow-list stands between it and an anonymous caller (the JS-SEC-157 case)
    InMemoryPolicyRegistry backing = new InMemoryPolicyRegistry();
    backing.register(JCustosPolicies.anonymous(
        Policy.named("status").allowIf(c -> true).build()));
    JCustosServiceResolver.setPolicyRegistry(new AnonymousAllowListRegistry(backing, Set.of()));

    AuthorizationDecision anonymous = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("status"));
    AuthorizationDecision.Unauthenticated refused =
        assertInstanceOf(AuthorizationDecision.Unauthenticated.class, anonymous);
    assertEquals(RequiresPolicyEvaluator.REASON_NO_SUBJECT, refused.reason());

    JCustosSubject user = new JCustosSubject("u-1", "user", Set.of(), Set.of());
    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(user), annotationFor("status")));

    // on the registry's allow-list the found policy's own opt-in applies again
    JCustosServiceResolver.setPolicyRegistry(
        new AnonymousAllowListRegistry(backing, Set.of("status")));
    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("status")));
  }

  @Test
  @DisplayName("SL024: a registry on the allow-list does not open a policy that did not opt in")
  void registryAllowListDoesNotOpenAPolicy() {
    InMemoryPolicyRegistry backing = new InMemoryPolicyRegistry();
    backing.register(Policy.named("status").allowIf(c -> true).build());
    JCustosServiceResolver.setPolicyRegistry(
        new AnonymousAllowListRegistry(backing, Set.of("status")));

    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("status")));
  }

  @Test
  @DisplayName("SL024: a policy found through find is evaluated directly; the registry's "
      + "evaluate(name, ctx) is not called")
  void foundPolicyBypassesRegistryEvaluate() {
    InMemoryPolicyRegistry backing = new InMemoryPolicyRegistry();
    backing.register(Policy.named("p").allowIf(c -> true).build());
    AnonymousAllowListRegistry registry = new AnonymousAllowListRegistry(backing, Set.of());
    JCustosServiceResolver.setPolicyRegistry(registry);
    JCustosSubject user = new JCustosSubject("u-1", "user", Set.of(), Set.of());

    assertInstanceOf(AuthorizationDecision.Granted.class, new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(user), annotationFor("p")));
    assertEquals(0, registry.evaluations, "the contract of 00.87.00: find(..) decides");
  }

  @Test
  @DisplayName("JS-SEC-157: an unknown policy answers an anonymous request with Unauthenticated")
  void unknownPolicyAnonymousIsUnauthenticated() {
    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(anonymousCtx(), annotationFor("missing"));

    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision);
  }

  @Test
  @DisplayName("unknown policy → Forbidden(\"unknown policy: ...\") and emits PolicyEvaluated(Denied)")
  void unknownPolicyDeniesGracefully() {
    // JS-SEC-157: evaluated with a subject - an anonymous request no longer reaches the lookup.
    JCustosSubject user = new JCustosSubject("u-user", "user", Set.of(), Set.of());
    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(user), annotationFor("missing"));

    AuthorizationDecision.Forbidden forbidden =
        assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
    assertEquals("unknown policy: missing", forbidden.reason());

    PolicyEvaluated audit = auditSink.singlePolicyEvent();
    assertEquals("missing", audit.policyName());
    assertEquals("Denied", audit.decision());
    assertEquals("unknown policy: missing", audit.reason());
  }

  @Test
  @DisplayName("StepUpRequired is bridged to AuthorizationDecision.StepUpRequired with method + reason")
  void stepUpBridgedToTypedStepUp() {
    registry.register(Policy.named("p")
        .stepUpRequiredIf(c -> true, PolicyDecision.StepUpMethod.MFA, "needs mfa")
        .build());
    JCustosSubject user = new JCustosSubject(
        "u-1", "u-1", Set.of(), Set.of(new PermissionName("any")));

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(user), annotationFor("p"));

    AuthorizationDecision.StepUpRequired stepUp = assertInstanceOf(
        AuthorizationDecision.StepUpRequired.class, decision);
    assertEquals("needs mfa", stepUp.reason());
    assertEquals("MFA", stepUp.method());

    PolicyEvaluated audit = auditSink.singlePolicyEvent();
    assertEquals("StepUpRequired", audit.decision());
    assertTrue(audit.reason().startsWith("MFA"));
  }

  @Test
  @DisplayName("ResourceRef from AccessContext.attributes is promoted into PolicyContext")
  void resourceRefIsPromoted() {
    eu.jsentinel.jcustos.policy.api.ResourceRef expectedRef =
        new eu.jsentinel.jcustos.policy.api.ResourceRef("document", "42");
    AccessContext ctx = new AccessContext(
        Optional.of(new JCustosSubject("u-1", "u-1", Set.of(), Set.of())),
        "rest-endpoint",
        "/documents/42",
        "read",
        Map.of(
            eu.jsentinel.jcustos.policy.api.ResourceRef.ATTRIBUTE_KEY,
            expectedRef));

    java.util.concurrent.atomic.AtomicReference<
        eu.jsentinel.jcustos.policy.api.PolicyContext> captured =
        new java.util.concurrent.atomic.AtomicReference<>();
    registry.register(eu.jsentinel.jcustos.policy.api.Policy.named("p")
        .allowIf(policyCtx -> {
          captured.set(policyCtx);
          return true;
        })
        .build());

    new RequiresPolicyEvaluator().evaluate(ctx, annotationFor("p"));

    eu.jsentinel.jcustos.policy.api.PolicyContext seen = captured.get();
    assertEquals(expectedRef, seen.resourceRef().orElseThrow());
  }

  @Test
  @DisplayName("non-ResourceRef attribute value is ignored, resourceRef stays empty")
  void nonResourceRefAttributeIgnored() {
    // JS-SEC-157: needs a subject, otherwise the capturing predicate is never reached.
    AccessContext ctx = new AccessContext(
        Optional.of(new JCustosSubject("u-1", "u-1", Set.of(), Set.of())),
        "rest-endpoint",
        "/x",
        "read",
        Map.of(
            eu.jsentinel.jcustos.policy.api.ResourceRef.ATTRIBUTE_KEY,
            "not-a-ref"));

    java.util.concurrent.atomic.AtomicReference<
        eu.jsentinel.jcustos.policy.api.PolicyContext> captured =
        new java.util.concurrent.atomic.AtomicReference<>();
    registry.register(eu.jsentinel.jcustos.policy.api.Policy.named("p")
        .allowIf(policyCtx -> {
          captured.set(policyCtx);
          return true;
        })
        .build());

    new RequiresPolicyEvaluator().evaluate(ctx, annotationFor("p"));

    assertTrue(captured.get().resourceRef().isEmpty());
  }

  // ── SB16: resolved resource attributes ─────────────────────────

  /** Document 42 is stored under globex (owner bob). */
  private static final class TenantDocuments implements ResourceResolver<String[]> {
    private final List<ResourceRef> lookups = new ArrayList<>();

    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<String[]> resolve(String id) {
      return "42".equals(id) ? Optional.of(new String[]{"globex", "bob"}) : Optional.empty();
    }

    @Override
    public Optional<String[]> resolve(ResourceRef ref) {
      lookups.add(ref);
      return resolve(ref.resourceId());
    }

    @Override
    public Optional<TenantId> tenantOf(String[] resource) {
      return Optional.of(TenantId.of(resource[0]));
    }

    @Override
    public Map<String, Object> attributes(String[] resource) {
      return Map.of("ownerId", resource[1]);
    }
  }

  private static TenantDocuments registerDocuments() {
    TenantDocuments documents = new TenantDocuments();
    InMemoryResourceResolverRegistry resources = new InMemoryResourceResolverRegistry();
    resources.register(documents);
    JCustosServiceResolver.setResourceResolverRegistry(resources);
    return documents;
  }

  private static AccessContext ctxForDocument(Optional<JCustosSubject> subject, ResourceRef ref,
                                              Map<String, Object> extra) {
    Map<String, Object> attributes = new java.util.HashMap<>(extra);
    attributes.put(ResourceRef.ATTRIBUTE_KEY, ref);
    return new AccessContext(subject, "rest-endpoint", "/documents/" + ref.resourceId(), "read",
        attributes);
  }

  private java.util.concurrent.atomic.AtomicReference<PolicyContext> capturing(String name) {
    java.util.concurrent.atomic.AtomicReference<PolicyContext> captured =
        new java.util.concurrent.atomic.AtomicReference<>();
    registry.register(Policy.named(name)
        .allowIf(policyCtx -> {
          captured.set(policyCtx);
          return true;
        })
        .build());
    return captured;
  }

  @Test
  @DisplayName("SB16: resourceAttributes carry the resolved attributes and the stored tenant")
  void resolvedAttributesArePassedToThePolicy() {
    registerDocuments();
    var captured = capturing("p");

    new RequiresPolicyEvaluator().evaluate(ctxForDocument(
        Optional.of(new JCustosSubject("bob", "bob", Set.of(), Set.of())),
        new ResourceRef("document", "42", TenantId.of("globex")), Map.of()), "p");

    assertEquals(Map.of("ownerId", "bob", JCustosPolicies.RESOURCE_TENANT_KEY, TenantId.of("globex")),
        captured.get().resourceAttributes(),
        "the evaluator used to hand every policy an empty map");
  }

  @Test
  @DisplayName("SC010: a reference with a contradicting tenant is refused before the policy runs")
  void contradictingReferenceIsRefusedBeforeThePolicy() {
    registerDocuments();
    var captured = capturing("p");

    AuthorizationDecision decision = new RequiresPolicyEvaluator().evaluate(ctxForDocument(
        Optional.of(new JCustosSubject("alice", "alice", Set.of(), Set.of())),
        new ResourceRef("document", "42", TenantId.of("acme")), Map.of()), "p");

    assertEquals(new AuthorizationDecision.Forbidden(
        RequiresPolicyEvaluator.REASON_RESOURCE_TENANT_MISMATCH), decision);
    assertNull(captured.get(), "up to 00.86.00 the policy ran with an empty attribute map");
  }

  @Test
  @DisplayName("SB16: sameTenant over @RequiresPolicy denies the claimed tenant and audits the policy name")
  void sameTenantThroughTheEvaluatorDeniesClaimedTenant() {
    registerDocuments();
    registry.register(JCustosPolicies.sameTenant("docs.same-tenant"));
    JCustosSubject alice = new JCustosSubject("alice", "alice", Set.of(), Set.of());

    AuthorizationDecision claimed = new RequiresPolicyEvaluator().evaluate(ctxForDocument(
            Optional.of(alice), new ResourceRef("document", "42", TenantId.of("acme")),
            Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "acme")),
        annotationFor("docs.same-tenant"));

    assertInstanceOf(AuthorizationDecision.Forbidden.class, claimed);
    PolicyEvaluated audit = auditSink.singlePolicyEvent();
    assertEquals("docs.same-tenant", audit.policyName());
    assertEquals("Denied", audit.decision());

    AuthorizationDecision stored = new RequiresPolicyEvaluator().evaluate(ctxForDocument(
            Optional.of(new JCustosSubject("bob", "bob", Set.of(), Set.of())),
            new ResourceRef("document", "42", TenantId.of("globex")),
            Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "globex")),
        annotationFor("docs.same-tenant"));
    assertInstanceOf(AuthorizationDecision.Granted.class, stored);
  }

  @Test
  @DisplayName("SB16: sameTenant without a reference decides on the resolved stored tenant")
  void sameTenantWithoutReferenceUsesResolvedAttributes() {
    registerDocuments();
    Policy storedOnly = JCustosPolicies.sameTenant("docs.same-tenant",
        JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY,
        JCustosPolicies.TenantEvidence.STORED_REQUIRED);
    // the wrapper drops the reference and keeps only what the evaluator resolved
    registry.register(Policy.named("docs.resolved-tenant")
        .allowIf(ctx -> storedOnly.evaluate(new PolicyContext(ctx.accessContext(),
            ctx.policyName(), ctx.resourceAttributes())) instanceof PolicyDecision.Allowed)
        .deny("tenant mismatch")
        .build());

    AuthorizationDecision acme = new RequiresPolicyEvaluator().evaluate(ctxForDocument(
            Optional.of(new JCustosSubject("alice", "alice", Set.of(), Set.of())),
            new ResourceRef("document", "42", TenantId.of("globex")),
            Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "acme",
                JCustosPolicies.RESOURCE_TENANT_KEY, "acme")),
        "docs.resolved-tenant");
    assertInstanceOf(AuthorizationDecision.Forbidden.class, acme,
        "the access attribute claims acme; the resolved stored tenant is globex");

    AuthorizationDecision globex = new RequiresPolicyEvaluator().evaluate(ctxForDocument(
            Optional.of(new JCustosSubject("bob", "bob", Set.of(), Set.of())),
            new ResourceRef("document", "42", TenantId.of("globex")),
            Map.of(JCustosPolicies.SUBJECT_TENANT_KEY, "globex")),
        "docs.resolved-tenant");
    assertInstanceOf(AuthorizationDecision.Granted.class, globex);
  }

  @Test
  @DisplayName("SB16: an anonymous request does not resolve the resource")
  void anonymousRequestDoesNotResolveTheResource() {
    TenantDocuments documents = registerDocuments();
    capturing("p");

    AuthorizationDecision decision = new RequiresPolicyEvaluator().evaluate(ctxForDocument(
        Optional.empty(), new ResourceRef("document", "42", TenantId.of("globex")), Map.of()), "p");

    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision);
    assertTrue(documents.lookups.isEmpty());
  }

  // ── SC010: deny rules over resource attributes and unresolved references ──

  /**
   * SC010 (CWE-863, CWE-639, CWE-636): a policy that excludes archived documents with
   * {@code denyIf(..)} and grants editors by role. Document 7 is archived, document 8 open, both
   * stored under acme. Up to 00.86.00 a reference that claimed another tenant resolved to
   * nothing, the deny rule answered {@code false} and the role granted.
   */
  @Nested
  @DisplayName("SC010 - a reference that denotes nothing is refused before the policy runs")
  class UnresolvedReferences {

    private static final TenantId ACME = TenantId.of("acme");
    private static final String EDIT = "docs.edit";
    private static final String EDIT_RP = "docs.edit.rp";
    private static final String EDIT_ALLOW_FORM = "docs.edit.allowform";
    private static final String STATUS = "status";
    private static final String ARCHIVED = "ARCHIVED";

    private final JCustosSubject alice = new JCustosSubject(
        "alice", "alice", Set.of(new RoleName("ROLE_EDITOR")), Set.of());

    /** Document 7: acme, ARCHIVED; document 8: acme, OPEN. Declares tenants on request. */
    private static final class ArchiveDocuments implements ResourceResolver<String[]> {
      private final Map<String, String[]> documents = Map.of(
          "7", new String[]{"acme", ARCHIVED},
          "8", new String[]{"acme", "OPEN"});
      private final boolean declaresTenants;
      private final AtomicInteger lookups = new AtomicInteger();

      ArchiveDocuments(boolean declaresTenants) {
        this.declaresTenants = declaresTenants;
      }

      @Override
      public String resourceType() {
        return "document";
      }

      @Override
      public Optional<String[]> resolve(String id) {
        lookups.incrementAndGet();
        return Optional.ofNullable(documents.get(id));
      }

      @Override
      public Optional<TenantId> tenantOf(String[] resource) {
        return declaresTenants ? Optional.of(TenantId.of(resource[0])) : Optional.empty();
      }

      @Override
      public Map<String, Object> attributes(String[] resource) {
        return Map.of(STATUS, resource[1]);
      }
    }

    private ArchiveDocuments register(boolean declaresTenants) {
      ArchiveDocuments documents = new ArchiveDocuments(declaresTenants);
      InMemoryResourceResolverRegistry resources = new InMemoryResourceResolverRegistry();
      resources.register(documents);
      JCustosServiceResolver.setResourceResolverRegistry(resources);
      registry.register(Policy.named(EDIT)
          .denyIf(ContextPredicates.resourceAttributeEquals(STATUS, ARCHIVED))
          .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR"))
          .build());
      registry.register(Policy.named(EDIT_RP)
          .denyIf(ResourcePredicates.resourceAttributeEquals("document", STATUS, ARCHIVED))
          .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR"))
          .build());
      registry.register(Policy.named(EDIT_ALLOW_FORM)
          .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR").and(
              ResourcePredicates.resourceAttributeEquals("document", STATUS, "OPEN")))
          .deny("editors only, open docs")
          .build());
      return documents;
    }

    private AuthorizationDecision evaluate(String policy, ResourceRef ref) {
      auditSink.events.clear();
      return new RequiresPolicyEvaluator().evaluate(
          ctxForDocument(Optional.of(alice), ref, Map.of()), annotationFor(policy));
    }

    private static List<ResourceRef> contradictingClaims() {
      return List.of(
          new ResourceRef("document", "7", TenantId.of("globex")),
          new ResourceRef("document", "7", TenantId.of("nobody")),
          new ResourceRef("document", "7"));
    }

    @Test
    @DisplayName("the archived document claimed for its own tenant is denied by the deny rule")
    void ownTenantClaimIsDeniedByTheDenyRule() {
      register(true);
      for (String policy : List.of(EDIT, EDIT_RP)) {
        AuthorizationDecision decision = evaluate(policy, new ResourceRef("document", "7", ACME));
        assertEquals(new AuthorizationDecision.Forbidden(
            "policy '" + policy + "' explicit-deny"), decision, policy);
        assertEquals("Denied", auditSink.singlePolicyEvent().decision());
      }
    }

    @Test
    @DisplayName("another tenant, an invented tenant and DEFAULT: Forbidden(resource-tenant-mismatch), audited as Denied")
    void contradictingClaimsAreRefused() {
      register(true);
      for (String policy : List.of(EDIT, EDIT_RP)) {
        for (ResourceRef claim : contradictingClaims()) {
          AuthorizationDecision decision = evaluate(policy, claim);
          assertEquals(new AuthorizationDecision.Forbidden(
                  RequiresPolicyEvaluator.REASON_RESOURCE_TENANT_MISMATCH), decision,
              policy + " " + claim + ": up to 00.86.00 Granted, audited as Allowed");
          PolicyEvaluated audit = auditSink.singlePolicyEvent();
          assertEquals(policy, audit.policyName());
          assertEquals("Denied", audit.decision());
          assertEquals(RequiresPolicyEvaluator.REASON_RESOURCE_TENANT_MISMATCH, audit.reason());
          assertFalse(audit.reason().contains("acme"), "the stored tenant is never named");
          assertFalse(((AuthorizationDecision.Forbidden) decision).reason().contains("acme"));
        }
      }
    }

    @Test
    @DisplayName("an unknown id: Forbidden(resource-not-found) before the policy runs")
    void unknownIdIsRefused() {
      register(true);
      for (String policy : List.of(EDIT, EDIT_RP)) {
        AuthorizationDecision decision = evaluate(policy, new ResourceRef("document", "99", ACME));
        assertEquals(new AuthorizationDecision.Forbidden(
            RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND), decision, policy);
        assertEquals(RequiresPolicyEvaluator.REASON_RESOURCE_NOT_FOUND,
            auditSink.singlePolicyEvent().reason());
      }
    }

    @Test
    @DisplayName("control: the open document of the own tenant is granted")
    void openDocumentIsGranted() {
      register(true);
      for (String policy : List.of(EDIT, EDIT_RP, EDIT_ALLOW_FORM)) {
        assertInstanceOf(AuthorizationDecision.Granted.class,
            evaluate(policy, new ResourceRef("document", "8", ACME)), policy);
      }
    }

    @Test
    @DisplayName("control: a resolver without tenantOf - every claim is denied by the deny rule, as before")
    void resolverWithoutTenantsKeepsTheDenyRule() {
      register(false);
      for (String policy : List.of(EDIT, EDIT_RP)) {
        for (ResourceRef claim : contradictingClaims()) {
          assertEquals(new AuthorizationDecision.Forbidden(
              "policy '" + policy + "' explicit-deny"), evaluate(policy, claim), policy + " " + claim);
        }
      }
    }

    @Test
    @DisplayName("control: the exclusion as an allow condition stays Forbidden for every contradicting claim")
    void allowFormStaysForbidden() {
      register(true);
      for (ResourceRef claim : contradictingClaims()) {
        assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluate(EDIT_ALLOW_FORM, claim));
      }
      assertEquals(new AuthorizationDecision.Forbidden("editors only, open docs"),
          evaluate(EDIT_ALLOW_FORM, new ResourceRef("document", "7", ACME)));
    }

    @Test
    @DisplayName("one decision resolves the reference once for the tenant and once for the attributes")
    void oneResolutionPerDecision() {
      ArchiveDocuments documents = register(true);
      Policy sameTenant = JCustosPolicies.sameTenant("docs.tenant");
      registry.register(Policy.named("docs.many")
          .denyIf(ResourcePredicates.resourceAttributeEquals("document", STATUS, ARCHIVED))
          .denyIf(ResourcePredicates.ownerMatchesSubject("document", "ownerId").negate()
              .and(ResourcePredicates.resourceAttributeEquals("document", STATUS, "LOCKED")))
          .allowIf(ctx -> sameTenant.evaluate(ctx) instanceof PolicyDecision.Allowed)
          .orIf(ResourcePredicates.resourceAttributeEquals("document", STATUS, "OPEN"))
          .build());

      evaluate("docs.many", new ResourceRef("document", "8", ACME));

      assertEquals(2, documents.lookups.get(),
          "resolveTenant and resolveAttributes once each; the predicates read the same result");
    }

    @Test
    @DisplayName("a resolution the caller put into the attributes is replaced by the evaluator's own")
    void forgedResolutionIsReplaced() {
      register(true);
      ResourceRef claim = new ResourceRef("document", "7", TenantId.of("globex"));
      Map<String, Object> forged = Map.of(eu.jsentinel.jcustos.policy.api.ResourceResolution
              .ATTRIBUTE_KEY, new eu.jsentinel.jcustos.policy.api.ResourceResolution.Resolved(
          claim, Map.of(STATUS, "OPEN"), eu.jsentinel.jcustos.policy.spi.StoredTenant.notDeclared()));

      AuthorizationDecision decision = new RequiresPolicyEvaluator().evaluate(
          ctxForDocument(Optional.of(alice), claim, forged), annotationFor(EDIT_RP));

      assertEquals(new AuthorizationDecision.Forbidden(
          RequiresPolicyEvaluator.REASON_RESOURCE_TENANT_MISMATCH), decision);
    }
  }

  @Test
  @DisplayName("audit sink that throws does not break the evaluator")
  void auditFailureIsSwallowed() {
    JCustosServiceResolver.setJCustosAuditService(new ThrowingAuditSink());
    registry.register(Policy.named("p").allowIf(c -> true).build());

    JCustosSubject anyone = new JCustosSubject(
        "u-1", "u-1", Set.of(), Set.of());

    AuthorizationDecision decision = new RequiresPolicyEvaluator()
        .evaluate(ctxWithSubject(anyone), annotationFor("p"));

    assertInstanceOf(AuthorizationDecision.Granted.class, decision);
  }

  @Nested
  @DisplayName("SL218 - the raw decision for adapters: evaluateDecision, previewDecision, publishDecision")
  class RawDecision {

    @Test
    @DisplayName("evaluateDecision keeps the requirement of a fresh-proof step-up and writes one event")
    void evaluateDecisionKeepsTheRequirement() {
      var requirement = eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement
          .securityKey(java.time.Duration.ofMinutes(5));
      registry.register(JCustosPolicies.requireFreshProof("key-only", requirement));
      JCustosSubject user = new JCustosSubject("u-1", "u-1", Set.of(), Set.of());

      PolicyDecision decision = new RequiresPolicyEvaluator()
          .evaluateDecision(ctxWithSubject(user), "key-only");

      PolicyDecision.StepUpRequired stepUp = assertInstanceOf(PolicyDecision.StepUpRequired.class, decision);
      assertEquals(Optional.of(requirement), stepUp.requirement());
      PolicyEvaluated event = auditSink.singlePolicyEvent();
      assertEquals("StepUpRequired", event.decision());
      assertEquals("u-1", event.subjectId());
      assertEquals(PolicyDecisions.toAuthorizationDecision(decision),
          new RequiresPolicyEvaluator().evaluate(ctxWithSubject(user), "key-only"),
          "evaluate bridges the same decision");
    }

    @Test
    @DisplayName("without a subject evaluateDecision answers Denied(no-subject) without asking the policy")
    void evaluateDecisionWithoutSubject() {
      AtomicInteger asked = new AtomicInteger();
      registry.register(Policy.named("p").allowIf(c -> asked.incrementAndGet() > 0).build());

      PolicyDecision decision = new RequiresPolicyEvaluator().evaluateDecision(anonymousCtx(), "p");

      assertEquals(PolicyDecision.denied(RequiresPolicyEvaluator.REASON_NO_SUBJECT), decision);
      assertEquals(0, asked.get());
      assertEquals(RequiresPolicyEvaluator.REASON_NO_SUBJECT, auditSink.singlePolicyEvent().reason());
      assertInstanceOf(AuthorizationDecision.Unauthenticated.class,
          new RequiresPolicyEvaluator().evaluate(anonymousCtx(), "p"),
          "the bridged evaluate keeps Unauthenticated");
    }

    @Test
    @DisplayName("previewDecision decides alike and writes no event")
    void previewDecisionWritesNoEvent() {
      registry.register(Policy.named("p").allowIf(c -> false).deny("closed").build());
      JCustosSubject user = new JCustosSubject("u-1", "u-1", Set.of(), Set.of());

      PolicyDecision decision = new RequiresPolicyEvaluator().previewDecision(ctxWithSubject(user), "p");

      assertEquals(PolicyDecision.denied("closed"), decision);
      assertTrue(auditSink.events.isEmpty(), auditSink.events.toString());
    }

    @Test
    @DisplayName("publishDecision writes the event an adapter decided itself; a throwing sink is swallowed")
    void publishDecisionWritesTheEvent() {
      JCustosSubject user = new JCustosSubject("u-1", "u-1", Set.of(), Set.of());

      RequiresPolicyEvaluator.publishDecision(ctxWithSubject(user), "unknown",
          PolicyDecision.denied("unknown policy"));

      PolicyEvaluated event = auditSink.singlePolicyEvent();
      assertEquals("unknown", event.policyName());
      assertEquals("Denied", event.decision());
      assertEquals("unknown policy", event.reason());

      JCustosServiceResolver.setJCustosAuditService(new ThrowingAuditSink());
      RequiresPolicyEvaluator.publishDecision(ctxWithSubject(user), "unknown",
          PolicyDecision.denied("unknown policy"));
    }
  }

  private static final class RecordingAuditSink implements JCustosAuditService {
    private final List<AuditEvent> events = new ArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return Collections.unmodifiableList(events);
    }

    PolicyEvaluated singlePolicyEvent() {
      var policyEvents = events.stream()
          .filter(PolicyEvaluated.class::isInstance)
          .map(PolicyEvaluated.class::cast)
          .toList();
      if (policyEvents.size() != 1) {
        throw new AssertionError(
            "expected exactly one PolicyEvaluated event, got " + policyEvents.size());
      }
      return policyEvents.getFirst();
    }
  }

  /**
   * SL024: a real registry that exchanges the policy right after the first lookup, the order a
   * concurrent {@code replace(...)} can produce between the anonymous check and the evaluation.
   */
  private static final class ExchangingPolicyRegistry
      implements eu.jsentinel.jcustos.policy.spi.PolicyRegistry {
    private final InMemoryPolicyRegistry backing;
    private final Policy next;
    private boolean exchanged;

    ExchangingPolicyRegistry(InMemoryPolicyRegistry backing, Policy next) {
      this.backing = backing;
      this.next = next;
    }

    @Override
    public void register(Policy policy) {
      backing.register(policy);
    }

    @Override
    public Optional<Policy> find(String name) {
      Optional<Policy> found = backing.find(name);
      if (!exchanged) {
        exchanged = true;
        backing.replace(next);
      }
      return found;
    }

    @Override
    public PolicyDecision evaluate(String name, PolicyContext context) {
      return backing.evaluate(name, context);
    }
  }

  /**
   * SL024: a real registry that keeps the anonymous release in an allow-list of its own and
   * overrides {@code allowsAnonymous}; it counts the calls of its {@code evaluate(name, ctx)}.
   */
  private static final class AnonymousAllowListRegistry
      implements eu.jsentinel.jcustos.policy.spi.PolicyRegistry {
    private final InMemoryPolicyRegistry backing;
    private final Set<String> anonymousAllowList;
    private int evaluations;

    AnonymousAllowListRegistry(InMemoryPolicyRegistry backing, Set<String> anonymousAllowList) {
      this.backing = backing;
      this.anonymousAllowList = anonymousAllowList;
    }

    @Override
    public void register(Policy policy) {
      backing.register(policy);
    }

    @Override
    public Optional<Policy> find(String name) {
      return backing.find(name);
    }

    @Override
    public PolicyDecision evaluate(String name, PolicyContext context) {
      evaluations++;
      return backing.evaluate(name, context);
    }

    @Override
    public boolean allowsAnonymous(String name) {
      return anonymousAllowList.contains(name);
    }
  }

  /** A registry that keeps its policies elsewhere: find knows nothing, evaluate by name. */
  private static final class NameOnlyPolicyRegistry
      implements eu.jsentinel.jcustos.policy.spi.PolicyRegistry {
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
      return "external".equals(name) ? PolicyDecision.allowed("external") : PolicyDecision.denied("unknown");
    }
  }

  private static final class ThrowingAuditSink implements JCustosAuditService {
    @Override
    public void publish(AuditEvent event) {
      throw new RuntimeException("boom");
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }
}
