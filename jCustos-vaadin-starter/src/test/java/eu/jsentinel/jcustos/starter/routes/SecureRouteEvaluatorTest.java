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
package eu.jsentinel.jcustos.starter.routes;

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecureRouteEvaluatorTest {

  private final SecureRouteEvaluator evaluator = new SecureRouteEvaluator();

  @Test
  void unauthenticated_whenSubjectMissingAndCheckSet() {
    AuthorizationDecision d = evaluator.evaluate(
        ctx(Optional.empty()),
        ann(new String[]{"ADMIN"}, new String[]{}, ""));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, d);
  }

  @Test
  void granted_whenSubjectHasRole() {
    AuthorizationDecision d = evaluator.evaluate(
        ctx(Optional.of(subject(Set.of(new RoleName("ADMIN")), Set.of()))),
        ann(new String[]{"ADMIN"}, new String[]{}, ""));
    assertInstanceOf(AuthorizationDecision.Granted.class, d);
  }

  @Test
  void forbidden_whenSubjectLacksRoleAndPermission() {
    AuthorizationDecision d = evaluator.evaluate(
        ctx(Optional.of(subject(Set.of(new RoleName("USER")), Set.of()))),
        ann(new String[]{"ADMIN"}, new String[]{}, ""));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, d);
  }

  @Test
  void permissionsAreAllOf() {
    JCustosSubject sub = subject(Set.of(),
        Set.of(new PermissionName("doc:read")));
    // Subject has only "doc:read"; annotation needs read+write.
    AuthorizationDecision d = evaluator.evaluate(ctx(Optional.of(sub)),
        ann(new String[]{}, new String[]{"doc:read", "doc:write"}, ""));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, d);
  }

  @Test
  void combinedRolesAndPermissions_grantedOnlyWhenBoth() {
    // Subject has role ADMIN but not permission doc:write
    JCustosSubject sub = subject(Set.of(new RoleName("ADMIN")), Set.of());
    AuthorizationDecision d = evaluator.evaluate(ctx(Optional.of(sub)),
        ann(new String[]{"ADMIN"}, new String[]{"doc:write"}, ""));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, d);
  }

  @Test
  void emptyAnnotation_deniesAnonymous() {
    // R035: a constraint-less @SecureRoute must NOT grant an anonymous visitor —
    // it means "any authenticated subject", so no subject => Unauthenticated.
    AuthorizationDecision d = evaluator.evaluate(
        ctx(Optional.empty()),
        ann(new String[]{}, new String[]{}, ""));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, d);
  }

  @Test
  void emptyAnnotation_grantsAuthenticatedSubject() {
    // R035: with a subject bound, a constraint-less @SecureRoute means
    // "authenticated required" and admits any authenticated user.
    JCustosSubject sub = subject(Set.of(), Set.of());
    AuthorizationDecision d = evaluator.evaluate(
        ctx(Optional.of(sub)),
        ann(new String[]{}, new String[]{}, ""));
    assertInstanceOf(AuthorizationDecision.Granted.class, d);
  }

  @Test
  void policyAlone_isForbidden_v0072Limitation() {
    JCustosSubject sub = subject(Set.of(), Set.of());
    AuthorizationDecision d = evaluator.evaluate(ctx(Optional.of(sub)),
        ann(new String[]{}, new String[]{}, "doc.owner-or-admin"));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, d);
    AuthorizationDecision.Forbidden f = (AuthorizationDecision.Forbidden) d;
    assertTrue(f.reason().contains("doc.owner-or-admin"));
  }

  @Test
  void freshProofPolicy_bridgesTheMethodToken() {
    // 00.86.00 (S5a, Architecture 4.3): the Vaadin route path carries the same HARDWARE/MFA
    // token as REST - a key-only fresh-proof policy is HARDWARE, a second-factor one MFA, and a
    // classic step-up policy keeps its enum name.
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(JCustosPolicies.requireFreshProof("key-only",
        StepUpRequirement.securityKey(Duration.ofMinutes(5))));
    registry.register(JCustosPolicies.requireFreshProof("second-factor",
        StepUpRequirement.secondFactor(Duration.ofMinutes(5))));
    registry.register(JCustosPolicies.requireStepUp("classic",
        PolicyDecision.StepUpMethod.MFA, "classic step-up"));
    JCustosServiceResolver.setPolicyRegistry(registry);
    try {
      Optional<JCustosSubject> sub = Optional.of(subject(Set.of(), Set.of()));
      assertEquals(new AuthorizationDecision.StepUpRequired(
              StepUpRequirement.SECURITY_KEY_REASON, StepUpRequirement.METHOD_HARDWARE),
          evaluator.evaluate(ctx(sub), ann(new String[]{}, new String[]{}, "key-only")));
      assertEquals(new AuthorizationDecision.StepUpRequired(
              StepUpRequirement.SECOND_FACTOR_REASON, StepUpRequirement.METHOD_MFA),
          evaluator.evaluate(ctx(sub), ann(new String[]{}, new String[]{}, "second-factor")));
      assertEquals(new AuthorizationDecision.StepUpRequired("classic step-up", "MFA"),
          evaluator.evaluate(ctx(sub), ann(new String[]{}, new String[]{}, "classic")));
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }

  @Test
  void assess_keepsTheRequirementOfAFreshProofStepUpOnly() {
    // 00.86.00 (S5b): the hook of the step-up guard - the requirement travels with a step-up
    // decision of a fresh-proof policy, and with nothing else.
    StepUpRequirement keyOnly = StepUpRequirement.securityKey(Duration.ofMinutes(5));
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(JCustosPolicies.requireFreshProof("key-only", keyOnly));
    registry.register(JCustosPolicies.requireStepUp("classic",
        PolicyDecision.StepUpMethod.MFA, "classic step-up"));
    JCustosServiceResolver.setPolicyRegistry(registry);
    try {
      Optional<JCustosSubject> user = Optional.of(subject(Set.of(new RoleName("USER")), Set.of()));

      SecureRouteEvaluator.Assessment stepUp =
          evaluator.assess(ctx(user), ann(new String[]{}, new String[]{}, "key-only"));
      assertEquals(Optional.of(keyOnly), stepUp.requirement());
      assertEquals(evaluator.evaluate(ctx(user), ann(new String[]{}, new String[]{}, "key-only")),
          stepUp.decision(), "assess and evaluate decide alike");

      SecureRouteEvaluator.Assessment forbidden =
          evaluator.assess(ctx(user), ann(new String[]{"ADMIN"}, new String[]{}, "key-only"));
      assertInstanceOf(AuthorizationDecision.Forbidden.class, forbidden.decision());
      assertEquals(Optional.empty(), forbidden.requirement(),
          "a missing role outranks the step-up; no requirement to ask for");

      SecureRouteEvaluator.Assessment classic =
          evaluator.assess(ctx(user), ann(new String[]{}, new String[]{}, "classic"));
      assertInstanceOf(AuthorizationDecision.StepUpRequired.class, classic.decision());
      assertEquals(Optional.empty(), classic.requirement(), "a classic step-up carries none");

      SecureRouteEvaluator.Assessment anonymous =
          evaluator.assess(ctx(Optional.empty()), ann(new String[]{}, new String[]{}, "key-only"));
      assertInstanceOf(AuthorizationDecision.Unauthenticated.class, anonymous.decision());
      assertEquals(Optional.empty(), anonymous.requirement());
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }

  @Test
  void assessment_refusesARequirementWithoutAStepUp() {
    StepUpRequirement requirement = StepUpRequirement.secondFactor(Duration.ofMinutes(5));
    org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
        () -> new SecureRouteEvaluator.Assessment(new AuthorizationDecision.Granted(),
            Optional.of(requirement)));
  }

  // --- helpers -----------------------------------------------------------

  private static SecureRoute ann(String[] roles, String[] perms, String policy) {
    return new SecureRoute() {
      @Override public Class<? extends java.lang.annotation.Annotation> annotationType() {
        return SecureRoute.class;
      }
      @Override public String[] roles() { return roles; }
      @Override public String[] permissions() { return perms; }
      @Override public String policy() { return policy; }
    };
  }

  private static JCustosSubject subject(Set<RoleName> roles, Set<PermissionName> perms) {
    return new JCustosSubject("u1", "Test User", roles, perms);
  }

  private static AccessContext ctx(Optional<JCustosSubject> sub) {
    return new AccessContext(sub, "vaadin-route", "/test", "view", Map.of());
  }

  @Test
  void granted_whenSubjectHasAllPermissions() {
    JCustosSubject sub = subject(Set.of(),
        Set.of(new PermissionName("doc:read"), new PermissionName("doc:write")));
    AuthorizationDecision d = evaluator.evaluate(ctx(Optional.of(sub)),
        ann(new String[]{}, new String[]{"doc:read", "doc:write"}, ""));
    assertEquals(AuthorizationDecision.Granted.class, d.getClass());
  }

  // ── SC063: the matchers of @RequiresRole / @RequiresPermission ──────

  private static void registerSuperAdminHierarchy() {
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(new RoleName("SUPER_ADMIN")).inheritsFrom(new RoleName("ADMIN"))
        .build());
  }

  @Test
  void sc063_roleImpliedThroughTheHierarchyIsGranted() {
    registerSuperAdminHierarchy();
    try {
      JCustosSubject superAdmin = subject(Set.of(new RoleName("SUPER_ADMIN")), Set.of());
      assertEquals(AuthorizationDecision.Granted.class, evaluator.evaluate(
          ctx(Optional.of(superAdmin)), ann(new String[]{"ADMIN"}, new String[]{}, "")).getClass(),
          "@RequiresRole(\"ADMIN\") admits SUPER_ADMIN - @SecureRoute used to refuse it");
      JCustosSubject admin = subject(Set.of(new RoleName("ADMIN")), Set.of());
      assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(
          ctx(Optional.of(admin)), ann(new String[]{"SUPER_ADMIN"}, new String[]{}, "")),
          "ADMIN does not imply SUPER_ADMIN");
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }

  @Test
  void sc063_hierarchyRegisteredLaterIsHonoured() {
    JCustosSubject superAdmin = subject(Set.of(new RoleName("SUPER_ADMIN")), Set.of());
    SecureRoute adminOnly = ann(new String[]{"ADMIN"}, new String[]{}, "");
    assertInstanceOf(AuthorizationDecision.Forbidden.class,
        evaluator.evaluate(ctx(Optional.of(superAdmin)), adminOnly),
        "without a hierarchy roles match exactly");
    registerSuperAdminHierarchy();
    try {
      assertEquals(AuthorizationDecision.Granted.class,
          evaluator.evaluate(ctx(Optional.of(superAdmin)), adminOnly).getClass());
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }

  @Test
  void sc063_terminalWildcardCoversThePermission() {
    JCustosSubject wild = subject(Set.of(new RoleName("OPERATOR")),
        Set.of(new PermissionName("admin:*")));
    assertEquals(AuthorizationDecision.Granted.class, evaluator.evaluate(ctx(Optional.of(wild)),
            ann(new String[]{}, new String[]{"admin:lockouts", "admin:sessions"}, "")).getClass(),
        "@RequiresPermission admits admin:* - @SecureRoute used to refuse it");
  }

  @Test
  void sc063_noOverAdmission() {
    registerSuperAdminHierarchy();
    try {
      JCustosSubject unrelated = subject(Set.of(new RoleName("USER")),
          Set.of(new PermissionName("administrator:x"), new PermissionName("adm:*")));
      assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(
          ctx(Optional.of(unrelated)), ann(new String[]{"ADMIN"}, new String[]{}, "")));
      assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(
          ctx(Optional.of(unrelated)), ann(new String[]{}, new String[]{"admin:x"}, "")),
          "adm:* does not cover admin:x");
      JCustosSubject wild = subject(Set.of(), Set.of(new PermissionName("admin:*")));
      assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(
          ctx(Optional.of(wild)), ann(new String[]{}, new String[]{"administrator:x"}, "")),
          "admin:* does not cover administrator:x");
      JCustosSubject superAdmin = subject(Set.of(new RoleName("SUPER_ADMIN")), Set.of());
      assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(
          ctx(Optional.of(superAdmin)), ann(new String[]{"ADMIN"}, new String[]{"admin:lockouts"}, "")),
          "roles and permissions stay AND-composed");
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }
}
