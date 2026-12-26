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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("PolicyBootstrap real surface (V00.73)")
class PolicyBootstrapTest {

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName(".register(policy) lands in the default PolicyRegistry from JCustosServiceResolver")
  void registerLandsInDefaultRegistry() {
    Policy policy = Policy.named("docs.viewer")
        .allowIf(SubjectPredicates.hasRole("ROLE_USER"))
        .deny("not a user")
        .build();
    new TestBootstrap()
        .policies(p -> p.register(policy))
        .install();
    assertTrue(JCustosServiceResolver.policyRegistry().find("docs.viewer").isPresent());
  }

  @Test
  @DisplayName(".registry(external) replaces the default via JCustosServiceResolver.setPolicyRegistry")
  void externalRegistryReplacesDefault() {
    RecordingPolicyRegistry external = new RecordingPolicyRegistry();
    Policy policy = Policy.named("docs.owner")
        .allowIf(SubjectPredicates.hasRole("ROLE_ADMIN"))
        .deny("not admin")
        .build();
    new TestBootstrap()
        .policies(p -> p.registry(external).register(policy))
        .install();
    assertSame(external, JCustosServiceResolver.policyRegistry());
    assertTrue(external.registered.containsKey("docs.owner"));
  }

  @Test
  @DisplayName(".resourceResolver(r) lands in the active ResourceResolverRegistry")
  void resourceResolverLandsInRegistry() {
    StringResourceResolver resolver = new StringResourceResolver();
    new TestBootstrap()
        .policies(p -> p.resourceResolver(resolver))
        .install();
    assertTrue(JCustosServiceResolver.resourceResolverRegistry()
        .find("document").isPresent());
  }

  // ── SL024: one policy per name, one resolver per resource type ───

  private static Policy ownerOrAdminFor(String adminRole) {
    return eu.jsentinel.jcustos.policy.api.JCustosPolicies.ownerOrAdmin(
        "document", "ownerId", adminRole);
  }

  private static JCustosBootstrapWarning single(List<JCustosBootstrapWarning> warnings,
                                                String code) {
    List<JCustosBootstrapWarning> found = warnings.stream()
        .filter(w -> code.equals(w.code()))
        .toList();
    assertEquals(1, found.size(), () -> "expected one " + code + " in " + warnings);
    return found.getFirst();
  }

  @Test
  @DisplayName("SL024: two policies of one name in .policies(...) - the first stays, WARNING in DEVELOPMENT")
  void duplicatePolicyInTheBuilderKeepsTheFirst() {
    Policy first = ownerOrAdminFor("ROLE_ADMIN");
    Policy second = ownerOrAdminFor("ROLE_SUPPORT");

    JCustosRuntime runtime = new TestBootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .policies(p -> p.register(first).register(second))
        .install();

    assertSame(first, JCustosServiceResolver.policyRegistry()
        .find("document.owner-or-admin").orElseThrow());
    JCustosBootstrapWarning finding = single(runtime.warnings(), "policies/duplicate-policy");
    assertEquals(Severity.WARNING, finding.severity());
    assertTrue(finding.message().contains("document.owner-or-admin"), finding.message());
  }

  @Test
  @DisplayName("SL024: a name the active registry holds already is not replaced; STRICT refuses the start")
  void duplicatePolicyAgainstTheRegistryRefusesStrict() {
    Policy present = ownerOrAdminFor("ROLE_ADMIN");
    JCustosServiceResolver.policyRegistry().register(present);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> new TestBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .policies(p -> p.register(ownerOrAdminFor("ROLE_SUPPORT")))
            .install());

    assertEquals(Severity.ERROR,
        single(refused.warnings(), "policies/duplicate-policy").severity());
    assertSame(present, JCustosServiceResolver.policyRegistry()
        .find("document.owner-or-admin").orElseThrow());
  }

  @Test
  @DisplayName("SL024: two policies with names of their own register both without a finding")
  void distinctNamesRegisterBoth() {
    JCustosRuntime runtime = new TestBootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .policies(p -> p
            .register(ownerOrAdminFor("ROLE_ADMIN"))
            .register(eu.jsentinel.jcustos.policy.api.JCustosPolicies.namedOwnerOrAdmin(
                "document.owner-or-support", "document", "ownerId", "ROLE_SUPPORT")))
        .install();

    assertTrue(runtime.warnings().stream()
        .noneMatch(w -> w.code().startsWith("policies/duplicate")), runtime.warnings()::toString);
    assertTrue(JCustosServiceResolver.policyRegistry().find("document.owner-or-support")
        .isPresent());
  }

  @Test
  @DisplayName("SL024: a second resolver of a resource type is not registered; WARNING in DEVELOPMENT")
  void duplicateResourceResolverKeepsTheFirst() {
    StringResourceResolver first = new StringResourceResolver();
    StringResourceResolver second = new StringResourceResolver();

    JCustosRuntime runtime = new TestBootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .policies(p -> p.resourceResolver(first).resourceResolver(second))
        .install();

    assertSame(first, JCustosServiceResolver.resourceResolverRegistry()
        .find("document").orElseThrow());
    assertEquals(Severity.WARNING,
        single(runtime.warnings(), "policies/duplicate-resource-resolver").severity());
  }

  @Test
  @DisplayName("SL024-D2: a second resolver of a resource type refuses a PRODUCTION start")
  void duplicateResourceResolverRefusesProduction() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> new TestBootstrap()
            .mode(JCustosBootstrapMode.PRODUCTION)
            .policies(p -> p.resourceResolver(new StringResourceResolver())
                .resourceResolver(new StringResourceResolver()))
            .install());

    assertEquals(Severity.ERROR,
        single(refused.warnings(), "policies/duplicate-resource-resolver").severity());
    assertTrue(JCustosServiceResolver.resourceResolverRegistry().find("document").isEmpty(),
        "a refused start registers nothing");
  }

  @Test
  @DisplayName("SL024-D2: a name the active registry holds refuses a PRODUCTION start; nothing "
      + "else of .policies(...) is registered")
  void duplicatePolicyRefusesProductionAndRegistersNothing() {
    Policy present = ownerOrAdminFor("ROLE_ADMIN");
    JCustosServiceResolver.policyRegistry().register(present);
    Policy unrelated = Policy.named("docs.viewer")
        .allowIf(SubjectPredicates.hasRole("ROLE_USER")).deny("not a user").build();

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> new TestBootstrap()
            .mode(JCustosBootstrapMode.PRODUCTION)
            .policies(p -> p.register(unrelated).register(ownerOrAdminFor("ROLE_SUPPORT")))
            .install());

    JCustosBootstrapWarning finding = single(refused.warnings(), "policies/duplicate-policy");
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.message().contains("document.owner-or-admin"), finding.message());
    assertSame(present, JCustosServiceResolver.policyRegistry()
        .find("document.owner-or-admin").orElseThrow());
    assertTrue(JCustosServiceResolver.policyRegistry().find("docs.viewer").isEmpty(),
        "a refused start leaves the registry as it found it");
  }

  @Test
  @DisplayName("SL024: installing the same policy and resolver instances again is no collision, "
      + "in PRODUCTION neither")
  void reInstallingTheSameInstancesIsNoCollision() {
    Policy policy = ownerOrAdminFor("ROLE_ADMIN");
    StringResourceResolver resolver = new StringResourceResolver();

    for (JCustosBootstrapMode mode : List.of(JCustosBootstrapMode.DEVELOPMENT,
        JCustosBootstrapMode.PRODUCTION)) {
      JCustosRuntime runtime = new TestBootstrap()
          .mode(mode)
          .policies(p -> p.register(policy).register(policy).resourceResolver(resolver))
          .install();
      assertTrue(runtime.warnings().stream()
              .noneMatch(w -> w.code().startsWith("policies/duplicate")),
          runtime.warnings()::toString);
    }
    assertSame(policy, JCustosServiceResolver.policyRegistry()
        .find("document.owner-or-admin").orElseThrow());
    assertSame(resolver, JCustosServiceResolver.resourceResolverRegistry()
        .find("document").orElseThrow());
  }

  // ── helpers ──────────────────────────────────────────────────────

  private static final class TestBootstrap
      extends AbstractJCustosBootstrap<TestBootstrap> {
    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuditConfiguration(services, warnings);
      applySessionConfiguration(AdapterKind.VAADIN, services, warnings);
      applyRoleConfiguration(services, warnings);
      applyCredentialConfiguration(services, warnings);
      applyPolicyConfiguration(services, warnings);
      JCustosBootstrapMode mode = state.mode();
      if (mode == JCustosBootstrapMode.STRICT
          && warnings.stream().anyMatch(w -> w.severity() == Severity.ERROR)) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(services, warnings, mode);
    }
  }

  private static final class RecordingPolicyRegistry implements PolicyRegistry {
    final Map<String, Policy> registered = new LinkedHashMap<>();
    @Override public void register(Policy policy) {
      registered.put(policy.name(), policy);
    }
    @Override public Optional<Policy> find(String name) {
      return Optional.ofNullable(registered.get(name));
    }
    @Override public eu.jsentinel.jcustos.policy.api.PolicyDecision evaluate(
        String name, eu.jsentinel.jcustos.policy.api.PolicyContext context) {
      Policy p = registered.get(name);
      if (p == null) {
        return new eu.jsentinel.jcustos.policy.api.PolicyDecision.Denied(
            "unknown policy: " + name);
      }
      return p.evaluate(context);
    }
  }

  private static final class StringResourceResolver implements ResourceResolver<String> {
    @Override public String resourceType() { return "document"; }
    @Override public Optional<String> resolve(String id) {
      return Optional.of("doc-" + id);
    }
    @Override public Map<String, Object> attributes(String resource) {
      return Map.of("name", resource);
    }
  }
}
