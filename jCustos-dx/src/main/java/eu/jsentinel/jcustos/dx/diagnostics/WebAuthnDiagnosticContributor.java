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
package eu.jsentinel.jcustos.dx.diagnostics;

import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.dx.internal.GateClass;
import eu.jsentinel.jcustos.dx.internal.SecurityKeyCheckInputs;
import eu.jsentinel.jcustos.dx.internal.SecurityKeyChecks;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * Reports the security-key findings of the registered {@link WebAuthnServices} bundle
 * (Architecture-WebAuthn 2.4 of 00.86.00, work package S9): the same checks the bootstrap runs
 * at {@code install()}, with the known roles, configuration-key source and clock of
 * {@code .securityKeys(...)}, judged again whenever the diagnostics run - so, for example,
 * {@code webauthn/mds-stale} appears once the metadata BLOB is due. In addition it reports
 * {@code webauthn/withholding-not-in-effect} when the registered authorization service no
 * longer withholds the roles with a requirement, and (since 00.87.00, SC014)
 * {@code webauthn/withholding-without-assurance} when a role has a requirement and the
 * adapter's runtime source of the session assurance is missing - on REST, no
 * {@code RestAuthenticationAssurance} installed - so that every such role stays withheld.
 * Silent when no bundle is registered. The codes are in {@link SecurityKeyDiagnosticCodes}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class WebAuthnDiagnosticContributor implements DiagnosticContributor {

  /**
   * ER32: code of the finding for a role hierarchy registered more than once through
   * {@code META-INF/services} - the code the bootstrap refuses the start with.
   */
  private static final String AMBIGUOUS_ROLE_HIERARCHY = "ambiguous-role-hierarchy";

  /** ServiceLoader requires a public no-arg constructor. */
  public WebAuthnDiagnosticContributor() {
  }

  @Override
  public String id() {
    return "webauthn";
  }

  @Override
  public void contribute(DiagnosticReportBuilder builder) {
    WebAuthnServices.registered().ifPresent(services -> {
      for (SecurityKeyChecks.Finding finding : findings(services, builder)) {
        builder.addWarning(new ServiceWarning(finding.code(), finding.message(), finding.hint()));
      }
    });
  }

  /** A failing check counts as "missing": the roles stay withheld either way (fail closed). */
  private static boolean missing(BooleanSupplier sourceMissing) {
    try {
      return sourceMissing.getAsBoolean();
    } catch (RuntimeException failure) {
      return true;
    }
  }

  private static List<SecurityKeyChecks.Finding> findings(WebAuthnServices services,
                                                          DiagnosticReportBuilder builder) {
    Optional<SecurityKeyCheckInputs.Snapshot> inputs = SecurityKeyCheckInputs.forBundle(services);
    Set<RoleName> knownRoles =
        inputs.map(SecurityKeyCheckInputs.Snapshot::knownRoles).orElse(Set.of());
    WebAuthnConfigurationKeys keys = inputs.map(SecurityKeyCheckInputs.Snapshot::keys)
        .orElseGet(WebAuthnConfigurationKeys::new);
    Clock clock = inputs.map(SecurityKeyCheckInputs.Snapshot::clock).orElseGet(Clock::systemUTC);
    RoleHierarchy hierarchy;
    try {
      hierarchy = JCustosServiceResolver.roleHierarchy();
    } catch (IllegalStateException ambiguous) {
      // ER32: several registered hierarchies - named here instead of failing the contributor;
      // the checks below then see no inheritance and may miss findings that depend on it
      builder.addWarning(new ServiceWarning(AMBIGUOUS_ROLE_HIERARCHY,
          "Several RoleHierarchy implementations are registered and none was configured "
              + "explicitly; the security-key checks ran without role inheritance: "
              + ambiguous.getMessage(),
          "Register exactly one RoleHierarchy via META-INF/services, or call "
              + ".roles(r -> r.hierarchy(...))."));
      hierarchy = NoopRoleHierarchy.INSTANCE;
    }
    List<SecurityKeyChecks.Finding> findings = new ArrayList<>(SecurityKeyChecks.check(services,
        hierarchy, knownRoles, keys, clock.instant()));
    Optional<AuthorizationService<Object>> authorization;
    try {
      authorization = JCustosServiceResolver.findAuthorizationService();
    } catch (IllegalStateException ambiguous) {
      // several authorization services: reported by the service diagnostics
      authorization = Optional.empty();
    }
    SecurityKeyChecks.checkWithholdingInEffect(services, authorization).ifPresent(findings::add);
    boolean sourceMissing = inputs.map(SecurityKeyCheckInputs.Snapshot::assuranceSourceMissing)
        .map(WebAuthnDiagnosticContributor::missing)
        .orElse(false);
    if (sourceMissing && SecurityKeyChecks.hasRequiringRule(services)) {
      findings.add(new SecurityKeyChecks.Finding(
          SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE, GateClass.ADVISORY,
          "The adapter's source of the session assurance is not installed: every role with a "
              + "security-key requirement is withheld from every request.",
          "REST: install the application's RestAuthenticationAssurance (install()), or pass "
              + ".securityKeys(services, k -> k.currentAssurance(...))."));
    }
    return findings;
  }
}
