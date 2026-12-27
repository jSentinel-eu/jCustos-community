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
package eu.jsentinel.jcustos.dx.standalone.diagnostics;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticContributor;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.internal.FindingCode;

/**
 * Standalone-side {@link DiagnosticContributor}. Warns when login throttling is switched off:
 * the effective {@code LoginAttemptPolicy} is the {@link NoopLoginAttemptPolicy}, registered
 * through {@code META-INF/services} or set through {@code .bruteForce(...)} /
 * {@code JCustosServiceResolver.setLoginAttemptPolicy(...)}. The warning carries the code
 * {@code bruteforce/noop-policy}, the one the bootstrap report of {@code install()} uses.
 *
 * <p>SL173 (since 00.87.00, CWE-392, CWE-684): until 00.87.00 the contributor reported a
 * {@code MissingRecommendedService} whenever {@code ServiceLoader} found no
 * {@code LoginAttemptPolicy}. Since 00.84.00 (JS-SEC-124) the resolver throttles with an
 * {@code InMemoryLoginAttemptPolicy} in that case, so the entry was a false alarm in the secure
 * default, its hint ({@code .loginAttemptPolicy(...)}) could not remove it, and a registered
 * {@code NoopLoginAttemptPolicy} passed without a word. The lookup also instantiated the
 * registered policy, against the side-effect-free contract of {@code JCustosDiagnostics}; the
 * check now looks at the registered types only
 * ({@link JCustosServiceResolver#isLoginThrottlingDisabled()}).
 *
 * @since 00.72.00
 */
@JCustosAutoService(DiagnosticContributor.class)
public final class StandaloneDiagnosticContributor implements DiagnosticContributor {

  public StandaloneDiagnosticContributor() {
  }

  @Override
  public String id() {
    return "standalone";
  }

  @Override
  public void contribute(DiagnosticReportBuilder builder) {
    boolean disabled;
    try {
      disabled = JCustosServiceResolver.isLoginThrottlingDisabled();
    } catch (IllegalStateException ambiguous) {
      builder.addWarning(new ServiceWarning(
          FindingCode.AMBIGUOUS_LOGIN_ATTEMPT_POLICY.code(),
          "Several LoginAttemptPolicy implementations are registered and none was configured "
              + "explicitly; the resolver refuses to pick one: " + ambiguous.getMessage(),
          "Register exactly one LoginAttemptPolicy via META-INF/services, or call "
              + "StandaloneSecurity.bootstrap().bruteForce(...)."));
      return;
    }
    if (disabled) {
      builder.addWarning(new ServiceWarning(
          FindingCode.BRUTEFORCE_NOOP_POLICY.code(),
          "Login throttling is explicitly disabled: the effective LoginAttemptPolicy is "
              + "NoopLoginAttemptPolicy, so failed logins are neither counted nor limited.",
          "Remove the NoopLoginAttemptPolicy registration (META-INF/services or .bruteForce(...)) "
              + "to get the default InMemoryLoginAttemptPolicy, or pass a throttling policy to "
              + "StandaloneSecurity.bootstrap().bruteForce(...)."));
    }
  }
}
