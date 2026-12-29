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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidator;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC180 (CWE-1188, CWE-636): {@code .modern()} on a classpath without {@code jCustos-crypto-bc} -
 * the containment step of the provider-compromise playbook. The bootstrap never falls back on its
 * own: {@code credentials/modern-without-bc} is an ERROR, STRICT refuses the start, and nothing
 * is registered. Until 00.87.00 the pass returned right after that finding, so the pepper that
 * the resolver's PBKDF2 default no longer applied and the change and reset services left without
 * a pipeline went unreported. The test runs on the real REST bootstrap of this module, whose
 * classpath carries no BouncyCastle.
 */
@DisplayName("SC180 - .modern() without jCustos-crypto-bc reports what stays inert")
class RestModernWithoutBouncyCastleBootstrapTest {

  private static final String MODERN_WITHOUT_BC = "credentials/modern-without-bc";
  private static final String PEPPER_NOT_WIRED = "dx/credential-pepper-recorded-not-wired";
  private static final String MISSING_HASHING = "credentials/missing-hashing";
  private static final String PASSWORD = "correct horse battery staple";

  @BeforeAll
  static void bouncyCastleIsAbsent() {
    boolean present;
    try {
      Class.forName("eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices",
          false, RestModernWithoutBouncyCastleBootstrapTest.class.getClassLoader());
      present = true;
    } catch (ClassNotFoundException expected) {
      present = false;
    }
    assumeTrue(!present, "the module's test classpath must not carry jCustos-crypto-bc");
  }

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  private static RestJCustosBootstrap base(JCustosBootstrapMode mode) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new NoSubjectResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .sessions(s -> s.policy(TimeoutSessionPolicy.secureDefault("/login")));
  }

  private static PepperService pepper() {
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 0x5a);
    return InMemoryPepperService.withActiveKey("pepper-2026", key);
  }

  private static PasswordChangeService passwordChange() {
    InMemoryCredentialStore store = new InMemoryCredentialStore();
    return new PasswordChangeService(store, PasswordHashingServices.defaults(),
        new PasswordInputValidator(), PasswordInputPolicy.defaults(),
        new CredentialLifecycleService(store, NoopJCustosAuditService.INSTANCE, Clock.systemUTC()),
        Clock.systemUTC());
  }

  private static Optional<JCustosBootstrapWarning> finding(List<JCustosBootstrapWarning> warnings,
                                                           String code) {
    return warnings.stream().filter(w -> code.equals(w.code())).findFirst();
  }

  private static boolean registered(JCustosRuntime runtime, Class<?> spi) {
    return runtime.services().stream().anyMatch(s -> spi.equals(s.spi()));
  }

  @Test
  @DisplayName("STRICT .modern().pepper(p) refuses the start with modern-without-bc and names the pepper")
  void strictRefuses() {
    JCustosBootstrapException failure = assertThrows(JCustosBootstrapException.class,
        () -> base(JCustosBootstrapMode.STRICT).credentials(c -> c.modern().pepper(pepper()))
            .install());

    assertEquals(Severity.ERROR,
        finding(failure.warnings(), MODERN_WITHOUT_BC).orElseThrow().severity());
    assertEquals(Severity.ERROR,
        finding(failure.warnings(), PEPPER_NOT_WIRED).orElseThrow().severity());
  }

  @Test
  @DisplayName("default mode: no pipeline, no pepper service; the pepper finding says that the PBKDF2 default hashes without it")
  void defaultModeReportsTheUnpepperedFallback() {
    JCustosRuntime runtime = base(JCustosBootstrapMode.PRODUCTION)
        .credentials(c -> c.modern().pepper(pepper()))
        .install();

    JCustosBootstrapWarning modern = finding(runtime.warnings(), MODERN_WITHOUT_BC).orElseThrow();
    assertEquals(Severity.ERROR, modern.severity());
    assertTrue(modern.message().contains("No password pipeline is registered"), modern.message());
    assertTrue(modern.suggestedFix().contains(".pbkdf2Defaults()"), modern.suggestedFix());
    JCustosBootstrapWarning pepper = finding(runtime.warnings(), PEPPER_NOT_WIRED).orElseThrow();
    assertTrue(pepper.message().contains("unpeppered PBKDF2 defaults"), pepper.message());
    assertFalse(registered(runtime, PasswordHashingService.class));
    assertFalse(registered(runtime, PepperService.class));
    assertTrue(JCustosServiceResolver.findCredentialHashingService().isEmpty());
    PasswordHashResult fallback = JCustosServiceResolver.credentialHashingService()
        .hash(PASSWORD.toCharArray());
    assertEquals("PBKDF2WithHmacSHA256", fallback.algorithm());
    assertTrue(PasswordHashCodec.DEFAULT.decode(fallback.encodedHash()).envelope().pepperKeyId()
        .isEmpty(), "the reported loss is real: the fallback hashes without the pepper");
  }

  @Test
  @DisplayName("default mode: a recorded password change without a registered pipeline is missing-hashing")
  void changeWithoutPipelineIsReported() {
    JCustosRuntime runtime = base(JCustosBootstrapMode.PRODUCTION)
        .credentials(c -> c.modern().passwordChange(passwordChange()))
        .install();

    assertTrue(finding(runtime.warnings(), MODERN_WITHOUT_BC).isPresent());
    assertTrue(finding(runtime.warnings(), "dx/credential-change-recorded-not-wired").isPresent(),
        runtime.warnings().toString());
    JCustosBootstrapWarning missing = finding(runtime.warnings(), MISSING_HASHING).orElseThrow();
    assertEquals(Severity.ERROR, missing.severity());
    assertTrue(missing.message().contains(".modern() could not be honoured"), missing.message());
  }

  @Test
  @DisplayName("a pipeline handed over next to .modern() is not registered either; the check follows what was registered")
  void handedOverPipelineNextToModern() {
    PasswordHashingService own = PasswordHashingServices.defaults();
    JCustosRuntime runtime = base(JCustosBootstrapMode.PRODUCTION)
        .credentials(c -> c.hashing(own).modern().pepper(pepper()).passwordChange(passwordChange()))
        .install();

    assertTrue(finding(runtime.warnings(), MODERN_WITHOUT_BC).isPresent());
    assertFalse(registered(runtime, PasswordHashingService.class),
        "what gets registered is unchanged: nothing");
    assertTrue(JCustosServiceResolver.findCredentialHashingService().isEmpty());
    assertTrue(finding(runtime.warnings(), MISSING_HASHING).isPresent(),
        "the change service has no registered pipeline: " + runtime.warnings());
    assertTrue(finding(runtime.warnings(), PEPPER_NOT_WIRED).isPresent());
  }

  @Test
  @DisplayName("control: .pbkdf2Defaults().pepper(p) - the containment of the playbook - boots STRICT and peppers")
  void pbkdf2DefaultsIsTheContainment() {
    JCustosRuntime runtime = base(JCustosBootstrapMode.STRICT)
        .credentials(c -> c.pbkdf2Defaults().pepper(pepper()))
        .install();

    assertTrue(finding(runtime.warnings(), MODERN_WITHOUT_BC).isEmpty());
    assertTrue(finding(runtime.warnings(), PEPPER_NOT_WIRED).isEmpty());
    assertTrue(registered(runtime, PepperService.class));
    PasswordHashResult hashed = JCustosServiceResolver.credentialHashingService()
        .hash(PASSWORD.toCharArray());
    assertEquals("pepper-2026", PasswordHashCodec.DEFAULT.decode(hashed.encodedHash()).envelope()
        .pepperKeyId().orElseThrow());
  }

  static final class NoSubjectResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.empty();
    }

    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      return Optional.empty();
    }
  }
}
