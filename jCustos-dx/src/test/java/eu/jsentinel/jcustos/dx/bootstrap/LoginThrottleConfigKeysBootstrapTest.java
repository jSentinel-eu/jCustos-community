package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_ADDRESS_THRESHOLD_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_THRESHOLD_PROPERTY;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB68 (CWE-684): the bootstrap tells the operator when login-throttle keys are set but the
 * registered policy does not take its limits from them ({@code bruteforce/config-keys-ignored}),
 * and it stops on an invalid key when the resolver default reads them. The keys are real system
 * properties, set and removed by each test; the bootstrap runs the shared configuration pass of
 * the adapters, {@code applyCommonConfiguration}.
 */
@DisplayName("SB68 - bootstrap findings about the login-throttle keys")
class LoginThrottleConfigKeysBootstrapTest {

  private static final String KEYS_IGNORED = "bruteforce/config-keys-ignored";
  private static final String ADDRESS_WITHOUT_RESOLVER = "bruteforce/address-limit-without-resolver";
  private static final List<String> KEYS = List.of(LOGIN_THRESHOLD_PROPERTY,
      LOGIN_ADDRESS_THRESHOLD_PROPERTY, LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY);

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    KEYS.forEach(System::clearProperty);
  }

  private static TestBootstrap production(String adapter) {
    return new TestBootstrap(adapter).mode(JCustosBootstrapMode.PRODUCTION);
  }

  private static List<JCustosBootstrapWarning> findings(List<JCustosBootstrapWarning> warnings,
                                                        String code) {
    return warnings.stream().filter(w -> w.code().equals(code)).toList();
  }

  private static InMemoryLoginAttemptPolicy builtInCode() {
    return new InMemoryLoginAttemptPolicy(LoginAttemptLimits.defaults(), Clock.systemUTC(), null);
  }

  @Test
  @DisplayName("a key is set, the policy was built in code: a WARNING that names the key, not its value")
  void keySetButPolicyBuiltInCode() {
    System.setProperty(LOGIN_THRESHOLD_PROPERTY, "3");
    List<JCustosBootstrapWarning> found = findings(
        production("VAADIN").bruteForce(builtInCode()).apply(), KEYS_IGNORED);
    assertEquals(1, found.size());
    JCustosBootstrapWarning warning = found.getFirst();
    assertEquals(Severity.WARNING, warning.severity());
    assertTrue(warning.message().contains(LOGIN_THRESHOLD_PROPERTY), warning.message());
    assertFalse(warning.message().contains("=3") || warning.message().contains(" 3"),
        "names only: " + warning.message());
    assertTrue(warning.suggestedFix().contains("loadLimits()"), warning.suggestedFix());
  }

  @Test
  @DisplayName("without a key the finding is absent")
  void noKeyNoFinding() {
    assertTrue(findings(production("REST").bruteForce(builtInCode()).apply(), KEYS_IGNORED)
        .isEmpty());
  }

  @Test
  @DisplayName("not reported: a policy built from loadLimits(), a no-argument constructor, the resolver default")
  void keysInEffectAreNotReported() {
    System.setProperty(LOGIN_THRESHOLD_PROPERTY, "3");
    assertTrue(findings(production("REST").bruteForce(new InMemoryLoginAttemptPolicy(
            new LoginAttemptConfigurationLoader().loadLimits(), Clock.systemUTC(), null)).apply(),
        KEYS_IGNORED).isEmpty(), "built from loadLimits()");

    JCustosServiceResolver.resetAll();
    assertTrue(findings(production("REST").bruteForce(
            new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore())).apply(),
        KEYS_IGNORED).isEmpty(), "StoreBackedLoginAttemptPolicy(store)");

    JCustosServiceResolver.resetAll();
    assertTrue(findings(production("REST").apply(), KEYS_IGNORED).isEmpty(),
        "the resolver default reads the keys");
    assertEquals(3, ((InMemoryLoginAttemptPolicy) JCustosServiceResolver.loginAttemptPolicy())
        .limits().perAccount().failureThreshold(), "and was created with them");

    JCustosServiceResolver.resetAll();
    assertTrue(findings(production("REST").bruteForce(new NoopLoginAttemptPolicy()).apply(),
        KEYS_IGNORED).isEmpty(), "the no-op has a finding of its own");
  }

  @Test
  @DisplayName("the standalone adapter reports it too: StandaloneLoginFlow uses the same policy")
  void standaloneReportsIgnoredKeys() {
    System.setProperty(LOGIN_THRESHOLD_PROPERTY, "3");
    assertEquals(1, findings(production("STANDALONE").bruteForce(builtInCode()).apply(),
        KEYS_IGNORED).size());
  }

  @Test
  @DisplayName("a policy of another type: reported, jCustos cannot tell whether it reads the keys")
  void foreignPolicyIsReported() {
    System.setProperty(LOGIN_THRESHOLD_PROPERTY, "3");
    List<JCustosBootstrapWarning> found = findings(production("REST")
        .bruteForce(new LoginAttemptPolicy() {
          @Override
          public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
            return LoginAttemptDecision.allowed();
          }

          @Override
          public void recordFailure(LoginAttemptContext context) {
          }

          @Override
          public void recordSuccess(LoginAttemptContext context) {
          }
        }).apply(), KEYS_IGNORED);
    assertEquals(1, found.size());
    assertTrue(found.getFirst().message().contains("cannot tell"), found.getFirst().message());
  }

  @Test
  @DisplayName("fail closed: an invalid key stops the bootstrap when the resolver default reads it")
  void invalidKeyStopsTheStart() {
    System.setProperty(LOGIN_ADDRESS_THRESHOLD_PROPERTY, "3");
    System.setProperty(LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY, "200");
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> production("VAADIN").apply());
    assertTrue(refused.getMessage().contains(LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY),
        refused.getMessage());
  }

  @Test
  @DisplayName("an invalid key beside a policy built in code is ignored, and the finding says so")
  void invalidKeyBesideACodePolicyIsReported() {
    System.setProperty(LOGIN_ADDRESS_THRESHOLD_PROPERTY, "3");
    System.setProperty(LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY, "200");
    List<JCustosBootstrapWarning> found = findings(
        production("REST").bruteForce(builtInCode()).apply(), KEYS_IGNORED);
    assertEquals(1, found.size());
    assertTrue(found.getFirst().message().contains("invalid"), found.getFirst().message());
    assertFalse(found.getFirst().message().contains("200"), found.getFirst().message());
  }

  @Test
  @DisplayName("the address threshold key switches on the default's address counter, so a missing resolver is reported")
  void addressKeyOnTheDefaultNeedsAResolver() {
    System.setProperty(LOGIN_ADDRESS_THRESHOLD_PROPERTY, "50");
    assertEquals(1, findings(production("REST").apply(), ADDRESS_WITHOUT_RESOLVER).size());
  }

  // ── test double ──────────────────────────────────────────────────

  /** Runs the shared configuration pass of the adapters for one adapter kind. */
  private static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {
    private final AdapterKind adapter;

    /** @param adapter the name of an {@code AdapterKind}: REST, VAADIN or STANDALONE */
    private TestBootstrap(String adapter) {
      this.adapter = AdapterKind.valueOf(adapter);
    }

    List<JCustosBootstrapWarning> apply() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyCommonConfiguration(adapter, services, warnings);
      return warnings;
    }
  }
}
