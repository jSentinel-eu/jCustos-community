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
package eu.jsentinel.jcustos.credential.webauthn;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("WebAuthnConfigurationKeys - the jcustos.webauthn.* keys (S9)")
class WebAuthnConfigurationKeysTest {

  private static final SecurityKeyPolicy POLICY = SecurityKeyPolicy.of(List.of(
      RoleSecurityKeyRule.optional(new RoleName("user"))));

  private static WebAuthnConfigurationKeys keys(Map<String, String> props, Map<String, String> env) {
    return new WebAuthnConfigurationKeys(props::get, env::get);
  }

  @Test
  @DisplayName("nothing set: no names, no RP ID, no origins, the policy unchanged")
  void nothingSet() {
    WebAuthnConfigurationKeys keys = keys(Map.of(), Map.of());
    assertEquals(List.of(), List.copyOf(keys.keysSet()));
    assertEquals(Optional.empty(), keys.rpId());
    assertEquals(Optional.empty(), keys.origins());
    assertEquals(POLICY, keys.applyTo(POLICY).getOrThrow());
  }

  @Test
  @DisplayName("system property wins over the environment variable; names come in declaration order")
  void propertyWinsAndNames() {
    WebAuthnConfigurationKeys keys = keys(
        Map.of(WebAuthnConfigurationKeys.RP_ID_PROPERTY, " app.example "),
        Map.of(WebAuthnConfigurationKeys.RP_ID_ENV, "other.example",
            WebAuthnConfigurationKeys.ORIGINS_ENV, "https://app.example, ,https://www.app.example",
            WebAuthnConfigurationKeys.RECOVERY_CODE_COUNT_ENV, "12"));

    assertEquals(Optional.of("app.example"), keys.rpId());
    assertEquals(Optional.of(Set.of("https://app.example", "https://www.app.example")),
        keys.origins());
    assertEquals(List.of(WebAuthnConfigurationKeys.RP_ID_PROPERTY,
            WebAuthnConfigurationKeys.ORIGINS_ENV, WebAuthnConfigurationKeys.RECOVERY_CODE_COUNT_ENV),
        List.copyOf(keys.keysSet()));
    assertEquals(List.of(WebAuthnConfigurationKeys.RECOVERY_CODE_COUNT_ENV),
        List.copyOf(keys.policyKeysSet()));
  }

  @Test
  @DisplayName("blank values count as not set; an origins key of commas only lists no origin")
  void blankValues() {
    WebAuthnConfigurationKeys keys = keys(
        Map.of(WebAuthnConfigurationKeys.RP_ID_PROPERTY, "  ",
            WebAuthnConfigurationKeys.ORIGINS_PROPERTY, " , "),
        Map.of());
    assertEquals(Optional.empty(), keys.rpId());
    assertEquals(Optional.empty(), keys.origins());
    assertEquals(List.of(WebAuthnConfigurationKeys.ORIGINS_PROPERTY), List.copyOf(keys.keysSet()));
  }

  @Test
  @DisplayName("applyTo sets periods and count, keeps rules and fallback")
  void applyTo() {
    SecurityKeyPolicy applied = keys(Map.of(
            WebAuthnConfigurationKeys.ENROLMENT_GRACE_PERIOD_PROPERTY, "P3D",
            WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_PROPERTY, "PT2M",
            WebAuthnConfigurationKeys.RECOVERY_CODE_COUNT_PROPERTY, "16"), Map.of())
        .applyTo(POLICY).getOrThrow();

    assertEquals(Duration.ofDays(3), applied.enrolmentGracePeriod());
    assertEquals(Duration.ofMinutes(2), applied.stepUpMaxAge());
    assertEquals(16, applied.recoveryCodeCount());
    assertSame(POLICY.fallback(), applied.fallback());
    assertEquals(POLICY.rules(), applied.rules());
  }

  @Test
  @DisplayName("a grace period of zero is allowed (no period)")
  void zeroGracePeriod() {
    SecurityKeyPolicy applied = keys(Map.of(
        WebAuthnConfigurationKeys.ENROLMENT_GRACE_PERIOD_PROPERTY, "PT0S"), Map.of())
        .applyTo(POLICY).getOrThrow();
    assertEquals(Duration.ZERO, applied.enrolmentGracePeriod());
  }

  @ParameterizedTest(name = "{0}={1}")
  @CsvSource({
      "jcustos.webauthn.enrolment-grace-period, seven days",
      "jcustos.webauthn.enrolment-grace-period, -P1D",
      "jcustos.webauthn.step-up-max-age, PT0S",
      "jcustos.webauthn.step-up-max-age, -PT5M",
      "jcustos.webauthn.recovery-code-count, 0",
      "jcustos.webauthn.recovery-code-count, 101",
      "jcustos.webauthn.recovery-code-count, ten"})
  @DisplayName("an unreadable or out-of-range value fails with the key name, never the value")
  void invalidValue(String key, String value) {
    Result<SecurityKeyPolicy, String> result = keys(Map.of(key, value), Map.of()).applyTo(POLICY);
    assertTrue(result instanceof Result.Failure<SecurityKeyPolicy, String>);
    assertEquals(key, ((Result.Failure<SecurityKeyPolicy, String>) result).error());
  }

  @Test
  @DisplayName("an invalid environment variable is named as the variable")
  void invalidEnvironmentVariable() {
    Result<SecurityKeyPolicy, String> result = keys(Map.of(),
        Map.of(WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_ENV, "soon")).applyTo(POLICY);
    assertEquals(WebAuthnConfigurationKeys.STEP_UP_MAX_AGE_ENV,
        ((Result.Failure<SecurityKeyPolicy, String>) result).error());
  }
}
