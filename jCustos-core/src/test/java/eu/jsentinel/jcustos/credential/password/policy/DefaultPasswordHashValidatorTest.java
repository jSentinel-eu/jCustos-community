/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.password.policy;

import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatVersion;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultPasswordHashValidatorTest {

  private final PasswordHashParameterValidatorRegistry registry =
      new PasswordHashParameterValidatorRegistry(List.of(
          new Pbkdf2ParameterValidator()));
  private final PasswordHashValidator validator =
      new DefaultPasswordHashValidator(registry);
  private final PasswordHashPolicy policy = Pbkdf2Defaults.referencePolicy();

  private static String saltOfLength(int n) {
    byte[] b = new byte[n];
    for (int i = 0; i < n; i++) b[i] = (byte) i;
    return Base64.getEncoder().encodeToString(b);
  }

  private PasswordHashEnvelope envelope(Map<String, String> params) {
    return new PasswordHashEnvelope(
        PasswordHashFormatVersion.V1,
        CredentialType.PASSWORD,
        Pbkdf2ParameterNames.ALGORITHM,
        Pbkdf2ParameterNames.PROVIDER_ID,
        1,
        Optional.empty(),
        params,
        "ZGVyaXZlZA=="
    );
  }

  private Map<String, String> validParams() {
    Map<String, String> m = new LinkedHashMap<>();
    m.put(Pbkdf2ParameterNames.ITERATIONS,
        Integer.toString(Pbkdf2Defaults.DEFAULT_ITERATIONS));
    m.put(Pbkdf2ParameterNames.KEY_LENGTH,
        Integer.toString(Pbkdf2Defaults.DEFAULT_KEY_LENGTH));
    m.put(Pbkdf2ParameterNames.SALT,
        saltOfLength(Pbkdf2Defaults.DEFAULT_SALT_LENGTH));
    return m;
  }

  @Test
  @DisplayName("Valid PBKDF2 envelope passes validation")
  void validEnvelopeAccepted() {
    ValidatedPasswordHash result = validator.validate(
        envelope(validParams()), policy);
    assertNotNull(result);
    assertSame(policy, result.validatedAgainst());
  }

  @Test
  @DisplayName("SB24: stored iterations below the policy minimum pass, but are reported below the minimum")
  void iterationsBelowMinimumAcceptedForStoredEnvelope() {
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.ITERATIONS,
        Integer.toString(Pbkdf2Defaults.MIN_ITERATIONS - 1));
    PasswordHashEnvelope stored = envelope(params);
    assertNotNull(validator.validate(stored, policy));
    assertFalse(validator.meetsPolicyMinimum(stored, policy));
    assertTrue(validator.meetsPolicyMinimum(envelope(validParams()), policy));
  }

  @Test
  @DisplayName("SB24: stored iterations below the absolute floor are rejected")
  void iterationsBelowAbsoluteFloorRejected() {
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.ITERATIONS,
        Integer.toString(Pbkdf2Defaults.ABSOLUTE_MIN_ITERATIONS - 1));
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelope(params), policy));
  }

  @Test
  @DisplayName("SB24: rejectBelowMinimumOnVerify keeps the policy minimum on stored envelopes")
  void iterationsBelowMinimumRejectedWhenPolicyOptsIn() {
    PasswordHashPolicy strict = DefaultPasswordHashPolicy.builder()
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.defaultParameters())
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.minimumParameters())
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters())
        .rejectBelowMinimumOnVerify(true)
        .build();
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.ITERATIONS,
        Integer.toString(Pbkdf2Defaults.MIN_ITERATIONS - 1));
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelope(params), strict));
  }

  @Test
  @DisplayName("SB24: the stored-mode floor is never stricter than the policy's own minimum")
  void storedModeNeverStricterThanPolicy() {
    Map<String, String> min = new LinkedHashMap<>(Pbkdf2Defaults.minimumParameters());
    min.put(Pbkdf2ParameterNames.ITERATIONS, "10");
    Map<String, String> defaults = new LinkedHashMap<>(Pbkdf2Defaults.defaultParameters());
    PasswordHashPolicy lenient = DefaultPasswordHashPolicy.builder()
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters())
        .build();
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.ITERATIONS, "10");
    assertNotNull(validator.validate(envelope(params), lenient));
    assertTrue(validator.meetsPolicyMinimum(envelope(params), lenient));
  }

  @Test
  @DisplayName("Iterations above the configured maximum are rejected before any KDF")
  void iterationsAboveMaximumRejected() {
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.ITERATIONS,
        Integer.toString(Pbkdf2Defaults.MAX_ITERATIONS + 1));
    PasswordHashValidationException ex = assertThrows(
        PasswordHashValidationException.class,
        () -> validator.validate(envelope(params), policy));
    assertEquals("pbkdf2 parameter above maximum: i", ex.getMessage());
  }

  @Test
  @DisplayName("SB24: a stored salt below the policy minimum passes and is reported below the minimum")
  void saltBelowMinimumAcceptedForStoredEnvelope() {
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.SALT,
        saltOfLength(Pbkdf2Defaults.MIN_SALT_LENGTH - 1));
    assertNotNull(validator.validate(envelope(params), policy));
    assertFalse(validator.meetsPolicyMinimum(envelope(params), policy));
  }

  @Test
  @DisplayName("SB24: a stored salt below the absolute floor is rejected")
  void saltBelowAbsoluteFloorRejected() {
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.SALT,
        saltOfLength(Pbkdf2Defaults.ABSOLUTE_MIN_SALT_LENGTH - 1));
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelope(params), policy));
  }

  @Test
  @DisplayName("Salt length above maximum is rejected")
  void saltAboveMaximumRejected() {
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.SALT,
        saltOfLength(Pbkdf2Defaults.MAX_SALT_LENGTH + 1));
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelope(params), policy));
  }

  @Test
  @DisplayName("Non-base64 salt fails parameter validation")
  void nonBase64SaltRejected() {
    Map<String, String> params = validParams();
    params.put(Pbkdf2ParameterNames.SALT, "@@@@@");
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelope(params), policy));
  }

  @Test
  @DisplayName("Unknown algorithm is rejected")
  void unknownAlgorithmRejected() {
    PasswordHashEnvelope env = new PasswordHashEnvelope(
        PasswordHashFormatVersion.V1,
        CredentialType.PASSWORD,
        "Argon2id",
        "argon2-bc",
        1,
        Optional.empty(),
        validParams(),
        "ZGVyaXZlZA=="
    );
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(env, policy));
  }

  @Test
  @DisplayName("SL030: a provider the policy does not list is refused with its own exception")
  void providerNotInPolicyIsRefused() {
    PasswordHashEnvelope env = envelopeOf("other-provider", Optional.empty());
    assertThrows(ProviderNotAcceptedException.class, () -> validator.validate(env, policy));
  }

  @Test
  @DisplayName("SL030: a provider that is accepted but not preferred passes validation")
  void acceptedButNotPreferredProviderPasses() {
    PasswordHashPolicy withSecond = pbkdf2Policy(b -> b.addAcceptableProviderId("other-provider"));
    assertNotNull(validator.validate(envelopeOf("other-provider", Optional.empty()), withSecond));
  }

  @Test
  @DisplayName("SL051: without pepper settings an envelope without a pepper still passes")
  void noPepperSettingKeepsUnpepperedEnvelope() {
    assertNotNull(validator.validate(
        envelopeOf(Pbkdf2ParameterNames.PROVIDER_ID, Optional.empty()), policy));
  }

  @Test
  @DisplayName("SL051: requirePepper refuses an envelope without a pepper, not one with")
  void requiredPepperRefusesUnpepperedEnvelope() {
    PasswordHashPolicy required = pbkdf2Policy(b -> b.requirePepper(true));
    assertTrue(required.pepperRequired());
    assertThrows(PepperRequiredException.class, () -> validator.validate(
        envelopeOf(Pbkdf2ParameterNames.PROVIDER_ID, Optional.empty()), required));
    assertNotNull(validator.validate(
        envelopeOf(Pbkdf2ParameterNames.PROVIDER_ID, Optional.of("k1")), required));
  }

  @Test
  @DisplayName("SL051: a non-empty set of accepted pepper keys refuses every other key id")
  void acceptedPepperKeysRefuseOtherKeys() {
    PasswordHashPolicy onlyK2 = pbkdf2Policy(b -> b.acceptPepperKeyId("k2"));
    PepperKeyNotAcceptedException refused = assertThrows(PepperKeyNotAcceptedException.class,
        () -> validator.validate(
            envelopeOf(Pbkdf2ParameterNames.PROVIDER_ID, Optional.of("k1")), onlyK2));
    assertFalse(refused.getMessage().contains("k1"), "the message never names the key id");
    assertNotNull(validator.validate(
        envelopeOf(Pbkdf2ParameterNames.PROVIDER_ID, Optional.of("k2")), onlyK2));
    // without requirePepper an envelope without a pepper is not governed by the key set
    assertNotNull(validator.validate(
        envelopeOf(Pbkdf2ParameterNames.PROVIDER_ID, Optional.empty()), onlyK2));
  }

  @Test
  @DisplayName("SL030/SL051: the acceptance gates run last, so earlier refusals keep their classification")
  void acceptanceGatesRunAfterTheOtherChecks() {
    PasswordHashPolicy strict = pbkdf2Policy(b -> b.requirePepper(true).acceptPepperKeyId("k2"));
    // newer policy version, provider not listed, no pepper: still the SB25 refusal
    PasswordHashEnvelope newer = new PasswordHashEnvelope(PasswordHashFormatVersion.V1,
        CredentialType.PASSWORD, Pbkdf2ParameterNames.ALGORITHM, "other-provider",
        strict.policyVersion() + 1, Optional.empty(), validParams(), "ZGVyaXZlZA==");
    assertThrows(NewerPolicyVersionException.class, () -> validator.validate(newer, strict));

    // damaged parameters, provider not listed, refused pepper key: still INVALID_PARAMETERS
    Map<String, String> damaged = validParams();
    damaged.put(Pbkdf2ParameterNames.ITERATIONS,
        Integer.toString(Pbkdf2Defaults.ABSOLUTE_MIN_ITERATIONS - 1));
    PasswordHashEnvelope broken = new PasswordHashEnvelope(PasswordHashFormatVersion.V1,
        CredentialType.PASSWORD, Pbkdf2ParameterNames.ALGORITHM, "other-provider",
        strict.policyVersion(), Optional.of("k1"), damaged, "ZGVyaXZlZA==");
    PasswordHashValidationException invalid = assertThrows(
        PasswordHashValidationException.class, () -> validator.validate(broken, strict));
    assertEquals(PasswordHashValidationException.class, invalid.getClass(),
        "damaged parameters are refused as such, not by an acceptance gate");
  }

  private PasswordHashEnvelope envelopeOf(String providerId, Optional<String> pepperKeyId) {
    return new PasswordHashEnvelope(
        PasswordHashFormatVersion.V1,
        CredentialType.PASSWORD,
        Pbkdf2ParameterNames.ALGORITHM,
        providerId,
        1,
        pepperKeyId,
        validParams(),
        "ZGVyaXZlZA=="
    );
  }

  private static PasswordHashPolicy pbkdf2Policy(
      Consumer<DefaultPasswordHashPolicy.Builder> extra) {
    DefaultPasswordHashPolicy.Builder builder = DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.defaultParameters())
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.minimumParameters())
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters());
    extra.accept(builder);
    return builder.build();
  }

  private PasswordHashEnvelope envelopeOfPolicyVersion(int policyVersion) {
    return new PasswordHashEnvelope(
        PasswordHashFormatVersion.V1,
        CredentialType.PASSWORD,
        Pbkdf2ParameterNames.ALGORITHM,
        Pbkdf2ParameterNames.PROVIDER_ID,
        policyVersion,
        Optional.empty(),
        validParams(),
        "ZGVyaXZlZA=="
    );
  }

  private static DefaultPasswordHashPolicy.Builder referenceBuilder() {
    return DefaultPasswordHashPolicy.builder()
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.defaultParameters())
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.minimumParameters())
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters());
  }

  @Test
  @DisplayName("Envelope newer than the active policy version is rejected")
  void newerEnvelopePolicyVersionRejected() {
    assertTrue(policy.rejectNewerPolicyVersions());
    NewerPolicyVersionException e = assertThrows(NewerPolicyVersionException.class,
        () -> validator.validate(envelopeOfPolicyVersion(2), policy));
    assertInstanceOf(PasswordHashValidationException.class, e);
  }

  @Test
  @DisplayName("SB25: with rejectNewerPolicyVersions(false) a newer envelope passes when it meets the bounds")
  void newerEnvelopePolicyVersionAcceptedWhenPolicyOptsOut() {
    PasswordHashPolicy lenient = referenceBuilder().rejectNewerPolicyVersions(false).build();
    assertFalse(lenient.rejectNewerPolicyVersions());
    assertNotNull(validator.validate(envelopeOfPolicyVersion(2), lenient));
  }

  @Test
  @DisplayName("SB25: rejectNewerPolicyVersions(true) refuses a newer envelope with NewerPolicyVersionException")
  void newerEnvelopePolicyVersionRejectedWhenPolicyOptsIn() {
    PasswordHashPolicy strict = referenceBuilder().rejectNewerPolicyVersions(true).build();
    NewerPolicyVersionException e = assertThrows(NewerPolicyVersionException.class,
        () -> validator.validate(envelopeOfPolicyVersion(2), strict));
    assertEquals(2, e.envelopePolicyVersion());
    assertEquals(1, e.activePolicyVersion());
    assertInstanceOf(PasswordHashValidationException.class, e);
    // the same and older versions are unaffected by the switch
    assertNotNull(validator.validate(envelopeOfPolicyVersion(1), strict));
  }

  @Test
  @DisplayName("SB25: rejectPolicyVersion still refuses one newer version with rejectNewerPolicyVersions(false)")
  void explicitlyRejectedNewerVersionRefused() {
    PasswordHashPolicy rejectsTwo = referenceBuilder()
        .rejectNewerPolicyVersions(false)
        .rejectPolicyVersion(2)
        .build();
    PasswordHashValidationException e = assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelopeOfPolicyVersion(2), rejectsTwo));
    assertFalse(e instanceof NewerPolicyVersionException);
    assertNotNull(validator.validate(envelopeOfPolicyVersion(3), rejectsTwo));
  }

  @Test
  @DisplayName("Algorithm without a registered parameter validator is rejected")
  void algorithmWithoutValidatorRejected() {
    PasswordHashParameterValidatorRegistry empty =
        new PasswordHashParameterValidatorRegistry(List.of());
    PasswordHashValidator validatorNoPbkdf2 =
        new DefaultPasswordHashValidator(empty);
    assertThrows(PasswordHashValidationException.class,
        () -> validatorNoPbkdf2.validate(envelope(validParams()), policy));
  }

  @Test
  @DisplayName("Missing iterations parameter is rejected before KDF would run")
  void missingIterationsRejectedBeforeAnyExpensiveWork() {
    Map<String, String> params = validParams();
    params.remove(Pbkdf2ParameterNames.ITERATIONS);
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelope(params), policy));
  }

  @Test
  @DisplayName("Registry rejects duplicate validators for the same algorithm")
  void registryRejectsDuplicateValidators() {
    assertThrows(IllegalArgumentException.class,
        () -> new PasswordHashParameterValidatorRegistry(List.of(
            new Pbkdf2ParameterValidator(),
            new Pbkdf2ParameterValidator())));
  }
}
