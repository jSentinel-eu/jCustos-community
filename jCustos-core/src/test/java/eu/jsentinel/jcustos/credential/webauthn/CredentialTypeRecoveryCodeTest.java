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

import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatException;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatVersion;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashValidationException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * {@link CredentialType#RECOVERY_CODE} and {@link CredentialType#WEBAUTHN} (Architecture 2.2 of
 * 00.86.00): the codec carries the recovery-code discriminator, the password pipeline still
 * refuses every envelope that is not a password - a recovery-code hash never verifies as a
 * password - and no envelope carries {@code WEBAUTHN}.
 */
@DisplayName("S2a: CredentialType WEBAUTHN and RECOVERY_CODE")
class CredentialTypeRecoveryCodeTest {

  private static PasswordHashEnvelope envelope(CredentialType type) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put(Pbkdf2ParameterNames.ITERATIONS, "210000");
    params.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    params.put(Pbkdf2ParameterNames.SALT, "ZGVhZGJlZWZkZWFkYmVlZg==");
    return new PasswordHashEnvelope(PasswordHashFormatVersion.V1, type,
        Pbkdf2ParameterNames.ALGORITHM, Pbkdf2ParameterNames.PROVIDER_ID, 1, Optional.empty(),
        params, "aW5uZXJoYXNo");
  }

  private static PasswordHashPolicy policy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "210000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .addAcceptableProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, bounds("16"))
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, bounds("64"))
        .build();
  }

  private static Map<String, String> bounds(String saltLength) {
    Map<String, String> bounds = new LinkedHashMap<>();
    bounds.put(Pbkdf2ParameterNames.ITERATIONS, "210000");
    bounds.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    bounds.put(Pbkdf2ParameterNames.SALT_LENGTH, saltLength);
    return bounds;
  }

  @Test
  @DisplayName("the enumeration keeps PASSWORD first and adds the new types of 00.86.00")
  void constants() {
    assertEquals(List.of(CredentialType.PASSWORD, CredentialType.WEBAUTHN,
        CredentialType.RECOVERY_CODE, CredentialType.EMERGENCY_PUK),
        List.of(CredentialType.values()));
  }

  @Test
  @DisplayName("a RECOVERY_CODE envelope round-trips through the codec")
  void recoveryCodeRoundTrip() {
    PasswordHashCodec codec = PasswordHashCodec.DEFAULT;
    PasswordHashEnvelope original = envelope(CredentialType.RECOVERY_CODE);
    String encoded = codec.encode(original);
    assertEquals(original, codec.decode(encoded).envelope());
    assertEquals(CredentialType.RECOVERY_CODE, codec.decode(encoded).envelope().credentialType());
  }

  @Test
  @DisplayName("the password validator refuses a recovery-code envelope")
  void passwordPipelineRefusesRecoveryCodes() {
    DefaultPasswordHashValidator validator = new DefaultPasswordHashValidator(
        new PasswordHashParameterValidatorRegistry(List.of(new Pbkdf2ParameterValidator())));
    PasswordHashPolicy policy = policy();
    assertThrows(PasswordHashValidationException.class,
        () -> validator.validate(envelope(CredentialType.RECOVERY_CODE), policy));
    validator.validate(envelope(CredentialType.PASSWORD), policy);
  }

  @Test
  @DisplayName("no envelope carries WEBAUTHN: refused when built and when decoded")
  void webAuthnIsNeverAnEnvelope() {
    assertThrows(IllegalArgumentException.class, () -> envelope(CredentialType.WEBAUTHN));
    assertThrows(PasswordHashFormatException.class, () -> PasswordHashCodec.DEFAULT.decode(
        "$pwh$v=1$ct=WEBAUTHN$alg=A$prov=p$pol=1$p=$h=x"));
  }
}
