/*-
 * #%L
 * Security Crypto — BouncyCastle
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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
package eu.jsentinel.jcustos.credential.password.bouncycastle;

import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idDefaults;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idParameterValidator;
import eu.jsentinel.jcustos.credential.password.bouncycastle.bcrypt.BcryptDefaults;
import eu.jsentinel.jcustos.credential.password.bouncycastle.bcrypt.BcryptParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.bcrypt.BcryptParameterValidator;
import eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt.ScryptDefaults;
import eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt.ScryptParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt.ScryptParameterValidator;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashValidationException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC043 (00.87.00, CWE-916): the shipped Argon2id and scrypt minimum maps match the OWASP
 * Password Storage Cheat Sheet - Argon2id {@code t=2} with 19 MiB (until 00.87.00 {@code t=1}),
 * scrypt {@code r=8} (until 00.87.00 {@code r=4}) - and the OWASP baseline advisory reports
 * defaults below the table even where a deliberately lowered policy admits them. Real
 * validators and policies, {@link SecureRandom} salts; no mocks.
 */
@DisplayName("SC043 - Argon2id and scrypt floors at the OWASP minimum")
class KdfOwaspFloorTest {

  private static final SecureRandom RANDOM = new SecureRandom();

  private static String salt() {
    byte[] salt = new byte[16];
    RANDOM.nextBytes(salt);
    return Base64.getEncoder().encodeToString(salt);
  }

  private static Map<String, String> argon2id(int t, int m) {
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put(Argon2idParameterNames.ITERATIONS, Integer.toString(t));
    parameters.put(Argon2idParameterNames.MEMORY_KIB, Integer.toString(m));
    parameters.put(Argon2idParameterNames.PARALLELISM, "1");
    parameters.put(Argon2idParameterNames.HASH_LENGTH, "32");
    return parameters;
  }

  private static Map<String, String> withSalt(Map<String, String> parameters, String saltKey) {
    Map<String, String> salted = new LinkedHashMap<>(parameters);
    salted.put(saltKey, salt());
    return salted;
  }

  private static Map<String, String> scrypt(int n, int r, int p) {
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put(ScryptParameterNames.N, Integer.toString(n));
    parameters.put(ScryptParameterNames.R, Integer.toString(r));
    parameters.put(ScryptParameterNames.P, Integer.toString(p));
    parameters.put(ScryptParameterNames.HASH_LENGTH, "32");
    return parameters;
  }

  @Test
  @DisplayName("Argon2id: t=1 with 19 MiB is refused, t=2 with 19 MiB passes the shipped bounds")
  void argon2idFloorIsTheOwaspRow() {
    Argon2idParameterValidator validator = new Argon2idParameterValidator();
    assertEquals(2, Argon2idDefaults.MIN_ITERATIONS);
    assertThrows(PasswordHashValidationException.class, () -> validator.validate(
        withSalt(argon2id(1, 19_456), Argon2idParameterNames.SALT),
        Argon2idDefaults.minimumParameters(), Argon2idDefaults.maximumParameters()));
    validator.validate(withSalt(argon2id(2, 19_456), Argon2idParameterNames.SALT),
        Argon2idDefaults.minimumParameters(), Argon2idDefaults.maximumParameters());
    // SC043-D1, option a: single limits - the OWASP row t=1, m=47104 is refused by the
    // shipped minimum as well; an operator lowers the minimum map deliberately to use it
    assertThrows(PasswordHashValidationException.class, () -> validator.validate(
        withSalt(argon2id(1, 47_104), Argon2idParameterNames.SALT),
        Argon2idDefaults.minimumParameters(), Argon2idDefaults.maximumParameters()));
  }

  @Test
  @DisplayName("scrypt: r=4 is refused, r=8 passes the shipped bounds")
  void scryptFloorIsTheOwaspBlockSize() {
    ScryptParameterValidator validator = new ScryptParameterValidator();
    assertEquals(8, ScryptDefaults.MIN_R);
    assertThrows(PasswordHashValidationException.class, () -> validator.validate(
        withSalt(scrypt(131_072, 4, 1), ScryptParameterNames.SALT),
        ScryptDefaults.minimumParameters(), ScryptDefaults.maximumParameters()));
    validator.validate(withSalt(scrypt(131_072, 8, 1), ScryptParameterNames.SALT),
        ScryptDefaults.minimumParameters(), ScryptDefaults.maximumParameters());
  }

  @Test
  @DisplayName("a policy with Argon2id defaults t=1, m=19456 under the shipped bounds is not built")
  void weakArgon2idPolicyIsRefused() {
    assertThrows(RuntimeException.class, () -> DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Argon2idParameterNames.ALGORITHM)
        .preferredProviderId(Argon2idParameterNames.PROVIDER_ID)
        .defaultParameters(Argon2idParameterNames.ALGORITHM, argon2id(1, 19_456))
        .minimumParameters(Argon2idParameterNames.ALGORITHM, Argon2idDefaults.minimumParameters())
        .maximumParameters(Argon2idParameterNames.ALGORITHM, Argon2idDefaults.maximumParameters())
        .build());
  }

  @Test
  @DisplayName("the baseline advisory follows the OWASP tables and is silent for the defaults")
  void baselineAdvisoryFollowsTheOwaspTables() {
    Argon2idParameterValidator argon = new Argon2idParameterValidator();
    assertTrue(argon.baselineAdvisory(Argon2idDefaults.defaultParameters()).isEmpty());
    assertTrue(argon.baselineAdvisory(argon2id(1, 19_456)).isPresent());
    assertTrue(argon.baselineAdvisory(argon2id(1, 47_104)).isEmpty());
    assertTrue(argon.baselineAdvisory(argon2id(2, 19_456)).isEmpty());
    assertTrue(argon.baselineAdvisory(argon2id(3, 12_287)).isPresent());
    assertTrue(argon.baselineAdvisory(argon2id(7, 7_168)).isEmpty());

    ScryptParameterValidator scrypt = new ScryptParameterValidator();
    assertTrue(scrypt.baselineAdvisory(ScryptDefaults.defaultParameters()).isEmpty());
    assertTrue(scrypt.baselineAdvisory(scrypt(131_072, 4, 1)).isPresent());
    assertTrue(scrypt.baselineAdvisory(scrypt(65_536, 8, 1)).isPresent());
    assertTrue(scrypt.baselineAdvisory(scrypt(65_536, 8, 2)).isEmpty());
    assertTrue(scrypt.baselineAdvisory(scrypt(8_192, 8, 10)).isEmpty());

    BcryptParameterValidator bcrypt = new BcryptParameterValidator();
    Map<String, String> cost9 = new LinkedHashMap<>(BcryptDefaults.defaultParameters());
    cost9.put(BcryptParameterNames.COST, "9");
    assertTrue(bcrypt.baselineAdvisory(BcryptDefaults.defaultParameters()).isEmpty());
    assertTrue(bcrypt.baselineAdvisory(cost9).isPresent());
  }

  @Test
  @DisplayName("a deliberately lowered Argon2id policy builds, and the pipeline validator reports it")
  void loweredPolicyIsReportedByTheEnvelopeValidator() {
    Map<String, String> loweredMinimum = new LinkedHashMap<>(Argon2idDefaults.minimumParameters());
    loweredMinimum.put(Argon2idParameterNames.ITERATIONS, "1");
    PasswordHashPolicy lowered = DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Argon2idParameterNames.ALGORITHM)
        .preferredProviderId(Argon2idParameterNames.PROVIDER_ID)
        .defaultParameters(Argon2idParameterNames.ALGORITHM, argon2id(1, 19_456))
        .minimumParameters(Argon2idParameterNames.ALGORITHM, loweredMinimum)
        .maximumParameters(Argon2idParameterNames.ALGORITHM, Argon2idDefaults.maximumParameters())
        .build();
    DefaultPasswordHashValidator validator = new DefaultPasswordHashValidator(
        new PasswordHashParameterValidatorRegistry(List.of(new Argon2idParameterValidator())));
    Optional<String> advisory = validator.baselineAdvisory(lowered);
    assertTrue(advisory.isPresent() && advisory.get().contains("47104"), advisory.toString());
    assertTrue(validator.baselineAdvisory(Argon2idDefaults.referencePolicy()).isEmpty());
  }
}
