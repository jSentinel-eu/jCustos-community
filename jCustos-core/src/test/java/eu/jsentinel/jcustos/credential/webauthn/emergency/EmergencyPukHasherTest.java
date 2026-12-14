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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S12 (00.86.00; Architecture-WebAuthn 8.2): the PUK is stored only as a KDF hash labelled
 * {@code EMERGENCY_PUK}, every check costs exactly one KDF run, and no other kind of hash is
 * accepted. Real password pipeline, no mocks.
 */
@DisplayName("S12 - EmergencyPukHasher")
class EmergencyPukHasherTest {

  private final EmergencyFixture.CountingLimiter kdf = new EmergencyFixture.CountingLimiter();
  private final PasswordHashingService hashing = EmergencyFixture.hashing(kdf);
  private final EmergencyPukHasher hasher = new EmergencyPukHasher(hashing);
  private final SecretValue puk = EmergencyPukFormat.canonical(
      EmergencyPukFormat.generate(new SecureRandom())).getOrThrow();

  private static String relabel(String encoded, CredentialType type) {
    PasswordHashEnvelope envelope = PasswordHashCodec.DEFAULT.decode(encoded).envelope();
    return PasswordHashCodec.DEFAULT.encode(new PasswordHashEnvelope(envelope.formatVersion(),
        type, envelope.algorithm(), envelope.providerId(), envelope.policyVersion(),
        envelope.pepperKeyId(), envelope.parameters(), envelope.innerHash()));
  }

  @Test
  @DisplayName("the hash is an EMERGENCY_PUK envelope that does not contain the PUK")
  void hashIsLabelled() {
    String hash = hasher.hash(puk);
    assertTrue(EmergencyPukHasher.isPukHash(hash));
    assertEquals(CredentialType.EMERGENCY_PUK,
        PasswordHashCodec.DEFAULT.decode(hash).envelope().credentialType());
    assertFalse(hash.contains(new String(puk.asChars())));
    assertFalse(EmergencyPukHasher.isPukHash(null));
    assertFalse(EmergencyPukHasher.isPukHash("not an envelope"));
  }

  @Test
  @DisplayName("the right PUK matches, a wrong one does not - one KDF run each")
  void matches() {
    String hash = hasher.hash(puk);
    SecretValue other = EmergencyPukFormat.canonical(
        EmergencyPukFormat.generate(new SecureRandom())).getOrThrow();
    int before = kdf.leases.get();
    assertTrue(hasher.matches(puk, Optional.of(hash)));
    assertFalse(hasher.matches(other, Optional.of(hash)));
    assertEquals(before + 2, kdf.leases.get());
  }

  @Test
  @DisplayName("no stored PUK and a foreign envelope cost one dummy KDF run and never match")
  void constantCost() {
    String asPassword = relabel(hasher.hash(puk), CredentialType.PASSWORD);
    String asRecoveryCode = relabel(hasher.hash(puk), CredentialType.RECOVERY_CODE);
    int before = kdf.leases.get();
    assertFalse(hasher.matches(puk, Optional.empty()));
    assertFalse(hasher.matches(puk, Optional.of(asPassword)));
    assertFalse(hasher.matches(puk, Optional.of(asRecoveryCode)));
    assertFalse(hasher.matches(puk, Optional.of("garbage")));
    assertEquals(before + 4, kdf.leases.get());
  }

  @Test
  @DisplayName("a PUK hash never verifies as a password in the password pipeline")
  void neverAPassword() {
    CredentialVerificationResult asPassword = hashing.verify(puk, hasher.hash(puk));
    assertFalse(asPassword instanceof CredentialVerificationResult.Verified);
  }

  @Test
  @DisplayName("a KDF the limiter sheds is no mismatch but unavailable")
  void shed() {
    String hash = hasher.hash(puk);
    KdfExecutionLimiter refusing = Optional::empty;
    EmergencyPukHasher shedding = new EmergencyPukHasher(EmergencyFixture.hashing(refusing));
    assertInstanceOf(CredentialVerificationUnavailableException.class,
        assertThrows(RuntimeException.class, () -> shedding.matches(puk, Optional.of(hash))));
    assertThrows(CredentialVerificationUnavailableException.class,
        () -> shedding.matches(puk, Optional.empty()));
  }
}
