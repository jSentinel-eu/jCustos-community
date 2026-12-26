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
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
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

  // ---------------------------------------------------------------------------------------
  // SC003: three outcomes

  private PasswordHashingService peppered(String keyId, int iterations, int maxIterations) {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    return PasswordHashingServices.defaults(EmergencyFixture.policy(iterations, maxIterations),
        kdf, InMemoryPepperService.withActiveKey(keyId, key),
        VerificationCostFloor.of(Duration.ofMillis(1)));
  }

  @Test
  @DisplayName("SC003: match, mismatch and nothing stored are told apart - one KDF run each")
  void check_matchAndMismatch() {
    String hash = hasher.hash(puk);
    SecretValue other = EmergencyPukFormat.canonical(
        EmergencyPukFormat.generate(new SecureRandom())).getOrThrow();
    int before = kdf.leases.get();

    assertInstanceOf(PukCheck.Match.class, hasher.check(puk, Optional.of(hash)));
    assertInstanceOf(PukCheck.Mismatch.class, hasher.check(other, Optional.of(hash)));
    assertInstanceOf(PukCheck.Mismatch.class, hasher.check(puk, Optional.empty()));
    assertEquals(before + 3, kdf.leases.get());
  }

  @Test
  @DisplayName("SC003: the pepper key of the hash removed - unverifiable, names the key, one run")
  void check_pepperKeyRemoved_isUnverifiable() {
    String hash = new EmergencyPukHasher(peppered("k1", 1000, 2000)).hash(puk);
    EmergencyPukHasher rotated = new EmergencyPukHasher(peppered("k2", 1000, 2000));
    int before = kdf.leases.get();

    PukCheck.Unverifiable unverifiable = assertInstanceOf(PukCheck.Unverifiable.class,
        rotated.check(puk, Optional.of(hash)));

    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY,
        unverifiable.reason());
    assertEquals(Optional.of("k1"), unverifiable.pepperKeyId());
    assertEquals(before + 1, kdf.leases.get(), "the cost stays one KDF run");
    assertFalse(rotated.matches(puk, Optional.of(hash)), "the deprecated delegate");
  }

  @Test
  @DisplayName("SC003: the policy's maximum lowered below the hash - unverifiable, one run")
  void check_maximumLowered_isUnverifiable() {
    String hash = new EmergencyPukHasher(peppered("k1", 1500, 2000)).hash(puk);
    EmergencyPukHasher narrowed = new EmergencyPukHasher(peppered("k1", 1000, 1200));
    int before = kdf.leases.get();

    PukCheck.Unverifiable unverifiable = assertInstanceOf(PukCheck.Unverifiable.class,
        narrowed.check(puk, Optional.of(hash)));

    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        unverifiable.reason());
    assertEquals(before + 1, kdf.leases.get());
  }

  @Test
  @DisplayName("SC003: a stored value that is no PUK envelope is unverifiable, one dummy run")
  void check_foreignOrBrokenEnvelope_isUnverifiable() {
    String asPassword = relabel(hasher.hash(puk), CredentialType.PASSWORD);
    int before = kdf.leases.get();

    assertEquals(new PukCheck.Unverifiable(
            InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR, Optional.empty()),
        hasher.check(puk, Optional.of(asPassword)));
    assertEquals(new PukCheck.Unverifiable(
            InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR, Optional.empty()),
        hasher.check(puk, Optional.of("garbage")));
    assertEquals(before + 2, kdf.leases.get());
  }

  @Test
  @DisplayName("SC003: a wrong PUK under a rotated pepper is unverifiable too - the outcome does "
      + "not depend on the PUK")
  void check_unverifiable_doesNotDependOnThePuk() {
    String hash = new EmergencyPukHasher(peppered("k1", 1000, 2000)).hash(puk);
    EmergencyPukHasher rotated = new EmergencyPukHasher(peppered("k2", 1000, 2000));
    SecretValue other = EmergencyPukFormat.canonical(
        EmergencyPukFormat.generate(new SecureRandom())).getOrThrow();

    assertEquals(rotated.check(puk, Optional.of(hash)), rotated.check(other, Optional.of(hash)));
  }

  @Test
  @DisplayName("SC003: a shed check still throws on the new method")
  void check_shed_throws() {
    String hash = hasher.hash(puk);
    KdfExecutionLimiter refusing = Optional::empty;
    EmergencyPukHasher shedding = new EmergencyPukHasher(EmergencyFixture.hashing(refusing));
    assertThrows(CredentialVerificationUnavailableException.class,
        () -> shedding.check(puk, Optional.of(hash)));
    assertThrows(CredentialVerificationUnavailableException.class,
        () -> shedding.check(puk, Optional.of("garbage")));
  }

  @Test
  @DisplayName("SC003: only failures of the stored hash are unverifiable; a mismatch is none")
  void unverifiableReasons() {
    assertFalse(EmergencyPukHasher.UNVERIFIABLE_REASONS
        .contains(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH));
    assertFalse(EmergencyPukHasher.UNVERIFIABLE_REASONS
        .contains(InternalAuditEventType.VERIFICATION_REJECTED_KDF_LIMIT));
    assertTrue(EmergencyPukHasher.UNVERIFIABLE_REASONS
        .contains(InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY));
    // SL030, SL051: refusals of the policy describe the stored hash, not the PUK
    assertTrue(EmergencyPukHasher.UNVERIFIABLE_REASONS
        .contains(InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED));
    assertTrue(EmergencyPukHasher.UNVERIFIABLE_REASONS
        .contains(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_REQUIRED));
    assertTrue(EmergencyPukHasher.UNVERIFIABLE_REASONS
        .contains(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED));
  }
}
