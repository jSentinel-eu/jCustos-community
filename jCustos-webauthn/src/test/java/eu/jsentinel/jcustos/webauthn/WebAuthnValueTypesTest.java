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
package eu.jsentinel.jcustos.webauthn;

import eu.jsentinel.jcustos.audit.SecurityKeyRef;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** S1 — value types: defensive copies, content equality, nothing sensitive in toString (Architecture 3). */
@DisplayName("S1 — WebAuthn value types")
class WebAuthnValueTypesTest {

  @Test
  @DisplayName("user handles are 32 random bytes, copied defensively and not printed")
  void userHandle() {
    UserHandle handle = UserHandle.random(new SecureRandom());
    assertEquals(32, handle.bytes().length);
    byte[] copy = handle.bytes();
    copy[0] ^= 1;
    assertNotEquals(copy[0], handle.bytes()[0]);
    assertEquals(handle, UserHandle.fromBase64Url(handle.toBase64Url()));
    assertTrue(handle.matches(handle.bytes()));
    assertFalse(handle.matches(null));
    assertEquals("UserHandle[32 bytes]", handle.toString());
    assertThrows(IllegalArgumentException.class, () -> new UserHandle(new byte[0]));
    assertThrows(IllegalArgumentException.class, () -> new UserHandle(new byte[65]));
  }

  @Test
  @DisplayName("credential IDs compare by content and print only their hashed reference")
  void credentialId() {
    byte[] raw = new byte[64];
    new SecureRandom().nextBytes(raw);
    CredentialId id = new CredentialId(raw);
    raw[0] ^= 1;
    assertNotEquals(raw[0], id.bytes()[0], "copied on the way in");
    assertEquals(id, CredentialId.fromBase64Url(id.toBase64Url()));
    assertEquals(id.hashCode(), CredentialId.fromBase64Url(id.toBase64Url()).hashCode());
    assertFalse(id.toString().contains(id.toBase64Url()));
    assertFalse(id.toString().contains(id.toBase64Url().substring(0, 8)));
    assertEquals("CredentialId[" + SecurityKeyRef.of(id.bytes()) + "]", id.toString());
    assertThrows(IllegalArgumentException.class, () -> new CredentialId(new byte[1024]));
  }

  @Test
  @DisplayName("ceremony ids are random and distinct")
  void ceremonyId() {
    SecureRandom random = new SecureRandom();
    assertNotEquals(CeremonyId.random(random), CeremonyId.random(random));
    assertThrows(IllegalArgumentException.class, () -> new CeremonyId(" "));
  }

  @Test
  @DisplayName("attested hardware needs an allow list; strictness of the classes")
  void keyClasses() {
    assertThrows(IllegalArgumentException.class, () -> new AcceptedKeyClass.AttestedHardware(Set.of()));
    assertFalse(new AcceptedKeyClass.AnyAuthenticator().requiresDeviceBound());
    assertTrue(new AcceptedKeyClass.DeviceBound().requiresDeviceBound());
    assertTrue(new AcceptedKeyClass.AttestedHardware(Set.of(UUID.randomUUID())).requiresDeviceBound());
  }

  @Test
  @DisplayName("transports map from WebAuthn values; unknown values are ignored")
  void transports() {
    assertEquals(Optional.of(KeyTransport.SMART_CARD), KeyTransport.fromWebAuthnValue("smart-card"));
    assertEquals(Optional.of(KeyTransport.USB), KeyTransport.fromWebAuthnValue("USB"));
    assertEquals(Optional.empty(), KeyTransport.fromWebAuthnValue("carrier-pigeon"));
    assertEquals(Optional.empty(), KeyTransport.fromWebAuthnValue(null));
  }

  @Test
  @DisplayName("a stored key copies its public key, prints no key bytes and validates the counter")
  void securityKeyCredential() {
    SecureRandom random = new SecureRandom();
    byte[] cose = {1, 2, 3, 4};
    SecurityKeyCredential key = new SecurityKeyCredential("example.com", new CredentialId(new byte[] {9, 9, 9}),
        UserHandle.random(random), cose, 5, Optional.empty(), Set.of(KeyTransport.USB), "packed",
        AttestationTrust.TRUSTED_ANCHOR, Optional.of(true), true, false, false, Instant.EPOCH, Optional.empty());
    cose[0] = 42;
    assertArrayEquals(new byte[] {1, 2, 3, 4}, key.cosePublicKey());
    assertFalse(key.toString().contains("[1, 2, 3, 4]"));
    assertEquals(key, new SecurityKeyCredential(key.rpId(), key.credentialId(), key.userHandle(), key.cosePublicKey(),
        5, Optional.empty(), Set.of(KeyTransport.USB), "packed", AttestationTrust.TRUSTED_ANCHOR, Optional.of(true),
        true, false, false, Instant.EPOCH, Optional.empty()));
    SecurityKeyCredential used = key.afterAssertion(6, true, Instant.EPOCH.plus(Duration.ofDays(1)));
    assertEquals(6, used.signCount());
    assertTrue(used.backupState());
    assertEquals(Optional.of(Instant.EPOCH.plus(Duration.ofDays(1))), used.lastUsedAt());
    assertThrows(IllegalArgumentException.class, () -> key.afterAssertion(-1, false, Instant.EPOCH));
    assertThrows(IllegalArgumentException.class,
        () -> key.afterAssertion(SecurityKeyCredential.MAX_SIGN_COUNT + 1, false, Instant.EPOCH));
  }

  @Test
  @DisplayName("requests refuse inconsistent shapes and keep the binding key out of toString")
  void requests() {
    SecureRandom random = new SecureRandom();
    UserHandle alice = UserHandle.random(random);
    UserHandle bob = UserHandle.random(random);
    SecurityKeyCredential bobsKey = new SecurityKeyCredential("example.com", new CredentialId(new byte[] {1}), bob,
        new byte[] {1}, 0, Optional.empty(), Set.of(), "none", AttestationTrust.NONE, Optional.empty(), true, false,
        false, Instant.EPOCH, Optional.empty());
    assertThrows(IllegalArgumentException.class,
        () -> AuthenticationStart.secondFactor("s", alice, List.of(bobsKey), UserVerification.REQUIRED));
    assertThrows(IllegalArgumentException.class,
        () -> AuthenticationStart.secondFactor("s", alice, List.of(), UserVerification.REQUIRED));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationStart(CeremonyKind.PASSWORDLESS, "s",
        Optional.empty(), List.of(), UserVerification.PREFERRED));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationStart(CeremonyKind.REGISTRATION, "s",
        Optional.empty(), List.of(), UserVerification.REQUIRED));
    // S2b: the kinds the core added are refused until the spike is wired to the ceremony SPI
    for (CeremonyKind kind : List.of(CeremonyKind.ENROLMENT, CeremonyKind.STEP_UP)) {
      assertThrows(IllegalArgumentException.class, () -> new AuthenticationStart(kind, "s",
          Optional.empty(), List.of(), UserVerification.REQUIRED));
    }
    assertFalse(AuthenticationStart.passwordless("secret-session-id").toString().contains("secret-session-id"));
    RegistrationStart registration = new RegistrationStart("secret-session-id", alice, "alice", "Alice",
        new AcceptedKeyClass.AnyAuthenticator(), UserVerification.PREFERRED, false, List.of());
    assertFalse(registration.toString().contains("secret-session-id"));
    assertThrows(IllegalArgumentException.class, () -> new RegistrationStart(" ", alice, "alice", "Alice",
        new AcceptedKeyClass.AnyAuthenticator(), UserVerification.PREFERRED, false, List.of()));
    // S2a: the core key class can ask for the FIDO Metadata Service, which this module does not
    // consult yet - the registration fails closed instead of skipping the check
    IllegalArgumentException mds = assertThrows(IllegalArgumentException.class,
        () -> new RegistrationStart("s", alice, "alice", "Alice",
            new AcceptedKeyClass.AttestedHardware(Set.of(UUID.randomUUID()), true),
            UserVerification.REQUIRED, false, List.of()));
    assertTrue(mds.getMessage().startsWith("webauthn/mds-not-available"));
    new RegistrationStart("s", alice, "alice", "Alice",
        new AcceptedKeyClass.AttestedHardware(Set.of(UUID.randomUUID()), false),
        UserVerification.REQUIRED, false, List.of());
  }

  @Test
  @DisplayName("every error carries a stable webauthn/ code")
  void errorCodes() {
    List<CeremonyError> errors = List.of(new CeremonyError.ChallengeUnknownOrUsed(),
        new CeremonyError.ChallengeExpired(), new CeremonyError.BindingMismatch(),
        new CeremonyError.ChallengeMismatch(), new CeremonyError.OriginRejected(), new CeremonyError.RpIdMismatch(),
        new CeremonyError.SignatureInvalid(), new CeremonyError.UserVerificationMissing(),
        new CeremonyError.UserPresenceMissing(), new CeremonyError.SignCountRegressed(new CredentialId(new byte[] {1})),
        new CeremonyError.CredentialUnknown(), new CeremonyError.AttestationRejected("x"),
        new CeremonyError.KeyClassRejected(), new CeremonyError.DuplicateCredential(),
        new CeremonyError.Throttled(Duration.ofSeconds(1)), new CeremonyError.Unavailable(),
        new CeremonyError.Malformed(), new CeremonyError.CredentialNotUsable(KeyStatus.REVOKED),
        new CeremonyError.FreshProofRequired(Duration.ofMinutes(5)), new CeremonyError.AccountRefused(),
        new CeremonyError.EnrolmentLinkRejected());
    assertEquals(errors.size(), errors.stream().map(CeremonyError::code).distinct().count(), "codes are distinct");
    errors.forEach(error -> assertTrue(error.code().matches("webauthn/[a-z-]+"), error.code()));
    assertEquals(CeremonyError.class.getPermittedSubclasses().length, errors.size(), "all variants listed");
  }
}
