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

import com.svenruppert.functional.result.Result;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.statement.AttestationStatement;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.PackedAttestationStatement;
import com.webauthn4j.test.TestAttestationUtil;
import com.webauthn4j.test.TestDataUtil;
import com.webauthn4j.test.authenticator.u2f.FIDOU2FAuthenticator;
import com.webauthn4j.test.authenticator.webauthn.AndroidSafetyNetAuthenticator;
import com.webauthn4j.test.authenticator.webauthn.AttestationStatementRequest;
import com.webauthn4j.test.authenticator.webauthn.GetAssertionRequest;
import com.webauthn4j.test.authenticator.webauthn.GetAssertionResponse;
import com.webauthn4j.test.authenticator.webauthn.NoneAttestationAuthenticator;
import com.webauthn4j.test.authenticator.webauthn.PackedAuthenticator;
import com.webauthn4j.test.authenticator.webauthn.WebAuthnModelAuthenticator;
import com.webauthn4j.test.authenticator.webauthn.exception.InvalidStateException;
import com.webauthn4j.test.client.AuthenticationEmulationOption;
import com.webauthn4j.test.client.RegistrationEmulationOption;
import com.webauthn4j.util.MessageDigestUtil;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Ceremonies of work package S1 against the webauthn4j-test emulators: real key pairs, real
 * {@code packed} attestation chained to the 3-tier test root of webauthn4j-test (the test
 * trust anchor), real signatures and counters. Each failure case changes exactly one thing a
 * browser, an authenticator or an attacker could change.
 */
@DisplayName("S1 — WebAuthn ceremonies with emulated authenticators")
class WebAuthnCeremoniesTest {

  private static final String RP_ID = "example.com";
  private static final String ORIGIN = "https://example.com";
  private static final String SESSION = "session-4711";
  private static final UUID MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-00000000c0de");
  private static final UUID OTHER_MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-0000000000ff");
  private static final AcceptedKeyClass HARDWARE = new AcceptedKeyClass.AttestedHardware(Set.of(MODEL));

  private AdjustableClock clock;
  private WebAuthnCeremonies ceremonies;
  private UserHandle alice;
  private final Map<CredentialId, SecurityKeyCredential> keys = new HashMap<>();

  @BeforeEach
  void setUp() {
    clock = new AdjustableClock(Instant.parse("2026-12-13T10:00:00Z"));
    ceremonies = new WebAuthnCeremonies(configuration(TestAttestationUtil.load3tierTestRootCACertificate()),
        clock, new SecureRandom());
    alice = UserHandle.random(new SecureRandom());
    keys.clear();
  }

  private static WebAuthnConfiguration configuration(X509Certificate anchor) {
    return WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN).attestationTrustAnchor(anchor).build();
  }

  private static EmulatedBrowser packedKey(UUID aaguid) {
    return new EmulatedBrowser(ORIGIN, new PackedAuthenticator(new AAGUID(aaguid)));
  }

  private RegistrationStart registration(AcceptedKeyClass keyClass, boolean discoverable,
                                         List<SecurityKeyCredential> existing) {
    return new RegistrationStart(SESSION, alice, "alice", "Alice Example", keyClass, UserVerification.REQUIRED,
        discoverable, existing);
  }

  private SecurityKeyCredential register(EmulatedBrowser browser, AcceptedKeyClass keyClass, boolean discoverable) {
    CeremonyOptions options = success(ceremonies.startRegistration(registration(keyClass, discoverable, List.of())));
    SecurityKeyCredential key = success(ceremonies.finishRegistration(options.id(), browser.create(options), SESSION));
    keys.put(key.credentialId(), key);
    return key;
  }

  private CeremonyOptions secondFactor(SecurityKeyCredential key, UserVerification uv) {
    return success(ceremonies.startAuthentication(
        AuthenticationStart.secondFactor(SESSION, alice, List.of(key), uv)));
  }

  private Result<VerifiedAssertion, CeremonyError> finish(CeremonyOptions options, String json) {
    return ceremonies.finishAuthentication(options.id(), json, SESSION, id -> Optional.ofNullable(keys.get(id)));
  }

  private VerifiedAssertion signIn(EmulatedBrowser browser, SecurityKeyCredential key) {
    CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
    VerifiedAssertion assertion = success(finish(options, browser.get(options)));
    keys.put(assertion.credential().credentialId(), assertion.credential());
    return assertion;
  }

  /** A key lookup that must not be reached: the ceremony has to be refused before it. */
  private static Optional<SecurityKeyCredential> lookupMustNotBeReached(CredentialId id) {
    throw new IllegalStateException("the key store must not be consulted for this response");
  }

  /** The packed emulator, with user presence switched off on every assertion it signs. */
  private static WebAuthnModelAuthenticator withoutUserPresence() {
    return new PackedAuthenticator(new AAGUID(MODEL)) {
      @Override
      public GetAssertionResponse getAssertion(GetAssertionRequest request, AuthenticationEmulationOption option) {
        return super.getAssertion(new GetAssertionRequest(request.getRpId(), request.getHash(),
            request.getAllowCredentialDescriptorList(), false, request.isRequireUserVerification(),
            request.getExtensions()), option);
      }
    };
  }

  /** The packed emulator with self attestation: packed, no x5c, signed with the new key itself. */
  private static WebAuthnModelAuthenticator selfAttesting() {
    return new PackedAuthenticator(new AAGUID(MODEL)) {
      @Override
      public AttestationStatement createAttestationStatement(AttestationStatementRequest request,
                                                             RegistrationEmulationOption option) {
        byte[] signature = TestDataUtil.calculateSignature(request.getCredentialKeyPair(), request.getSignedData());
        return new PackedAttestationStatement(COSEAlgorithmIdentifier.ES256, signature, null);
      }
    };
  }

  private RegistrationStart u2fRegistration(AcceptedKeyClass keyClass) {
    // A U2F key cannot verify the user; UV discouraged keeps the test on the attestation.
    return new RegistrationStart(SESSION, alice, "alice", "Alice Example", keyClass, UserVerification.DISCOURAGED,
        false, List.of());
  }

  static <T> T success(Result<T, CeremonyError> result) {
    return result.fold(value -> value, error -> fail("expected success, got " + error.code() + " " + error));
  }

  static <T> CeremonyError failure(Result<T, CeremonyError> result) {
    return result.fold(value -> fail("expected a refusal, got " + value), error -> error);
  }

  @Nested
  @DisplayName("registration and sign-in succeed")
  class HappyPath {

    @Test
    @DisplayName("packed attestation against the test trust anchor, then second factor with UV")
    void packedHardwareKeyRegistersAndSignsIn() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);

      assertEquals("packed", key.attestationFormat());
      assertEquals(AttestationTrust.TRUSTED_ANCHOR, key.attestationTrust());
      assertEquals(Optional.of(MODEL), key.aaguid());
      assertEquals(RP_ID, key.rpId());
      assertEquals(alice, key.userHandle());
      assertTrue(key.userVerifiedAtRegistration());
      assertFalse(key.backupEligible());
      assertEquals(clock.instant(), key.createdAt());
      assertEquals(Optional.empty(), key.lastUsedAt());

      clock.advance(Duration.ofSeconds(5));
      VerifiedAssertion first = signIn(browser, key);
      assertEquals(CeremonyKind.SECOND_FACTOR, first.kind());
      assertTrue(first.userVerified());
      assertTrue(first.credential().signCount() > key.signCount(), "the counter rises");
      assertEquals(Optional.of(clock.instant()), first.credential().lastUsedAt());
      assertEquals(clock.instant(), first.at());

      VerifiedAssertion second = signIn(browser, first.credential());
      assertTrue(second.credential().signCount() > first.credential().signCount());
      assertEquals(0, ceremonies.pendingCeremonies(), "every ceremony was used up");
    }

    @Test
    @DisplayName("any authenticator: attestation none, trust NONE, no model recorded")
    void anyAuthenticatorWithNoneAttestation() {
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, new NoneAttestationAuthenticator());
      SecurityKeyCredential key = register(browser, new AcceptedKeyClass.AnyAuthenticator(), false);
      assertEquals("none", key.attestationFormat());
      assertEquals(AttestationTrust.NONE, key.attestationTrust());
      assertEquals(Optional.empty(), key.aaguid());
      signIn(browser, key);
    }

    @Test
    @DisplayName("a packed key under AnyAuthenticator is asked for no attestation and stored as NONE")
    void packedKeyUnderAnyAuthenticatorSendsNone() {
      SecurityKeyCredential key = register(packedKey(MODEL), new AcceptedKeyClass.AnyAuthenticator(), false);
      assertEquals("none", key.attestationFormat(), "the client replaces the statement for attestation=none");
      assertEquals(AttestationTrust.NONE, key.attestationTrust());
    }

    @Test
    @DisplayName("passwordless: the discoverable key names the account through its user handle")
    void passwordlessSignIn() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, true);
      assertEquals(Optional.of(true), key.discoverable(), "credProps.rk reported by the client");

      CeremonyOptions options = success(ceremonies.startAuthentication(AuthenticationStart.passwordless(SESSION)));
      VerifiedAssertion assertion = success(finish(options, browser.get(options)));
      assertEquals(CeremonyKind.PASSWORDLESS, assertion.kind());
      assertEquals(alice, assertion.credential().userHandle());
      assertTrue(assertion.userVerified());
    }

    @Test
    @DisplayName("UV preferred: a sign-in without UV succeeds and says so")
    void preferredUserVerificationIsReported() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.PREFERRED);
      String json = browser.get(options, node -> node.put("userVerification", "discouraged"));
      VerifiedAssertion assertion = success(finish(options, json));
      assertFalse(assertion.userVerified());
    }
  }

  @Nested
  @DisplayName("options sent to the browser")
  class Options {

    @Test
    @DisplayName("creation options carry RP, a 32-byte challenge, direct attestation, UV, timeout and exclusions")
    void creationOptions() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential existing = register(browser, HARDWARE, false);
      CeremonyOptions options = success(ceremonies.startRegistration(
          registration(HARDWARE, true, List.of(existing))));
      JsonNode json = browser.tree(options);

      assertEquals(RP_ID, json.get("rp").get("id").asString());
      assertEquals(32, Base64.getUrlDecoder().decode(json.get("challenge").asString()).length);
      assertEquals(alice.toBase64Url(), json.get("user").get("id").asString());
      assertEquals("direct", json.get("attestation").asString());
      assertEquals("required", json.get("authenticatorSelection").get("userVerification").asString());
      assertEquals("required", json.get("authenticatorSelection").get("residentKey").asString());
      assertEquals(Duration.ofMinutes(2).toMillis(), json.get("timeout").asLong());
      assertEquals(existing.credentialId().toBase64Url(), json.get("excludeCredentials").get(0).get("id").asString());
      assertEquals(-7, json.get("pubKeyCredParams").get(0).get("alg").asInt(), "ES256 first");
      assertTrue(json.get("extensions").get("credProps").asBoolean());
      assertEquals(clock.instant().plus(Duration.ofMinutes(2)), options.expiresAt());
      assertFalse(options.publicKeyOptionsJson().contains("null"),
          "absent members are left out, not sent as null: " + options.publicKeyOptionsJson());
    }

    @Test
    @DisplayName("each ceremony gets its own challenge and id")
    void freshChallenges() {
      EmulatedBrowser browser = packedKey(MODEL);
      CeremonyOptions a = success(ceremonies.startAuthentication(AuthenticationStart.passwordless(SESSION)));
      CeremonyOptions b = success(ceremonies.startAuthentication(AuthenticationStart.passwordless(SESSION)));
      assertNotEquals(a.id(), b.id());
      assertNotEquals(browser.tree(a).get("challenge").asString(), browser.tree(b).get("challenge").asString());
      assertEquals(RP_ID, browser.tree(a).get("rpId").asString());
      assertEquals("required", browser.tree(a).get("userVerification").asString());
    }

    @Test
    @DisplayName("the authenticator itself refuses a key that is already registered (excludeCredentials)")
    void excludeCredentialsReachTheAuthenticator() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential existing = register(browser, HARDWARE, false);
      CeremonyOptions options = success(ceremonies.startRegistration(
          registration(HARDWARE, false, List.of(existing))));
      assertThrows(InvalidStateException.class, () -> browser.create(options));
    }

    @Test
    @DisplayName("an authenticator that ignores excludeCredentials and reuses a registered ID is refused by the server")
    void duplicateCredentialRefusedByTheServer() {
      SecurityKeyCredential existing = register(packedKey(MODEL), HARDWARE, false);
      EmulatedBrowser rogue = new EmulatedBrowser(ORIGIN,
          new CredentialIdReusingAuthenticator(new AAGUID(MODEL), existing.credentialId().bytes()));

      CeremonyOptions options = success(ceremonies.startRegistration(
          registration(HARDWARE, false, List.of(existing))));
      CeremonyError error = failure(ceremonies.finishRegistration(options.id(), rogue.create(options), SESSION));
      assertEquals(new CeremonyError.DuplicateCredential(), error);
      assertEquals("webauthn/duplicate-credential", error.code());

      // Control: the same response passes when the server does not know the key, so it is
      // the server-side check, not any other rule, that refused it above.
      CeremonyOptions unaware = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      SecurityKeyCredential accepted = success(ceremonies.finishRegistration(unaware.id(), rogue.create(unaware),
          SESSION));
      assertEquals(existing.credentialId(), accepted.credentialId());
    }
  }

  @Nested
  @DisplayName("attestation and key class (6.4)")
  class Attestation {

    @Test
    @DisplayName("an AAGUID not on the allow list is refused")
    void aaguidNotOnAllowList() {
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = packedKey(OTHER_MODEL).create(options);
      assertInstanceOf(CeremonyError.KeyClassRejected.class, failure(ceremonies.finishRegistration(options.id(), json, SESSION)));
    }

    @Test
    @DisplayName("a synchronised passkey (BE = 1) is refused for device-bound and hardware classes")
    void backupEligibleKeyRefusedWhenDeviceBound() {
      for (AcceptedKeyClass strict : List.of(new AcceptedKeyClass.DeviceBound(), HARDWARE)) {
        CeremonyOptions options = success(ceremonies.startRegistration(registration(strict, false, List.of())));
        String json = new EmulatedBrowser(ORIGIN, new SyncedPasskeyAuthenticator(new AAGUID(MODEL))).create(options);
        assertInstanceOf(CeremonyError.KeyClassRejected.class,
            failure(ceremonies.finishRegistration(options.id(), json, SESSION)), strict.toString());
      }
    }

    @Test
    @DisplayName("the same synchronised passkey is accepted for AnyAuthenticator and recorded as backup eligible")
    void backupEligibleKeyAcceptedForAnyAuthenticator() {
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, new SyncedPasskeyAuthenticator(new AAGUID(MODEL)));
      SecurityKeyCredential key = register(browser, new AcceptedKeyClass.AnyAuthenticator(), false);
      assertTrue(key.backupEligible());
      assertTrue(key.backupState());
    }

    @Test
    @DisplayName("a device-bound key passes DeviceBound, which asks for no attestation")
    void deviceBoundAcceptsHardwareKey() {
      SecurityKeyCredential key = register(packedKey(MODEL), new AcceptedKeyClass.DeviceBound(), false);
      assertFalse(key.backupEligible());
      assertEquals(AttestationTrust.NONE, key.attestationTrust(), "DeviceBound asks for no attestation");
    }

    @Test
    @DisplayName("a chain that does not end in a configured trust anchor is refused")
    void untrustedChain() {
      ceremonies = new WebAuthnCeremonies(configuration(TestAttestationUtil.load2tierTestRootCACertificate()),
          clock, new SecureRandom());
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = packedKey(MODEL).create(options);
      CeremonyError error = failure(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertEquals(new CeremonyError.AttestationRejected("untrusted-chain"), error);
    }

    @Test
    @DisplayName("attested hardware refuses a client that strips the attestation (none)")
    void noneAttestationRefusedForHardware() {
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = packedKey(MODEL).create(options, node -> node.put("attestation", "none"));
      CeremonyError error = failure(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertEquals("webauthn/attestation-rejected", error.code());
    }

    @Test
    @DisplayName("a packed statement with a broken signature is refused")
    void forgedAttestationSignature() {
      WebAuthnModelAuthenticator liar = new PackedAuthenticator(new AAGUID(MODEL)) {
        @Override
        public AttestationStatement createAttestationStatement(AttestationStatementRequest request,
                                                               RegistrationEmulationOption option) {
          // A genuine statement whose signature is changed in one bit afterwards.
          PackedAttestationStatement genuine = (PackedAttestationStatement) super.createAttestationStatement(request, option);
          byte[] signature = genuine.getSig();
          signature[signature.length - 1] ^= 0x01;
          return new PackedAttestationStatement(genuine.getAlg(), signature, genuine.getX5c());
        }
      };
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = new EmulatedBrowser(ORIGIN, liar).create(options);
      CeremonyError error = failure(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertInstanceOf(CeremonyError.SignatureInvalid.class, error);
    }

    @Test
    @DisplayName("attested hardware refuses self attestation (packed without x5c)")
    void selfAttestationRefusedForHardware() {
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = new EmulatedBrowser(ORIGIN, selfAttesting()).create(options);
      CeremonyError error = failure(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertEquals(new CeremonyError.AttestationRejected("self-attestation"), error);
    }

    @Test
    @DisplayName("a self attestation sent anyway under AnyAuthenticator is checked and recorded as SELF")
    void selfAttestationRecordedForAnyAuthenticator() {
      CeremonyOptions options = success(ceremonies.startRegistration(
          registration(new AcceptedKeyClass.AnyAuthenticator(), false, List.of())));
      String json = new EmulatedBrowser(ORIGIN, selfAttesting()).create(options,
          node -> node.put("attestation", "direct"));
      SecurityKeyCredential key = success(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertEquals("packed", key.attestationFormat());
      assertEquals(AttestationTrust.SELF, key.attestationTrust());
    }

    @Test
    @DisplayName("a full chain sent anyway under AnyAuthenticator is recorded as UNVERIFIED_CHAIN")
    void chainRecordedAsUnverifiedForAnyAuthenticator() {
      CeremonyOptions options = success(ceremonies.startRegistration(
          registration(new AcceptedKeyClass.AnyAuthenticator(), false, List.of())));
      String json = packedKey(OTHER_MODEL).create(options, node -> node.put("attestation", "direct"));
      SecurityKeyCredential key = success(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertEquals(AttestationTrust.UNVERIFIED_CHAIN, key.attestationTrust());
    }

    @Test
    @DisplayName("android-safetynet cannot be checked and is refused, even under AnyAuthenticator")
    void androidSafetyNetRefused() {
      CeremonyOptions options = success(ceremonies.startRegistration(
          registration(new AcceptedKeyClass.AnyAuthenticator(), false, List.of())));
      String json = new EmulatedBrowser(ORIGIN, new AndroidSafetyNetAuthenticator(new AAGUID(MODEL)))
          .create(options, node -> node.put("attestation", "direct"));
      CeremonyError error = failure(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertEquals(new CeremonyError.AttestationRejected("statement"), error);
    }

    @Test
    @DisplayName("fido-u2f under attested hardware is refused: no AAGUID, no anchor (S1-D3)")
    void u2fRefusedForHardware() {
      CeremonyOptions options = success(ceremonies.startRegistration(u2fRegistration(HARDWARE)));
      String json = new EmulatedBrowser(ORIGIN, new FIDOU2FAuthenticator()).create(options);
      CeremonyError error = failure(ceremonies.finishRegistration(options.id(), json, SESSION));
      assertEquals(new CeremonyError.KeyClassRejected(), error);
    }

    @Test
    @DisplayName("fido-u2f under AnyAuthenticator registers and signs in as second factor")
    void u2fAcceptedForAnyAuthenticator() {
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, new FIDOU2FAuthenticator());
      CeremonyOptions registration = success(ceremonies.startRegistration(
          u2fRegistration(new AcceptedKeyClass.AnyAuthenticator())));
      SecurityKeyCredential key = success(ceremonies.finishRegistration(registration.id(),
          browser.create(registration), SESSION));
      keys.put(key.credentialId(), key);
      assertEquals(Optional.empty(), key.aaguid());
      assertFalse(key.userVerifiedAtRegistration());

      CeremonyOptions options = secondFactor(key, UserVerification.DISCOURAGED);
      VerifiedAssertion assertion = success(finish(options, browser.get(options)));
      assertFalse(assertion.userVerified());
      assertTrue(assertion.credential().signCount() > key.signCount(), "the U2F counter rises");
    }
  }

  @Nested
  @DisplayName("challenge, replay and binding (6.5)")
  class Replay {

    @Test
    @DisplayName("a response cannot be replayed: the ceremony is single use")
    void singleUse() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      String json = browser.get(options);
      success(finish(options, json));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("an expired ceremony is refused")
    void expired() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      String json = browser.get(options);
      clock.advance(Duration.ofMinutes(2));
      assertInstanceOf(CeremonyError.ChallengeExpired.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("a ceremony started in another session is refused and burnt")
    void bindingMismatch() {
      EmulatedBrowser browser = packedKey(MODEL);
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = browser.create(options);
      assertInstanceOf(CeremonyError.BindingMismatch.class,
          failure(ceremonies.finishRegistration(options.id(), json, "session-of-mallory")));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class,
          failure(ceremonies.finishRegistration(options.id(), json, SESSION)));
    }

    @Test
    @DisplayName("a registration ceremony cannot finish an authentication and vice versa")
    void kindIsBound() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions registration = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of(key))));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finish(registration, "{}")));

      CeremonyOptions authentication = secondFactor(key, UserVerification.REQUIRED);
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class,
          failure(ceremonies.finishRegistration(authentication.id(), browser.get(authentication), SESSION)));
    }

    @Test
    @DisplayName("a response signed for one ceremony does not finish another")
    void responseForAnotherChallenge() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions first = secondFactor(key, UserVerification.REQUIRED);
      CeremonyOptions second = secondFactor(key, UserVerification.REQUIRED);
      assertInstanceOf(CeremonyError.ChallengeMismatch.class, failure(finish(second, browser.get(first))));
    }

    @Test
    @DisplayName("garbage instead of a credential is malformed, and the ceremony is used up")
    void malformed() {
      CeremonyOptions options = success(ceremonies.startAuthentication(AuthenticationStart.passwordless(SESSION)));
      assertInstanceOf(CeremonyError.Malformed.class, failure(finish(options, "{\"id\": 42")));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finish(options, "{}")));
    }

    @Test
    @DisplayName("an unknown ceremony id is refused")
    void unknownCeremony() {
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class,
          failure(ceremonies.finishRegistration(new CeremonyId("nope"), "{}", SESSION)));
    }
  }

  @Nested
  @DisplayName("origin and RP ID (6.1)")
  class OriginAndRpId {

    @Test
    @DisplayName("a response from another origin is refused")
    void foreignOrigin() {
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = new EmulatedBrowser("https://example.com.evil.test", new PackedAuthenticator(new AAGUID(MODEL)))
          .create(options);
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(ceremonies.finishRegistration(options.id(), json, SESSION)));
    }

    // The key store must not be consulted in the two framing cases: the module refuses the
    // response itself, before the lookup and before webauthn4j sees it.

    @Test
    @DisplayName("crossOrigin=true alone is refused although the origin itself is configured")
    void crossOriginFlag() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      String json = browser.get(options, browser.clientData(options, ORIGIN, true, null));
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(ceremonies.finishAuthentication(options.id(),
          json, SESSION, WebAuthnCeremoniesTest::lookupMustNotBeReached)));
    }

    @Test
    @DisplayName("a topOrigin alone (crossOrigin absent) is refused")
    void topOriginOnly() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      String json = browser.get(options, browser.clientData(options, ORIGIN, null, "https://framing.test"));
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(ceremonies.finishAuthentication(options.id(),
          json, SESSION, WebAuthnCeremoniesTest::lookupMustNotBeReached)));
    }

    @Test
    @DisplayName("crossOrigin=false without topOrigin is a normal same-origin sign-in")
    void crossOriginFalse() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      success(finish(options, browser.get(options, browser.clientData(options, ORIGIN, false, null))));
    }

    @Test
    @DisplayName("a key created for another RP ID is refused")
    void otherRpId() {
      CeremonyOptions options = success(ceremonies.startRegistration(registration(HARDWARE, false, List.of())));
      String json = packedKey(MODEL).create(options,
          node -> ((tools.jackson.databind.node.ObjectNode) node.get("rp")).put("id", "other.example"));
      assertInstanceOf(CeremonyError.RpIdMismatch.class, failure(ceremonies.finishRegistration(options.id(), json, SESSION)));
    }

    @Test
    @DisplayName("an assertion signed over the RP ID hash of another RP is refused")
    void otherRpIdOnAssertion() {
      // A genuine key signs, but over authenticator data for other.example, as it would when
      // a phishing relay asks it for its own RP ID.
      WebAuthnModelAuthenticator relayed = new PackedAuthenticator(new AAGUID(MODEL)) {
        @Override
        public GetAssertionResponse getAssertion(GetAssertionRequest request, AuthenticationEmulationOption option) {
          GetAssertionResponse response = super.getAssertion(request, option);
          byte[] data = response.getAuthenticatorData().clone();
          byte[] foreignHash = MessageDigestUtil.createSHA256().digest("other.example".getBytes(StandardCharsets.UTF_8));
          System.arraycopy(foreignHash, 0, data, 0, foreignHash.length);
          byte[] signed = ByteBuffer.allocate(data.length + request.getHash().length)
              .put(data).put(request.getHash()).array();
          response.setAuthenticatorData(data);
          response.setSignature(TestDataUtil.calculateSignature(lookup(response.getCredentialId()).getPrivateKey(),
              signed));
          return response;
        }
      };
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, relayed);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      assertInstanceOf(CeremonyError.RpIdMismatch.class, failure(finish(options, browser.get(options))));
    }
  }

  @Nested
  @DisplayName("user verification (6.2)")
  class UserVerificationChecks {

    @Test
    @DisplayName("UV required: a client that lowers the requirement is caught on the flags")
    void userVerificationEnforcedOnFlags() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      String json = browser.get(options, node -> node.put("userVerification", "discouraged"));
      assertInstanceOf(CeremonyError.UserVerificationMissing.class, failure(finish(options, json)));
    }
  }

  @Nested
  @DisplayName("user presence (6.2)")
  class UserPresenceChecks {

    @Test
    @DisplayName("an assertion without the UP flag is refused although UV is set")
    void userPresenceMissingOnAssertion() {
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, withoutUserPresence());
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      CeremonyError error = failure(finish(options, browser.get(options)));
      assertEquals(new CeremonyError.UserPresenceMissing(), error);
      assertEquals("webauthn/up-missing", error.code());
    }

    @Test
    @DisplayName("a U2F key that reports no user presence is refused, also with UV discouraged")
    void userPresenceMissingOnU2f() {
      FIDOU2FAuthenticator u2f = new FIDOU2FAuthenticator();
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, u2f);
      CeremonyOptions registration = success(ceremonies.startRegistration(
          u2fRegistration(new AcceptedKeyClass.AnyAuthenticator())));
      SecurityKeyCredential key = success(ceremonies.finishRegistration(registration.id(),
          browser.create(registration), SESSION));
      keys.put(key.credentialId(), key);

      u2f.setFlags(FIDOU2FAuthenticator.FLAG_OFF);
      CeremonyOptions options = secondFactor(key, UserVerification.DISCOURAGED);
      assertEquals(new CeremonyError.UserPresenceMissing(), failure(finish(options, browser.get(options))));
    }
  }

  @Nested
  @DisplayName("signature and counter (6.3)")
  class SignatureAndCounter {

    @Test
    @DisplayName("a broken assertion signature is refused")
    void brokenSignature() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(finish(options, browser.getWithBrokenSignature(options))));
    }

    @Test
    @DisplayName("a counter that stops rising is refused as a cloned key")
    void counterRegression() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      VerifiedAssertion first = signIn(browser, key);
      assertTrue(first.credential().signCount() > 0);

      browser.authenticator().setCountUpEnabled(false);
      CeremonyOptions options = secondFactor(first.credential(), UserVerification.REQUIRED);
      CeremonyError error = failure(finish(options, browser.get(options)));
      assertEquals(new CeremonyError.SignCountRegressed(key.credentialId()), error);
      assertEquals("webauthn/counter-regressed", error.code());
    }

    @Test
    @DisplayName("an older assertion replayed against a newer counter is refused")
    void counterGoingBack() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      VerifiedAssertion first = signIn(browser, key);
      // The server has seen a higher counter than the authenticator presents now.
      keys.put(key.credentialId(), first.credential().afterAssertion(first.credential().signCount() + 10, false,
          clock.instant()));
      CeremonyOptions options = secondFactor(first.credential(), UserVerification.REQUIRED);
      assertInstanceOf(CeremonyError.SignCountRegressed.class, failure(finish(options, browser.get(options))));
    }

    @Test
    @DisplayName("a key that always reports 0 does not count and is not a clone signal")
    void zeroCounter() {
      EmulatedBrowser browser = packedKey(MODEL);
      browser.authenticator().setCountUpEnabled(false);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      assertEquals(0, key.signCount());
      VerifiedAssertion first = signIn(browser, key);
      VerifiedAssertion second = signIn(browser, first.credential());
      assertEquals(0, second.credential().signCount());
    }
  }

  @Nested
  @DisplayName("which key may answer")
  class KeySelection {

    @Test
    @DisplayName("a key the lookup does not know is refused")
    void unknownKey() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      String json = browser.get(options);
      keys.clear();
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("second factor: another account's key is refused even if it verifies")
    void keyOfAnotherAccount() {
      EmulatedBrowser aliceKey = packedKey(MODEL);
      SecurityKeyCredential aliceCredential = register(aliceKey, HARDWARE, false);

      UserHandle bob = UserHandle.random(new SecureRandom());
      EmulatedBrowser bobKey = packedKey(MODEL);
      CeremonyOptions bobRegistration = success(ceremonies.startRegistration(new RegistrationStart(SESSION, bob, "bob",
          "Bob", HARDWARE, UserVerification.REQUIRED, false, List.of())));
      SecurityKeyCredential bobCredential = success(ceremonies.finishRegistration(bobRegistration.id(),
          bobKey.create(bobRegistration), SESSION));
      keys.put(bobCredential.credentialId(), bobCredential);

      // Alice's password was accepted; Bob's key answers (allowCredentials stripped by the client).
      CeremonyOptions options = secondFactor(aliceCredential, UserVerification.REQUIRED);
      String json = bobKey.get(options, node -> node.remove("allowCredentials"));
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("a failing key store fails the ceremony closed")
    void storeDown() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      Result<VerifiedAssertion, CeremonyError> result = ceremonies.finishAuthentication(options.id(),
          browser.get(options), SESSION, id -> {
            throw new IllegalStateException("store unreachable");
          });
      assertInstanceOf(CeremonyError.Unavailable.class, failure(result));
    }

    @Test
    @DisplayName("a stored key whose public key is no COSE key fails the ceremony closed, without an exception")
    void corruptedStoredKey() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      SecurityKeyCredential corrupted = new SecurityKeyCredential(key.rpId(), key.credentialId(), key.userHandle(),
          new byte[] {(byte) 0xff, 0x01, 0x02}, key.signCount(), key.aaguid(), key.transports(),
          key.attestationFormat(), key.attestationTrust(), key.discoverable(), key.userVerifiedAtRegistration(),
          key.backupEligible(), key.backupState(), key.createdAt(), key.lastUsedAt());
      Result<VerifiedAssertion, CeremonyError> result = ceremonies.finishAuthentication(options.id(),
          browser.get(options), SESSION, id -> Optional.of(corrupted));
      assertInstanceOf(CeremonyError.Unavailable.class, failure(result));
    }

    @Test
    @DisplayName("a stored key of another RP ID is not accepted")
    void keyOfOtherRelyingParty() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, false);
      CeremonyOptions options = secondFactor(key, UserVerification.REQUIRED);
      String json = browser.get(options);
      SecurityKeyCredential foreign = new SecurityKeyCredential("other.example", key.credentialId(), key.userHandle(),
          key.cosePublicKey(), key.signCount(), key.aaguid(), key.transports(), key.attestationFormat(),
          key.attestationTrust(), key.discoverable(), key.userVerifiedAtRegistration(), key.backupEligible(),
          key.backupState(), key.createdAt(), key.lastUsedAt());
      Result<VerifiedAssertion, CeremonyError> result = ceremonies.finishAuthentication(options.id(), json, SESSION,
          id -> Optional.of(foreign));
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(result));
    }

    @Test
    @DisplayName("passwordless: a key whose user handle differs from the stored owner is refused")
    void passwordlessOwnerMismatch() {
      EmulatedBrowser browser = packedKey(MODEL);
      SecurityKeyCredential key = register(browser, HARDWARE, true);
      SecurityKeyCredential reassigned = new SecurityKeyCredential(key.rpId(), key.credentialId(),
          UserHandle.random(new SecureRandom()), key.cosePublicKey(), key.signCount(), key.aaguid(), key.transports(),
          key.attestationFormat(), key.attestationTrust(), key.discoverable(), key.userVerifiedAtRegistration(),
          key.backupEligible(), key.backupState(), key.createdAt(), key.lastUsedAt());
      CeremonyOptions options = success(ceremonies.startAuthentication(AuthenticationStart.passwordless(SESSION)));
      Result<VerifiedAssertion, CeremonyError> result = ceremonies.finishAuthentication(options.id(),
          browser.get(options), SESSION, id -> Optional.of(reassigned));
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(result));
    }
  }

  @Nested
  @DisplayName("capacity of the pending table (6.5)")
  class Capacity {

    @Test
    @DisplayName("per binding and in total: overflow is refused, nothing evicted, expiry frees room")
    void limits() {
      ceremonies = new WebAuthnCeremonies(WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN)
          .capacity(3, 2).build(), clock, new SecureRandom());
      CeremonyOptions first = success(ceremonies.startAuthentication(AuthenticationStart.passwordless("a")));
      clock.advance(Duration.ofSeconds(30));
      success(ceremonies.startAuthentication(AuthenticationStart.passwordless("a")));
      CeremonyError perBinding = failure(ceremonies.startAuthentication(AuthenticationStart.passwordless("a")));
      assertEquals(new CeremonyError.Throttled(Duration.ofSeconds(90)), perBinding,
          "retry when the oldest of the binding expires");

      success(ceremonies.startAuthentication(AuthenticationStart.passwordless("b")));
      assertInstanceOf(CeremonyError.Throttled.class,
          failure(ceremonies.startAuthentication(AuthenticationStart.passwordless("c"))));
      assertEquals(3, ceremonies.pendingCeremonies());

      clock.advance(Duration.ofSeconds(91));
      success(ceremonies.startAuthentication(AuthenticationStart.passwordless("c")));
      assertEquals(3, ceremonies.pendingCeremonies(), "the expired first ceremony was removed");
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finish(first, "{}")));
    }

    @Test
    @DisplayName("expired ceremonies are also removed when a ceremony is finished")
    void expiredRemovedOnFinish() {
      CeremonyOptions stale = success(ceremonies.startAuthentication(AuthenticationStart.passwordless("a")));
      success(ceremonies.startAuthentication(AuthenticationStart.passwordless("b")));
      assertEquals(2, ceremonies.pendingCeremonies());
      clock.advance(Duration.ofMinutes(2));
      assertInstanceOf(CeremonyError.ChallengeExpired.class, failure(finish(stale, "{}")));
      assertEquals(0, ceremonies.pendingCeremonies(), "the other expired ceremony went with it");
    }
  }
}
