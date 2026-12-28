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

import eu.jsentinel.jcustos.audit.SecurityKeyRef;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The ceremony types of the core (00.86.00, S2b; Architecture 4.1): kinds, the errors added in
 * S2b, the binding and its digest, the requests and the verified assertion.
 */
@DisplayName("S2b — WebAuthn ceremony types in the core")
class WebAuthnCeremonyTypesTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final CeremonyBinding BINDING =
      CeremonyBinding.of("session-secret-1234", "https://login.example.org");

  @Test
  @DisplayName("ceremony kinds: registration kinds and kinds that name an account")
  void ceremonyKinds() {
    assertEquals(EnumSet.of(CeremonyKind.REGISTRATION, CeremonyKind.ENROLMENT),
        kinds(CeremonyKind::isRegistration));
    assertEquals(EnumSet.complementOf(EnumSet.of(CeremonyKind.PASSWORDLESS)),
        kinds(CeremonyKind::namesAccount));
  }

  private static EnumSet<CeremonyKind> kinds(java.util.function.Predicate<CeremonyKind> test) {
    EnumSet<CeremonyKind> result = EnumSet.noneOf(CeremonyKind.class);
    for (CeremonyKind kind : CeremonyKind.values()) {
      if (test.test(kind)) {
        result.add(kind);
      }
    }
    return result;
  }

  @Test
  @DisplayName("only an active key is usable")
  void keyStatus() {
    assertTrue(KeyStatus.ACTIVE.usable());
    assertFalse(KeyStatus.SUSPENDED_COUNTER_REGRESSION.usable());
    assertFalse(KeyStatus.REVOKED.usable());
  }

  @Test
  @DisplayName("the errors added in S2b carry stable codes and check their components")
  void newCeremonyErrors() {
    assertEquals("webauthn/credential-not-usable",
        new CeremonyError.CredentialNotUsable(KeyStatus.REVOKED).code());
    assertThrows(IllegalArgumentException.class,
        () -> new CeremonyError.CredentialNotUsable(KeyStatus.ACTIVE));
    assertThrows(NullPointerException.class, () -> new CeremonyError.CredentialNotUsable(null));
    assertEquals("webauthn/fresh-proof-required",
        new CeremonyError.FreshProofRequired(Duration.ofMinutes(5)).code());
    assertThrows(IllegalArgumentException.class,
        () -> new CeremonyError.FreshProofRequired(Duration.ZERO));
    assertThrows(IllegalArgumentException.class,
        () -> new CeremonyError.FreshProofRequired(Duration.ofSeconds(-1)));
    assertEquals("webauthn/account-refused", new CeremonyError.AccountRefused().code());
    assertEquals("webauthn/keys-reset", new CeremonyError.KeysReset().code());
    assertEquals("webauthn/assertion-rejected", CeremonyError.ASSERTION_REJECTED);
  }

  @Test
  @DisplayName("RF07: only a key that was checked and refused counts as a failed second factor")
  void countsAsFailedFactor() {
    List<CeremonyError> notCounted = List.of(
        new CeremonyError.Throttled(Duration.ofSeconds(1)),
        new CeremonyError.Unavailable(),
        new CeremonyError.ChallengeExpired(),
        new CeremonyError.ChallengeUnknownOrUsed(),
        new CeremonyError.BindingMismatch(),
        new CeremonyError.AccountRefused(),
        new CeremonyError.KeysReset());
    for (CeremonyError error : notCounted) {
      assertFalse(error.countsAsFailedFactor(), error.code());
    }
    List<CeremonyError> counted = List.of(
        new CeremonyError.ChallengeMismatch(),
        new CeremonyError.OriginRejected(),
        new CeremonyError.RpIdMismatch(),
        new CeremonyError.SignatureInvalid(),
        new CeremonyError.UserVerificationMissing(),
        new CeremonyError.UserPresenceMissing(),
        new CeremonyError.SignCountRegressed(new CredentialId(new byte[] {1, 2, 3, 4})),
        new CeremonyError.CredentialUnknown(),
        new CeremonyError.AttestationRejected("untrusted chain"),
        new CeremonyError.KeyClassRejected(),
        new CeremonyError.DuplicateCredential(),
        new CeremonyError.Malformed(),
        new CeremonyError.CredentialNotUsable(KeyStatus.SUSPENDED_COUNTER_REGRESSION),
        new CeremonyError.FreshProofRequired(Duration.ofMinutes(5)),
        new CeremonyError.EnrolmentLinkRejected(),
        new CeremonyError.EnrolmentPeriodEnded());
    for (CeremonyError error : counted) {
      assertTrue(error.countsAsFailedFactor(), error.code());
    }
    assertEquals(CeremonyError.class.getPermittedSubclasses().length,
        notCounted.size() + counted.size(), "every variant is classified by the test");
  }

  @Test
  @DisplayName("the binding digest is a domain-separated SHA-256 of the binding key, the scope and the origin")
  void bindingDigest() throws Exception {
    byte[] digest = BINDING.digest();
    assertEquals(32, digest.length);
    assertFalse(java.util.Arrays.equals(digest,
        CeremonyBinding.of(BINDING.bindingKey(), "https://other.example").digest()),
        "SC052: the origin is part of the binding");
    assertArrayEquals(digest, BINDING.withOrigin(BINDING.origin()).digest());
    assertFalse(java.util.Arrays.equals(digest,
        CeremonyBinding.of("session-secret-1235", BINDING.origin()).digest()));
    byte[] plain = MessageDigest.getInstance("SHA-256")
        .digest(BINDING.bindingKey().getBytes(StandardCharsets.UTF_8));
    assertFalse(java.util.Arrays.equals(digest, plain), "domain-separated");
    digest[0] ^= 1;
    assertNotEquals(digest[0], BINDING.digest()[0], "a fresh array each time");
  }

  @Test
  @DisplayName("the scope narrows the digest, not the session reference (Architecture 6.9)")
  void bindingScope() {
    CeremonyBinding scoped = BINDING.withScope("ui-1|login-7");
    assertFalse(java.util.Arrays.equals(BINDING.digest(), scoped.digest()),
        "the scope is part of the digest");
    assertFalse(java.util.Arrays.equals(scoped.digest(), BINDING.withScope("ui-2|login-7")
        .digest()), "another scope of the same session is another binding");
    assertArrayEquals(BINDING.digest(), BINDING.withScope("").digest(),
        "an empty scope is no scope");
    assertFalse(java.util.Arrays.equals(
            CeremonyBinding.of("ab", BINDING.origin()).withScope("c").digest(),
            CeremonyBinding.of("a", BINDING.origin()).withScope("bc").digest()),
        "key and scope cannot be shifted into each other");
    assertEquals(SessionRef.of("session-secret-1234"), scoped.sessionRef(),
        "the session reference is the one of the key - the HTTP session id");
    assertEquals(BINDING.sessionRef(), scoped.sessionRef());
    assertFalse(scoped.toString().contains("login-7"), scoped.toString());
    assertThrows(IllegalArgumentException.class, () -> BINDING.withScope(
        "s".repeat(CeremonyBinding.MAX_SCOPE_LENGTH + 1)));
  }

  @Test
  @DisplayName("SC052: the origin narrows the digest, and no split into key, scope and origin collides")
  void bindingOrigin() {
    CeremonyBinding portal = CeremonyBinding.of("tx-1", "https://portal.example.com")
        .withScope("passwordless");
    CeremonyBinding admin = portal.withOrigin("https://admin.example.com");
    assertFalse(java.util.Arrays.equals(portal.digest(), admin.digest()),
        "the same key and scope from another origin is another binding");
    assertEquals(portal.sessionRef(), admin.sessionRef(), "the origin is not part of the session reference");
    assertEquals("passwordless", admin.scope());
    assertEquals(portal.clientAddress(), admin.clientAddress());
    assertFalse(java.util.Arrays.equals(
            new CeremonyBinding("k", "https://a.example", java.util.Optional.empty(), "s").digest(),
            new CeremonyBinding("k", "s" + "https://a.example", java.util.Optional.empty(), "").digest()),
        "scope and origin cannot be shifted into each other");
    assertFalse(java.util.Arrays.equals(
            new CeremonyBinding("k" + "x", "https://a.example", java.util.Optional.empty(), "").digest(),
            new CeremonyBinding("k", "https://a.example", java.util.Optional.empty(), "x").digest()),
        "key and scope cannot be shifted into each other");
    assertThrows(IllegalArgumentException.class, () -> portal.withOrigin(" "));
    assertThrows(NullPointerException.class, () -> portal.withOrigin(null));
  }

  @Test
  @DisplayName("the binding never shows its key")
  void bindingToString() {
    String text = BINDING.toString();
    assertFalse(text.contains("session-secret-1234"), text);
    assertTrue(text.contains(SessionRef.of("session-secret-1234")), text);
    assertThrows(IllegalArgumentException.class, () -> CeremonyBinding.of(" ", "https://x"));
    assertThrows(IllegalArgumentException.class, () -> CeremonyBinding.of("k", " "));
    assertThrows(IllegalArgumentException.class,
        () -> CeremonyBinding.of("k", "https://" + "a".repeat(CeremonyBinding.MAX_ORIGIN_LENGTH)));
    assertEquals(Optional.of("203.0.113.9"), new CeremonyBinding("k", "https://x",
        Optional.of("203.0.113.9")).clientAddress());
  }

  @Test
  @DisplayName("a registration request is a registration or an enrolment, with a clean name")
  void registrationRequest() {
    RegistrationRequest request = RegistrationRequest.forAccount(TenantId.DEFAULT,
        SubjectId.of("alice"), "Alice", BINDING);
    assertEquals(CeremonyKind.REGISTRATION, request.kind());
    assertEquals(Optional.empty(), request.enrolmentLink());
    assertThrows(IllegalArgumentException.class, () -> new RegistrationRequest(TenantId.DEFAULT,
        SubjectId.of("alice"), "Alice", BINDING, CeremonyKind.SECOND_FACTOR, Optional.empty()));
    assertThrows(IllegalArgumentException.class, () -> RegistrationRequest.forAccount(
        TenantId.DEFAULT, SubjectId.of("alice"), " ", BINDING));
    assertThrows(IllegalArgumentException.class, () -> RegistrationRequest.forAccount(
        TenantId.DEFAULT, SubjectId.of("alice"), "Alice\u0000", BINDING));
    assertThrows(IllegalArgumentException.class, () -> RegistrationRequest.forAccount(
        TenantId.DEFAULT, SubjectId.of("alice"),
        "a".repeat(RegistrationRequest.MAX_DISPLAY_NAME_LENGTH + 1), BINDING));
  }

  @Test
  @DisplayName("an enrolment carries the redeemed link of its own account, never the caller's word")
  void enrolmentNeedsTheRedeemedLink() {
    EnrolmentLinkStore links = EnrolmentLinkStore.inMemory(Clock.fixed(T0, ZoneOffset.UTC));
    SubjectId alice = SubjectId.of("alice");
    String token = new String(links.issue(TenantId.DEFAULT, alice, "login.example.org",
        EnrolmentLinkPurpose.EMERGENCY, Optional.empty(), EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL)
        .getOrThrow().token().asChars());
    EnrolmentLinkRecord open = links.validate(TenantId.DEFAULT, "login.example.org",
        SecretValue.ofString(token)).getOrThrow();
    assertThrows(IllegalArgumentException.class,
        () -> RegistrationRequest.throughEnrolmentLink(open, "Alice", BINDING),
        "an open link admits nothing");
    EnrolmentLinkRecord redeemed = links.redeem(TenantId.DEFAULT, "login.example.org",
        SecretValue.ofString(token)).getOrThrow();

    RegistrationRequest enrolment =
        RegistrationRequest.throughEnrolmentLink(redeemed, "Alice", BINDING);
    assertEquals(CeremonyKind.ENROLMENT, enrolment.kind());
    assertEquals(TenantId.DEFAULT, enrolment.tenant());
    assertEquals(alice, enrolment.subject());
    assertEquals(Optional.of(redeemed), enrolment.enrolmentLink());
    assertTrue(links.confirmsRedemption(enrolment.enrolmentLink().orElseThrow(),
        "login.example.org"));

    assertThrows(IllegalArgumentException.class, () -> new RegistrationRequest(TenantId.DEFAULT,
        alice, "Alice", BINDING, CeremonyKind.ENROLMENT, Optional.empty()),
        "no enrolment on the caller's word");
    assertThrows(IllegalArgumentException.class, () -> new RegistrationRequest(TenantId.DEFAULT,
        SubjectId.of("mallory"), "Mallory", BINDING, CeremonyKind.ENROLMENT,
        Optional.of(redeemed)), "a link admits only its own account");
    assertThrows(IllegalArgumentException.class, () -> new RegistrationRequest(
        new TenantId("other-tenant"), alice, "Alice", BINDING, CeremonyKind.ENROLMENT,
        Optional.of(redeemed)), "a link admits only its own tenant");
    assertThrows(IllegalArgumentException.class, () -> new RegistrationRequest(TenantId.DEFAULT,
        alice, "Alice", BINDING, CeremonyKind.REGISTRATION, Optional.of(redeemed)),
        "a session registration carries no link");
    assertEquals("webauthn/enrolment-link-rejected",
        new CeremonyError.EnrolmentLinkRejected().code());
  }

  @Test
  @DisplayName("ceremony options never show the options JSON or the ceremony id")
  void ceremonyOptionsToString() {
    CeremonyId id = CeremonyId.random(new SecureRandom());
    String credential = new CredentialId(new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9}).toBase64Url();
    String json = "{\"challenge\":\"Y2hhbGxlbmdlLWNoYWxsZW5nZQ\",\"user\":{\"id\":\"dXNlcg\","
        + "\"name\":\"alice@example.org\",\"displayName\":\"Alice Example\"},"
        + "\"excludeCredentials\":[{\"type\":\"public-key\",\"id\":\"" + credential + "\"}]}";
    CeremonyOptions options = new CeremonyOptions(id, json, T0);
    String text = options.toString();
    for (String secret : List.of(id.value(), "Y2hhbGxlbmdlLWNoYWxsZW5nZQ", "alice@example.org",
        "Alice Example", credential, "dXNlcg")) {
      assertFalse(text.contains(secret), () -> text + " shows " + secret);
    }
    assertEquals("CeremonyOptions[id=CeremonyId[<redacted>], expiresAt=" + T0
        + ", publicKeyOptionsJson=<" + json.length() + " chars>]", text);
  }

  @Test
  @DisplayName("a credential ID prints its hashed reference only, also when it is short")
  void credentialIdToString() {
    for (byte[] raw : List.of(new byte[] {7}, new byte[] {1, 2, 3, 4, 5, 6}, new byte[64])) {
      CredentialId id = new CredentialId(raw);
      assertEquals("CredentialId[" + SecurityKeyRef.of(raw) + "]", id.toString());
      assertEquals(SecurityKeyRef.of(raw), id.reference());
      assertFalse(id.toString().contains(id.toBase64Url()), id::toString);
      String regressed = new CeremonyError.SignCountRegressed(id).toString();
      assertFalse(regressed.contains(id.toBase64Url()), regressed);
      assertTrue(regressed.contains(SecurityKeyRef.of(raw)), regressed);
    }
  }

  @Test
  @DisplayName("each authentication request reports its kind")
  void authenticationRequests() {
    SubjectId alice = SubjectId.of("alice");
    assertEquals(CeremonyKind.SECOND_FACTOR,
        new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, alice, BINDING).kind());
    assertEquals(CeremonyKind.PASSWORDLESS,
        new AuthenticationRequest.Passwordless(TenantId.DEFAULT, BINDING).kind());
    AuthenticationRequest.StepUp stepUp = new AuthenticationRequest.StepUp(TenantId.DEFAULT,
        alice, BINDING, UserVerification.REQUIRED);
    assertEquals(CeremonyKind.STEP_UP, stepUp.kind());
    assertEquals(BINDING, stepUp.binding());
    assertThrows(NullPointerException.class,
        () -> new AuthenticationRequest.StepUp(TenantId.DEFAULT, alice, BINDING, null));
  }

  @Test
  @DisplayName("a verified assertion is no registration and becomes the right proof")
  void verifiedAssertion() {
    CredentialId key = new CredentialId(new byte[] {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2});
    VerifiedAssertion hardware = new VerifiedAssertion(TenantId.DEFAULT, SubjectId.of("alice"),
        key, CeremonyKind.SECOND_FACTOR, true, true, T0);
    assertEquals(AuthenticationProof.deviceBoundKey(T0, true), hardware.toProof());
    VerifiedAssertion synced = new VerifiedAssertion(TenantId.DEFAULT, SubjectId.of("alice"),
        key, CeremonyKind.PASSWORDLESS, false, false, T0);
    assertEquals(AuthenticationProof.syncedPasskey(T0, false), synced.toProof());
    for (CeremonyKind kind : Set.of(CeremonyKind.REGISTRATION, CeremonyKind.ENROLMENT)) {
      assertThrows(IllegalArgumentException.class, () -> new VerifiedAssertion(TenantId.DEFAULT,
          SubjectId.of("alice"), key, kind, true, true, T0));
    }
    String text = hardware.toString();
    assertFalse(text.contains(key.toBase64Url()), text);
    assertTrue(text.contains(SecurityKeyRef.of(key.bytes())), text);
  }
}
