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
package eu.jsentinel.jcustos.credential.webauthn.store;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SelectorVerifierTokenFormat;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The records and façades of the S2b stores (00.86.00; Architecture 3.1, 3.3, 3.5): component
 * checks, the successor rules shared by every store, defensive copies and what
 * {@code toString()} must not show. The store semantics are the subject of the contracts in
 * {@code jCustos-persistence-testkit}.
 */
@DisplayName("S2b — store records and façades")
class WebAuthnStoreTypesTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final String RP_ID = "login.example.org";
  private static final byte[] CREDENTIAL_ID = {11, 22, 33, 44, 55, 66, 77, 88, 99, 10, 20, 30};
  private static final byte[] PUBLIC_KEY = {(byte) 0xA5, 1, 3, 38, 32, 1};

  private static UserHandle handle(int seed) {
    byte[] bytes = new byte[UserHandle.LENGTH];
    Arrays.fill(bytes, (byte) seed);
    return new UserHandle(bytes);
  }

  private static WebAuthnCredentialRecord key(long signCount, boolean backupEligible,
                                              boolean backupState, String label) {
    return new WebAuthnCredentialRecord(TenantId.DEFAULT, SubjectId.of("alice"), RP_ID,
        new CredentialId(CREDENTIAL_ID), handle(1), PUBLIC_KEY, signCount,
        Optional.of(UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a")),
        Set.of(KeyTransport.USB, KeyTransport.NFC), "packed", AttestationTrust.TRUSTED_ANCHOR,
        Optional.of(true), true, backupEligible, backupState, label, KeyStatus.ACTIVE, T0,
        Optional.empty(), 0L);
  }

  // ---------------------------------------------------------------- credential record

  @Test
  @DisplayName("a key record checks its components")
  void credentialRecordChecks() {
    assertThrows(IllegalArgumentException.class, () -> key(0, false, true, "k"),
        "BS = 1 with BE = 0 is invalid");
    assertThrows(IllegalArgumentException.class, () -> key(-1, false, false, "k"));
    assertThrows(IllegalArgumentException.class,
        () -> key(WebAuthnCredentialRecord.MAX_SIGN_COUNT + 1, false, false, "k"));
    assertThrows(IllegalArgumentException.class, () -> key(0, false, false, "  "));
    assertThrows(IllegalArgumentException.class, () -> key(0, false, false, "a\u0007b"));
    assertThrows(IllegalArgumentException.class,
        () -> key(0, false, false, "x".repeat(WebAuthnCredentialRecord.MAX_LABEL_LENGTH + 1)));
    assertEquals("x".repeat(WebAuthnCredentialRecord.MAX_LABEL_LENGTH),
        key(0, false, false, "x".repeat(WebAuthnCredentialRecord.MAX_LABEL_LENGTH)).label());
    assertEquals("Nitrokey 3", key(0, false, false, "  Ｎｉｔｒｏｋｅｙ 3 ").label(),
        "NFKC and stripped");
    assertThrows(IllegalArgumentException.class, () -> new WebAuthnCredentialRecord(
        TenantId.DEFAULT, SubjectId.of("a"), "login example", new CredentialId(CREDENTIAL_ID),
        handle(1), PUBLIC_KEY, 0, Optional.empty(), Set.of(), "none", AttestationTrust.NONE,
        Optional.empty(), false, true, true, "k", KeyStatus.ACTIVE, T0, Optional.empty(), 0));
    assertThrows(IllegalArgumentException.class, () -> new WebAuthnCredentialRecord(
        TenantId.DEFAULT, SubjectId.of("a"), RP_ID, new CredentialId(CREDENTIAL_ID), handle(1),
        new byte[0], 0, Optional.empty(), Set.of(), "none", AttestationTrust.NONE,
        Optional.empty(), false, true, true, "k", KeyStatus.ACTIVE, T0, Optional.empty(), 0));
  }

  @Test
  @DisplayName("a key record copies its public key and hides the id, the key and the label")
  void credentialRecordCopiesAndRedacts() {
    byte[] publicKey = PUBLIC_KEY.clone();
    WebAuthnCredentialRecord key = new WebAuthnCredentialRecord(TenantId.DEFAULT,
        SubjectId.of("alice"), RP_ID, new CredentialId(CREDENTIAL_ID), handle(1), publicKey, 0,
        Optional.empty(), Set.of(), "none", AttestationTrust.NONE, Optional.empty(), false,
        false, false, "private label", KeyStatus.ACTIVE, T0, Optional.empty(), 0);
    publicKey[0] = 0;
    assertArrayEquals(PUBLIC_KEY, key.cosePublicKey());
    key.cosePublicKey()[0] = 0;
    assertArrayEquals(PUBLIC_KEY, key.cosePublicKey());
    String text = key.toString();
    assertFalse(text.contains(new CredentialId(CREDENTIAL_ID).toBase64Url()), text);
    assertFalse(text.contains("private label"), text);
    assertFalse(text.contains(HexFormat.of().formatHex(PUBLIC_KEY)), text);
    assertTrue(text.contains(key.keyRef()), text);
    assertTrue(key.deviceBound());
    assertTrue(key.usable());
  }

  @Test
  @DisplayName("the withers increase the version; the counter never goes back; revoked is final")
  void credentialRecordWithers() {
    WebAuthnCredentialRecord v0 = key(5, true, false, "k");
    WebAuthnCredentialRecord v1 = v0.afterAssertion(6, true, T0.plusSeconds(1));
    assertEquals(1, v1.version());
    assertEquals(6, v1.signCount());
    assertTrue(v1.backupState());
    assertEquals(Optional.of(T0.plusSeconds(1)), v1.lastUsedAt());
    assertTrue(v0.sameIdentity(v1));
    assertNotEquals(v0, v1);
    assertThrows(IllegalArgumentException.class, () -> v0.afterAssertion(4, false, T0));
    assertEquals(5, v0.afterAssertion(5, false, T0).signCount(), "an equal counter is the caller's call");
    WebAuthnCredentialRecord revoked = v1.withStatus(KeyStatus.REVOKED);
    assertFalse(revoked.usable());
    assertThrows(IllegalStateException.class, () -> revoked.withStatus(KeyStatus.ACTIVE));
    assertEquals(KeyStatus.REVOKED, revoked.withStatus(KeyStatus.REVOKED).status());
    assertEquals("renamed", v1.withLabel(" renamed ").label());
  }

  @Test
  @DisplayName("requireSuccessor accepts exactly one step of the same key")
  void credentialRecordSuccessor() {
    WebAuthnCredentialRecord v0 = key(5, false, false, "k");
    WebAuthnCredentialRecord.requireSuccessor(v0, v0.withLabel("x"));
    WebAuthnCredentialRecord.requireSuccessor(v0, v0.afterAssertion(9, false, T0));
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnCredentialRecord.requireSuccessor(v0, v0));
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnCredentialRecord.requireSuccessor(v0, v0.withLabel("a").withLabel("b")));
    WebAuthnCredentialRecord otherKey = new WebAuthnCredentialRecord(v0.tenant(), v0.subject(),
        v0.rpId(), v0.credentialId(), v0.userHandle(), new byte[] {1}, v0.signCount(),
        v0.aaguid(), v0.transports(), v0.attestationFormat(), v0.attestationTrust(),
        v0.discoverable(), v0.userVerifiedAtRegistration(), v0.backupEligible(),
        v0.backupState(), v0.label(), v0.status(), v0.createdAt(), v0.lastUsedAt(), 1);
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnCredentialRecord.requireSuccessor(v0, otherKey), "another public key");
  }

  // ---------------------------------------------------------------- account state

  @Test
  @DisplayName("the account state checks its components and moves one version per step")
  void accountState() {
    SecurityKeyAccountState v0 = SecurityKeyAccountState.initial(TenantId.DEFAULT,
        SubjectId.of("alice"), RP_ID, handle(3));
    assertEquals(0, v0.version());
    assertFalse(v0.passwordSignInDisabled());
    assertThrows(IllegalArgumentException.class, () -> v0.withRequirement(T0, T0.minusSeconds(1)));
    SecurityKeyAccountState v1 = v0.withRequirement(T0, T0.plus(Duration.ofDays(7)));
    assertEquals(1, v1.version());
    assertEquals(Optional.of(T0.plus(Duration.ofDays(7))), v1.enrolmentDeadline());
    SecurityKeyAccountState v2 = v1.withoutRequirement();
    assertEquals(Optional.empty(), v2.requirementSince());
    assertEquals(Optional.empty(), v2.enrolmentDeadline());
    assertEquals(1, v2.withNextRecoveryGeneration().recoveryGeneration());
    assertThrows(IllegalArgumentException.class, () -> new SecurityKeyAccountState(
        TenantId.DEFAULT, SubjectId.of("alice"), RP_ID, handle(3), Optional.empty(), false,
        Optional.empty(), Optional.of(T0), 0, 0), "a deadline needs a requirement");
    assertThrows(IllegalArgumentException.class, () -> new SecurityKeyAccountState(
        TenantId.DEFAULT, SubjectId.of("alice"), RP_ID, handle(3), Optional.empty(), false,
        Optional.empty(), Optional.empty(), -1, 0));
    SecurityKeyAccountState.requireSuccessor(v0, v1);
    assertThrows(IllegalArgumentException.class,
        () -> SecurityKeyAccountState.requireSuccessor(v0, v2));
    assertFalse(v0.toString().contains(HexFormat.of().formatHex(handle(3).bytes())));
  }

  // ---------------------------------------------------------------- ceremony record

  private static CeremonyRecord ceremony(CeremonyKind kind, Optional<SubjectId> subject,
                                         Optional<AcceptedKeyClass> keys,
                                         UserVerification uv, byte[] challenge) {
    return new CeremonyRecord(TokenPurpose.WEBAUTHN_CEREMONY,
        new TokenOwner(TenantId.DEFAULT, "owner"), "lookup", T0, T0.plusSeconds(120),
        SingleUseState.OPEN, 0, kind, RP_ID, challenge, subject, Optional.empty(), uv, keys,
        Set.of());
  }

  @Test
  @DisplayName("a ceremony record refuses combinations a ceremony cannot have")
  void ceremonyRecordCombinations() {
    byte[] challenge = new byte[32];
    Optional<SubjectId> alice = Optional.of(SubjectId.of("alice"));
    Optional<AcceptedKeyClass> any = Optional.of(new AcceptedKeyClass.AnyAuthenticator());
    ceremony(CeremonyKind.REGISTRATION, alice, any, UserVerification.PREFERRED, challenge);
    ceremony(CeremonyKind.PASSWORDLESS, Optional.empty(), Optional.empty(),
        UserVerification.REQUIRED, challenge);
    assertThrows(IllegalArgumentException.class, () -> ceremony(CeremonyKind.PASSWORDLESS,
        alice, Optional.empty(), UserVerification.REQUIRED, challenge));
    assertThrows(IllegalArgumentException.class, () -> ceremony(CeremonyKind.PASSWORDLESS,
        Optional.empty(), Optional.empty(), UserVerification.PREFERRED, challenge));
    assertThrows(IllegalArgumentException.class, () -> ceremony(CeremonyKind.SECOND_FACTOR,
        Optional.empty(), Optional.empty(), UserVerification.PREFERRED, challenge));
    assertThrows(IllegalArgumentException.class, () -> ceremony(CeremonyKind.REGISTRATION,
        alice, Optional.empty(), UserVerification.PREFERRED, challenge));
    assertThrows(IllegalArgumentException.class, () -> ceremony(CeremonyKind.STEP_UP,
        alice, any, UserVerification.PREFERRED, challenge));
    assertThrows(IllegalArgumentException.class, () -> ceremony(CeremonyKind.STEP_UP,
        alice, Optional.empty(), UserVerification.PREFERRED, new byte[15]));
    assertThrows(IllegalArgumentException.class, () -> new CeremonyRecord(
        TokenPurpose.WEBAUTHN_CEREMONY, new TokenOwner(TenantId.DEFAULT, "owner"), "lookup", T0,
        T0, SingleUseState.OPEN, 0, CeremonyKind.PASSWORDLESS, RP_ID, challenge,
        Optional.empty(), Optional.empty(), UserVerification.REQUIRED, Optional.empty(),
        Set.of()));
  }

  @Test
  @DisplayName("a ceremony record copies its challenge, keeps it through withState and hides it")
  void ceremonyRecordChallenge() {
    byte[] challenge = new byte[32];
    new SecureRandom().nextBytes(challenge);
    CeremonyRecord record = ceremony(CeremonyKind.STEP_UP, Optional.of(SubjectId.of("alice")),
        Optional.empty(), UserVerification.REQUIRED, challenge);
    byte[] original = challenge.clone();
    challenge[0] ^= 1;
    assertArrayEquals(original, record.challenge());
    CeremonyRecord consumed = record.withState(SingleUseState.CONSUMED, 1);
    assertArrayEquals(original, consumed.challenge());
    assertEquals(record.subject(), consumed.subject());
    assertFalse(record.toString().contains(HexFormat.of().formatHex(original)));
    assertFalse(record.toString().contains("owner"), "the binding digest is not shown");
  }

  // ---------------------------------------------------------------- ceremony store

  @Test
  @DisplayName("the ceremony store binds to the binding digest and hashes the id")
  void ceremonyStoreKeys() {
    CeremonyBinding binding = CeremonyBinding.of("session-1", "https://" + RP_ID);
    TokenOwner owner = WebAuthnCeremonyStore.ownerOf(TenantId.DEFAULT, binding);
    assertEquals(HexFormat.of().formatHex(binding.digest()), owner.key());
    CeremonyId id = CeremonyId.random(new SecureRandom());
    String lookup = WebAuthnCeremonyStore.lookupKey(id);
    assertEquals(64, lookup.length());
    assertEquals(lookup, WebAuthnCeremonyStore.lookupKey(new CeremonyId(id.value())));
    assertFalse(lookup.contains(id.value()));
    CeremonyRecord record = ceremony(CeremonyKind.STEP_UP, Optional.of(SubjectId.of("a")),
        Optional.empty(), UserVerification.REQUIRED, new byte[32]);
    CeremonyRecord bound = new CeremonyRecord(record.purpose(), owner, record.lookupKey(),
        record.issuedAt(), record.expiresAt(), record.state(), record.version(), record.kind(),
        record.rpId(), record.challenge(), record.subject(), record.userHandle(),
        record.userVerification(), record.acceptedKeys(), record.credentialIds());
    assertTrue(bound.boundTo(binding.digest()));
    assertFalse(bound.boundTo(CeremonyBinding.of("session-2", "https://" + RP_ID).digest()));
    assertThrows(IllegalArgumentException.class, () -> new WebAuthnCeremonyStore(
        new InMemorySingleUseTokenStore<>(), Duration.ZERO, Clock.systemUTC(),
        new SecureRandom()));
  }

  @Test
  @DisplayName("the in-memory ceremony store runs a ceremony end to end")
  void inMemoryCeremonyStore() {
    WebAuthnCeremonyStore store = WebAuthnCeremonyStore.inMemory(Clock.fixed(T0, ZoneOffset.UTC));
    assertEquals(WebAuthnCeremonyStore.DEFAULT_TTL, store.ttl());
    CeremonyBinding binding = CeremonyBinding.of("session-1", "https://" + RP_ID);
    OpenedCeremony opened = store.open(TenantId.DEFAULT, binding, CeremonySpec.passwordless(RP_ID))
        .getOrThrow();
    assertFalse(opened.toString().contains(opened.id().value()));
    for (int i = 1; i < WebAuthnCeremonyStore.DEFAULT_MAX_PENDING_PER_BINDING; i++) {
      assertTrue(store.open(TenantId.DEFAULT, binding, CeremonySpec.passwordless(RP_ID))
          .isSuccess());
    }
    assertFalse(store.open(TenantId.DEFAULT, binding, CeremonySpec.passwordless(RP_ID))
        .isSuccess(), "the default bound per binding holds");
    assertTrue(store.consume(TenantId.DEFAULT, opened.id(), binding, CeremonyKind.PASSWORDLESS)
        .isSuccess());
  }

  // ---------------------------------------------------------------- enrolment links

  @Test
  @DisplayName("an enrolment-link record fits issuer to reason and hides its digest")
  void enrolmentLinkRecord() {
    TokenOwner owner = EnrolmentLinkStore.ownerOf(TenantId.DEFAULT, SubjectId.of("alice"));
    byte[] digest = {1, 2, 3, 4};
    EnrolmentLinkRecord record = new EnrolmentLinkRecord(TokenPurpose.ENROLMENT_LINK, owner,
        "selector", digest, T0, T0.plusSeconds(60), SingleUseState.OPEN, 0,
        EnrolmentLinkPurpose.ADMIN_RESET, RP_ID, Optional.of(SubjectId.of("admin")));
    assertEquals(SubjectId.of("alice"), record.subject());
    digest[0] = 9;
    assertArrayEquals(new byte[] {1, 2, 3, 4}, record.verifierDigest());
    assertEquals(record.reason(), record.withState(SingleUseState.RETIRED, 1).reason());
    assertTrue(record.toString().contains("verifierDigest=<redacted>"));
    assertThrows(IllegalArgumentException.class, () -> new EnrolmentLinkRecord(
        TokenPurpose.ENROLMENT_LINK, owner, "selector", digest, T0, T0.plusSeconds(60),
        SingleUseState.OPEN, 0, EnrolmentLinkPurpose.ADMIN_RESET, RP_ID, Optional.empty()));
    assertThrows(IllegalArgumentException.class, () -> new EnrolmentLinkRecord(
        TokenPurpose.ENROLMENT_LINK, owner, "selector", digest, T0, T0.plusSeconds(60),
        SingleUseState.OPEN, 0, EnrolmentLinkPurpose.EMERGENCY, RP_ID,
        Optional.of(SubjectId.of("admin"))));
  }

  @Test
  @DisplayName("the enrolment-link store needs the right purpose and rule and runs a link end to end")
  void enrolmentLinkStore() {
    assertThrows(IllegalArgumentException.class, () -> new EnrolmentLinkStore(
        new SingleUseTokenService<>(new InMemorySingleUseTokenStore<EnrolmentLinkRecord>(),
            TokenPurpose.RECOVERY_CODE, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM,
            new SelectorVerifierTokenFormat(new TokenDigestService()), Clock.systemUTC())));
    EnrolmentLinkStore links = EnrolmentLinkStore.inMemory(Clock.fixed(T0, ZoneOffset.UTC));
    SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> issued = links.issue(TenantId.DEFAULT,
        SubjectId.of("alice"), RP_ID, EnrolmentLinkPurpose.EMERGENCY, Optional.empty(),
        EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL).getOrThrow();
    assertThrows(IllegalArgumentException.class, () -> links.issue(TenantId.DEFAULT,
        SubjectId.of("alice"), "bad rp id", EnrolmentLinkPurpose.EMERGENCY, Optional.empty(),
        Duration.ofMinutes(1)));
    try (SecretValue token = issued.token()) {
      assertEquals(EnrolmentLinkPurpose.EMERGENCY,
          links.redeem(TenantId.DEFAULT, RP_ID, token).getOrThrow().reason());
    }
    assertEquals(0, links.purgeExpired());
  }
}
