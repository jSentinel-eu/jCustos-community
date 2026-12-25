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
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SecurityKeySignCountRegressed;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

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
 *
 * <p>Since RF12 (exit review 14.12.2026) every ceremony runs through
 * {@link DefaultWebAuthnCeremonyService}, the only public entry point, over the real in-memory
 * stores of the core: the verification core {@link WebAuthnCeremonies} has no start or finish
 * path of its own any more. The account's rule is set per test (key class, user verification,
 * passwordless allowed); the fresh proof a registration needs is the subject of
 * {@link DefaultWebAuthnCeremonyServiceTest} and always confirmed here. A JDK proxy over the
 * real key store counts the lookups and lets a test hand back a damaged or foreign record, as a
 * broken store would; no mocks.</p>
 */
@DisplayName("S1 — WebAuthn ceremonies with emulated authenticators, through DefaultWebAuthnCeremonyService")
class WebAuthnCeremoniesTest {

  private static final String RP_ID = "example.com";
  private static final String ORIGIN = "https://example.com";
  private static final CeremonyBinding SESSION =
      new CeremonyBinding("session-4711", ORIGIN, Optional.of("203.0.113.7"));
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SubjectId BOB = SubjectId.of("bob");
  private static final UUID MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-00000000c0de");
  private static final UUID OTHER_MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-0000000000ff");
  private static final AcceptedKeyClass HARDWARE = new AcceptedKeyClass.AttestedHardware(Set.of(MODEL));

  private AdjustableClock clock;
  private InMemoryWebAuthnCredentialStore credentials;
  private InMemorySecurityKeyAccountStateStore accounts;
  private WebAuthnCeremonyStore ceremonyStore;
  private final List<AuditEvent> audit = new CopyOnWriteArrayList<>();
  private final AtomicInteger lookups = new AtomicInteger();
  /** When set, the key store answers {@code find} with this instead of its own record. */
  private volatile Function<CredentialId, Optional<WebAuthnCredentialRecord>> lookupOverride;
  // the rule of every account
  private AcceptedKeyClass keyClass;
  private boolean userVerificationRequired;
  private boolean passwordless;
  private DefaultWebAuthnCeremonyService service;

  @BeforeEach
  void setUp() {
    clock = new AdjustableClock(Instant.parse("2026-12-13T10:00:00Z"));
    credentials = new InMemoryWebAuthnCredentialStore();
    accounts = new InMemorySecurityKeyAccountStateStore();
    audit.clear();
    lookups.set(0);
    lookupOverride = null;
    keyClass = HARDWARE;
    userVerificationRequired = true;
    passwordless = false;
    service = service(configuration(TestAttestationUtil.load3tierTestRootCACertificate()));
  }

  private static WebAuthnConfiguration configuration(X509Certificate anchor) {
    return WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN).attestationTrustAnchor(anchor).build();
  }

  private DefaultWebAuthnCeremonyService service(WebAuthnConfiguration configuration) {
    ceremonyStore = new WebAuthnCeremonyStore(
        new InMemorySingleUseTokenStore<CeremonyRecord>(configuration.maxPendingCeremonies(),
            configuration.maxPendingPerBinding()),
        configuration.challengeTtl(), clock, new SecureRandom());
    return DefaultWebAuthnCeremonyService.builder(configuration, observedKeyStore(), accounts, this::ruleOf)
        .ceremonyStore(ceremonyStore)
        .signInPaths(SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).clock(clock).build())
        // SC004: confirms a proof of every method, also the method-aware check
        .freshProof(new eu.jsentinel.jcustos.webauthn.FreshProofCheck() {
              @Override
              public boolean hasFreshProof(
                  eu.jsentinel.jcustos.authorization.api.tenant.TenantId tenant,
                  eu.jsentinel.jcustos.logout.SubjectId subject,
                  eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding binding,
                  java.time.Duration maxAge, java.time.Instant now) {
                return true;
              }

              @Override
              public boolean hasFreshProof(
                  eu.jsentinel.jcustos.authorization.api.tenant.TenantId tenant,
                  eu.jsentinel.jcustos.logout.SubjectId subject,
                  eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding binding,
                  java.time.Duration maxAge, java.time.Instant now,
                  java.util.Set<
                      eu.jsentinel.jcustos.authentication.assurance.ProofMethod> accepted) {
                return true;
              }
            }, Duration.ofMinutes(5))
        .audit(new JCustosAuditService() {
          @Override
          public void publish(AuditEvent event) {
            audit.add(event);
          }

          @Override
          public List<AuditEvent> query(AuditQuery query) {
            return List.copyOf(audit);
          }
        })
        .clock(clock)
        .random(new SecureRandom())
        .build();
  }

  private Result<EffectiveSecurityKeyRule, String> ruleOf(TenantId tenant, SubjectId subject) {
    return Result.success(new EffectiveSecurityKeyRule(Set.of(), SecurityKeyRequirement.OPTIONAL,
        passwordless ? SecurityKeyMode.EITHER : SecurityKeyMode.SECOND_FACTOR, keyClass, 0,
        userVerificationRequired, true, EnumSet.of(SecondFactorKind.SECURITY_KEY), Set.of()));
  }

  /** The real key store behind a JDK proxy that counts lookups and can override their answer. */
  private WebAuthnCredentialStore observedKeyStore() {
    return (WebAuthnCredentialStore) Proxy.newProxyInstance(WebAuthnCredentialStore.class.getClassLoader(),
        new Class<?>[] {WebAuthnCredentialStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("find")) {
            lookups.incrementAndGet();
            Function<CredentialId, Optional<WebAuthnCredentialRecord>> override = lookupOverride;
            if (override != null) {
              return override.apply((CredentialId) args[2]);
            }
          }
          try {
            return method.invoke(credentials, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }

  private static EmulatedBrowser packedKey(UUID aaguid) {
    return new EmulatedBrowser(ORIGIN, new PackedAuthenticator(new AAGUID(aaguid)));
  }

  private CeremonyOptions startRegistration(SubjectId subject, CeremonyBinding binding) {
    return success(service.startRegistration(
        RegistrationRequest.forAccount(TenantId.DEFAULT, subject, subject.value(), binding)));
  }

  private CeremonyOptions startRegistration() {
    return startRegistration(ALICE, SESSION);
  }

  private Result<WebAuthnCredentialRecord, CeremonyError> finishRegistration(CeremonyOptions options, String json) {
    return service.finishRegistration(options.id(), json, SESSION);
  }

  private WebAuthnCredentialRecord register(EmulatedBrowser browser) {
    CeremonyOptions options = startRegistration();
    return success(finishRegistration(options, browser.create(options)));
  }

  private CeremonyOptions secondFactor() {
    return success(service.startAuthentication(
        new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION)));
  }

  private CeremonyOptions startPasswordless(CeremonyBinding binding) {
    return success(service.startAuthentication(new AuthenticationRequest.Passwordless(TenantId.DEFAULT, binding)));
  }

  private Result<VerifiedAssertion, CeremonyError> finish(CeremonyOptions options, String json) {
    return service.finishAuthentication(options.id(), json, SESSION);
  }

  private VerifiedAssertion signIn(EmulatedBrowser browser) {
    CeremonyOptions options = secondFactor();
    return success(finish(options, browser.get(options)));
  }

  private WebAuthnCredentialRecord stored(WebAuthnCredentialRecord key) {
    return credentials.find(TenantId.DEFAULT, RP_ID, key.credentialId()).orElseThrow();
  }

  private UserHandle userHandleOf(SubjectId subject) {
    return accounts.find(TenantId.DEFAULT, subject, RP_ID).orElseThrow().userHandle();
  }

  /** A copy of a stored key with another RP ID, owner handle or public key. */
  private static WebAuthnCredentialRecord copy(WebAuthnCredentialRecord key, String rpId, UserHandle userHandle,
                                               byte[] cosePublicKey) {
    return new WebAuthnCredentialRecord(key.tenant(), key.subject(), rpId, key.credentialId(), userHandle,
        cosePublicKey, key.signCount(), key.aaguid(), key.transports(), key.attestationFormat(),
        key.attestationTrust(), key.discoverable(), key.userVerifiedAtRegistration(), key.backupEligible(),
        key.backupState(), key.label(), key.status(), key.createdAt(), key.lastUsedAt(), key.version());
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

  /** A U2F key cannot verify the user: the account's rule asks for UV preferred. */
  private void u2fRule(AcceptedKeyClass acceptedKeys) {
    keyClass = acceptedKeys;
    userVerificationRequired = false;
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
      WebAuthnCredentialRecord key = register(browser);

      assertEquals("packed", key.attestationFormat());
      assertEquals(AttestationTrust.TRUSTED_ANCHOR, key.attestationTrust());
      assertEquals(Optional.of(MODEL), key.aaguid());
      assertEquals(RP_ID, key.rpId());
      assertEquals(ALICE, key.subject());
      assertEquals(userHandleOf(ALICE), key.userHandle());
      assertTrue(key.userVerifiedAtRegistration());
      assertFalse(key.backupEligible());
      assertEquals(KeyStatus.ACTIVE, key.status());
      assertEquals(clock.instant(), key.createdAt());
      assertEquals(Optional.empty(), key.lastUsedAt());

      clock.advance(Duration.ofSeconds(5));
      VerifiedAssertion first = signIn(browser);
      assertEquals(CeremonyKind.SECOND_FACTOR, first.kind());
      assertEquals(ALICE, first.subject());
      assertEquals(key.credentialId(), first.key());
      assertTrue(first.userVerified());
      assertTrue(first.deviceBound());
      assertEquals(clock.instant(), first.at());
      WebAuthnCredentialRecord afterFirst = stored(key);
      assertTrue(afterFirst.signCount() > key.signCount(), "the counter rises and is stored");
      assertEquals(Optional.of(clock.instant()), afterFirst.lastUsedAt());

      signIn(browser);
      assertTrue(stored(key).signCount() > afterFirst.signCount());
      assertEquals(0, ceremonyStore.pending(TenantId.DEFAULT, SESSION), "every ceremony was used up");
    }

    @Test
    @DisplayName("any authenticator: attestation none, trust NONE, no model recorded")
    void anyAuthenticatorWithNoneAttestation() {
      keyClass = new AcceptedKeyClass.AnyAuthenticator();
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, new NoneAttestationAuthenticator());
      WebAuthnCredentialRecord key = register(browser);
      assertEquals("none", key.attestationFormat());
      assertEquals(AttestationTrust.NONE, key.attestationTrust());
      assertEquals(Optional.empty(), key.aaguid());
      signIn(browser);
    }

    @Test
    @DisplayName("a packed key under AnyAuthenticator is asked for no attestation and stored as NONE")
    void packedKeyUnderAnyAuthenticatorSendsNone() {
      keyClass = new AcceptedKeyClass.AnyAuthenticator();
      WebAuthnCredentialRecord key = register(packedKey(MODEL));
      assertEquals("none", key.attestationFormat(), "the client replaces the statement for attestation=none");
      assertEquals(AttestationTrust.NONE, key.attestationTrust());
    }

    @Test
    @DisplayName("passwordless: the discoverable key names the account through its user handle")
    void passwordlessSignIn() {
      passwordless = true;
      EmulatedBrowser browser = packedKey(MODEL);
      WebAuthnCredentialRecord key = register(browser);
      assertEquals(Optional.of(true), key.discoverable(), "credProps.rk reported by the client");

      CeremonyOptions options = startPasswordless(SESSION);
      VerifiedAssertion assertion = success(finish(options, browser.get(options)));
      assertEquals(CeremonyKind.PASSWORDLESS, assertion.kind());
      assertEquals(ALICE, assertion.subject());
      assertTrue(assertion.userVerified());
    }

    @Test
    @DisplayName("UV preferred: a sign-in without UV succeeds and says so")
    void preferredUserVerificationIsReported() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      userVerificationRequired = false;
      CeremonyOptions options = secondFactor();
      assertEquals("preferred", browser.tree(options).get("userVerification").asString());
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
      WebAuthnCredentialRecord existing = register(browser);
      passwordless = true;
      CeremonyOptions options = startRegistration();
      JsonNode json = browser.tree(options);

      assertEquals(RP_ID, json.get("rp").get("id").asString());
      assertEquals(32, Base64.getUrlDecoder().decode(json.get("challenge").asString()).length);
      assertEquals(userHandleOf(ALICE).toBase64Url(), json.get("user").get("id").asString());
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
      CeremonyOptions a = startPasswordless(SESSION);
      CeremonyOptions b = startPasswordless(SESSION);
      assertNotEquals(a.id(), b.id());
      assertNotEquals(browser.tree(a).get("challenge").asString(), browser.tree(b).get("challenge").asString());
      assertEquals(RP_ID, browser.tree(a).get("rpId").asString());
      assertEquals("required", browser.tree(a).get("userVerification").asString());
    }

    @Test
    @DisplayName("the authenticator itself refuses a key that is already registered (excludeCredentials)")
    void excludeCredentialsReachTheAuthenticator() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = startRegistration();
      assertThrows(InvalidStateException.class, () -> browser.create(options));
    }

    @Test
    @DisplayName("an authenticator that ignores excludeCredentials and reuses a registered ID is refused by the server")
    void duplicateCredentialRefusedByTheServer() {
      WebAuthnCredentialRecord existing = register(packedKey(MODEL));
      EmulatedBrowser rogue = new EmulatedBrowser(ORIGIN,
          new CredentialIdReusingAuthenticator(new AAGUID(MODEL), existing.credentialId().bytes()));

      CeremonyOptions options = startRegistration();
      CeremonyError error = failure(finishRegistration(options, rogue.create(options)));
      assertEquals(new CeremonyError.DuplicateCredential(), error);
      assertEquals("webauthn/duplicate-credential", error.code());

      // Control: the same response passes once the server no longer knows the key, so it is
      // the server-side check, not any other rule, that refused it above.
      credentials.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID);
      CeremonyOptions unaware = startRegistration();
      WebAuthnCredentialRecord accepted = success(finishRegistration(unaware, rogue.create(unaware)));
      assertEquals(existing.credentialId(), accepted.credentialId());
    }
  }

  @Nested
  @DisplayName("attestation and key class (6.4)")
  class Attestation {

    @Test
    @DisplayName("an AAGUID not on the allow list is refused")
    void aaguidNotOnAllowList() {
      CeremonyOptions options = startRegistration();
      String json = packedKey(OTHER_MODEL).create(options);
      assertInstanceOf(CeremonyError.KeyClassRejected.class, failure(finishRegistration(options, json)));
    }

    @Test
    @DisplayName("a synchronised passkey (BE = 1) is refused for device-bound and hardware classes")
    void backupEligibleKeyRefusedWhenDeviceBound() {
      for (AcceptedKeyClass strict : List.of(new AcceptedKeyClass.DeviceBound(), HARDWARE)) {
        keyClass = strict;
        CeremonyOptions options = startRegistration();
        String json = new EmulatedBrowser(ORIGIN, new SyncedPasskeyAuthenticator(new AAGUID(MODEL))).create(options);
        assertInstanceOf(CeremonyError.KeyClassRejected.class, failure(finishRegistration(options, json)),
            strict.toString());
      }
    }

    @Test
    @DisplayName("the same synchronised passkey is accepted for AnyAuthenticator and recorded as backup eligible")
    void backupEligibleKeyAcceptedForAnyAuthenticator() {
      keyClass = new AcceptedKeyClass.AnyAuthenticator();
      WebAuthnCredentialRecord key = register(
          new EmulatedBrowser(ORIGIN, new SyncedPasskeyAuthenticator(new AAGUID(MODEL))));
      assertTrue(key.backupEligible());
      assertTrue(key.backupState());
    }

    @Test
    @DisplayName("a device-bound key passes DeviceBound, which asks for no attestation")
    void deviceBoundAcceptsHardwareKey() {
      keyClass = new AcceptedKeyClass.DeviceBound();
      WebAuthnCredentialRecord key = register(packedKey(MODEL));
      assertFalse(key.backupEligible());
      assertEquals(AttestationTrust.NONE, key.attestationTrust(), "DeviceBound asks for no attestation");
    }

    @Test
    @DisplayName("a chain that does not end in a configured trust anchor is refused")
    void untrustedChain() {
      service = service(configuration(TestAttestationUtil.load2tierTestRootCACertificate()));
      CeremonyOptions options = startRegistration();
      String json = packedKey(MODEL).create(options);
      CeremonyError error = failure(finishRegistration(options, json));
      assertEquals(new CeremonyError.AttestationRejected("untrusted-chain"), error);
    }

    @Test
    @DisplayName("attested hardware refuses a client that strips the attestation (none)")
    void noneAttestationRefusedForHardware() {
      CeremonyOptions options = startRegistration();
      String json = packedKey(MODEL).create(options, node -> node.put("attestation", "none"));
      CeremonyError error = failure(finishRegistration(options, json));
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
      CeremonyOptions options = startRegistration();
      String json = new EmulatedBrowser(ORIGIN, liar).create(options);
      assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(finishRegistration(options, json)));
    }

    @Test
    @DisplayName("attested hardware refuses self attestation (packed without x5c)")
    void selfAttestationRefusedForHardware() {
      CeremonyOptions options = startRegistration();
      String json = new EmulatedBrowser(ORIGIN, selfAttesting()).create(options);
      assertEquals(new CeremonyError.AttestationRejected("self-attestation"), failure(finishRegistration(options, json)));
    }

    @Test
    @DisplayName("a self attestation sent anyway under AnyAuthenticator is checked and recorded as SELF")
    void selfAttestationRecordedForAnyAuthenticator() {
      keyClass = new AcceptedKeyClass.AnyAuthenticator();
      CeremonyOptions options = startRegistration();
      String json = new EmulatedBrowser(ORIGIN, selfAttesting()).create(options,
          node -> node.put("attestation", "direct"));
      WebAuthnCredentialRecord key = success(finishRegistration(options, json));
      assertEquals("packed", key.attestationFormat());
      assertEquals(AttestationTrust.SELF, key.attestationTrust());
    }

    @Test
    @DisplayName("a full chain sent anyway under AnyAuthenticator is recorded as UNVERIFIED_CHAIN")
    void chainRecordedAsUnverifiedForAnyAuthenticator() {
      keyClass = new AcceptedKeyClass.AnyAuthenticator();
      CeremonyOptions options = startRegistration();
      String json = packedKey(OTHER_MODEL).create(options, node -> node.put("attestation", "direct"));
      WebAuthnCredentialRecord key = success(finishRegistration(options, json));
      assertEquals(AttestationTrust.UNVERIFIED_CHAIN, key.attestationTrust());
    }

    @Test
    @DisplayName("android-safetynet cannot be checked and is refused, even under AnyAuthenticator")
    void androidSafetyNetRefused() {
      keyClass = new AcceptedKeyClass.AnyAuthenticator();
      CeremonyOptions options = startRegistration();
      String json = new EmulatedBrowser(ORIGIN, new AndroidSafetyNetAuthenticator(new AAGUID(MODEL)))
          .create(options, node -> node.put("attestation", "direct"));
      assertEquals(new CeremonyError.AttestationRejected("statement"), failure(finishRegistration(options, json)));
    }

    @Test
    @DisplayName("fido-u2f under attested hardware is refused: no AAGUID, no anchor (S1-D3)")
    void u2fRefusedForHardware() {
      u2fRule(HARDWARE);
      CeremonyOptions options = startRegistration();
      String json = new EmulatedBrowser(ORIGIN, new FIDOU2FAuthenticator()).create(options);
      assertEquals(new CeremonyError.KeyClassRejected(), failure(finishRegistration(options, json)));
    }

    @Test
    @DisplayName("fido-u2f under AnyAuthenticator registers and signs in as second factor")
    void u2fAcceptedForAnyAuthenticator() {
      u2fRule(new AcceptedKeyClass.AnyAuthenticator());
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, new FIDOU2FAuthenticator());
      WebAuthnCredentialRecord key = register(browser);
      assertEquals(Optional.empty(), key.aaguid());
      assertFalse(key.userVerifiedAtRegistration());

      VerifiedAssertion assertion = signIn(browser);
      assertFalse(assertion.userVerified());
      assertTrue(stored(key).signCount() > key.signCount(), "the U2F counter rises");
    }
  }

  @Nested
  @DisplayName("challenge, replay and binding (6.5)")
  class Replay {

    @Test
    @DisplayName("a response cannot be replayed: the ceremony is single use")
    void singleUse() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = secondFactor();
      String json = browser.get(options);
      success(finish(options, json));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("an expired ceremony is refused")
    void expired() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = secondFactor();
      String json = browser.get(options);
      clock.advance(Duration.ofMinutes(2));
      assertInstanceOf(CeremonyError.ChallengeExpired.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("a ceremony started in another session is refused there, and that session cannot burn it")
    void bindingMismatch() {
      EmulatedBrowser browser = packedKey(MODEL);
      CeremonyOptions options = startRegistration();
      String json = browser.create(options);
      assertInstanceOf(CeremonyError.BindingMismatch.class, failure(service.finishRegistration(options.id(), json,
          new CeremonyBinding("session-of-mallory", ORIGIN, Optional.of("203.0.113.7")))));
      success(finishRegistration(options, json));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finishRegistration(options, json)));
    }

    @Test
    @DisplayName("a registration ceremony cannot finish an authentication and vice versa")
    void kindIsBound() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions registration = startRegistration();
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finish(registration, "{}")));

      CeremonyOptions authentication = secondFactor();
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class,
          failure(finishRegistration(authentication, browser.get(authentication))));
    }

    @Test
    @DisplayName("a response signed for one ceremony does not finish another")
    void responseForAnotherChallenge() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions first = secondFactor();
      CeremonyOptions second = secondFactor();
      assertInstanceOf(CeremonyError.ChallengeMismatch.class, failure(finish(second, browser.get(first))));
    }

    @Test
    @DisplayName("garbage instead of a credential is malformed, and the ceremony is used up")
    void malformed() {
      CeremonyOptions options = startPasswordless(SESSION);
      assertInstanceOf(CeremonyError.Malformed.class, failure(finish(options, "{\"id\": 42")));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(finish(options, "{}")));
    }

    @Test
    @DisplayName("an unknown ceremony id is refused")
    void unknownCeremony() {
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class,
          failure(service.finishRegistration(new CeremonyId("nope"), "{}", SESSION)));
    }
  }

  @Nested
  @DisplayName("origin and RP ID (6.1)")
  class OriginAndRpId {

    @Test
    @DisplayName("a response from another origin is refused")
    void foreignOrigin() {
      CeremonyOptions options = startRegistration();
      String json = new EmulatedBrowser("https://example.com.evil.test", new PackedAuthenticator(new AAGUID(MODEL)))
          .create(options);
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(finishRegistration(options, json)));
    }

    // The key store must not be consulted in the two framing cases: the module refuses the
    // response itself, before the lookup and before webauthn4j sees it.

    @Test
    @DisplayName("crossOrigin=true alone is refused although the origin itself is configured")
    void crossOriginFlag() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = secondFactor();
      String json = browser.get(options, browser.clientData(options, ORIGIN, true, null));
      int before = lookups.get();
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(finish(options, json)));
      assertEquals(before, lookups.get(), "the key store was not consulted");
    }

    @Test
    @DisplayName("a topOrigin alone (crossOrigin absent) is refused")
    void topOriginOnly() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = secondFactor();
      String json = browser.get(options, browser.clientData(options, ORIGIN, null, "https://framing.test"));
      int before = lookups.get();
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(finish(options, json)));
      assertEquals(before, lookups.get(), "the key store was not consulted");
    }

    @Test
    @DisplayName("crossOrigin=false without topOrigin is a normal same-origin sign-in")
    void crossOriginFalse() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = secondFactor();
      success(finish(options, browser.get(options, browser.clientData(options, ORIGIN, false, null))));
    }

    @Test
    @DisplayName("a key created for another RP ID is refused")
    void otherRpId() {
      CeremonyOptions options = startRegistration();
      String json = packedKey(MODEL).create(options,
          node -> ((tools.jackson.databind.node.ObjectNode) node.get("rp")).put("id", "other.example"));
      assertInstanceOf(CeremonyError.RpIdMismatch.class, failure(finishRegistration(options, json)));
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
      register(browser);
      CeremonyOptions options = secondFactor();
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
      register(browser);
      CeremonyOptions options = secondFactor();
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
      register(browser);
      CeremonyOptions options = secondFactor();
      CeremonyError error = failure(finish(options, browser.get(options)));
      assertEquals(new CeremonyError.UserPresenceMissing(), error);
      assertEquals("webauthn/up-missing", error.code());
    }

    @Test
    @DisplayName("a U2F key that reports no user presence is refused, also without a UV requirement")
    void userPresenceMissingOnU2f() {
      u2fRule(new AcceptedKeyClass.AnyAuthenticator());
      FIDOU2FAuthenticator u2f = new FIDOU2FAuthenticator();
      EmulatedBrowser browser = new EmulatedBrowser(ORIGIN, u2f);
      register(browser);

      u2f.setFlags(FIDOU2FAuthenticator.FLAG_OFF);
      CeremonyOptions options = secondFactor();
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
      register(browser);
      CeremonyOptions options = secondFactor();
      assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(finish(options, browser.getWithBrokenSignature(options))));
    }

    @Test
    @DisplayName("a counter that stops rising is refused as a cloned key, and the key is suspended")
    void counterRegression() {
      EmulatedBrowser browser = packedKey(MODEL);
      WebAuthnCredentialRecord key = register(browser);
      signIn(browser);
      assertTrue(stored(key).signCount() > 0);

      browser.authenticator().setCountUpEnabled(false);
      CeremonyOptions options = secondFactor();
      CeremonyError error = failure(finish(options, browser.get(options)));
      assertEquals(new CeremonyError.SignCountRegressed(key.credentialId()), error);
      assertEquals("webauthn/counter-regressed", error.code());
      assertEquals(KeyStatus.SUSPENDED_COUNTER_REGRESSION, stored(key).status());
      assertEquals(1, audit.stream().filter(SecurityKeySignCountRegressed.class::isInstance).count());
    }

    @Test
    @DisplayName("RF12: a key suspended for a counter regression cannot finish a ceremony, even with a rising counter")
    void suspendedKeyStaysOut() {
      EmulatedBrowser browser = packedKey(MODEL);
      WebAuthnCredentialRecord key = register(browser);
      signIn(browser);
      CeremonyOptions cloned = secondFactor();
      CeremonyOptions later = secondFactor();

      browser.authenticator().setCountUpEnabled(false);
      assertInstanceOf(CeremonyError.SignCountRegressed.class, failure(finish(cloned, browser.get(cloned))));
      browser.authenticator().setCountUpEnabled(true);

      // The response verifies (right challenge, right signature, higher counter): the spike's
      // public finish path accepted it, because it never looked at the key status.
      assertEquals(new CeremonyError.CredentialNotUsable(KeyStatus.SUSPENDED_COUNTER_REGRESSION),
          failure(finish(later, browser.get(later))));
      assertEquals(KeyStatus.SUSPENDED_COUNTER_REGRESSION, stored(key).status());
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(service.startAuthentication(
              new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION))),
          "a suspended key is no longer offered");
    }

    @Test
    @DisplayName("an older assertion replayed against a newer counter is refused")
    void counterGoingBack() {
      EmulatedBrowser browser = packedKey(MODEL);
      WebAuthnCredentialRecord key = register(browser);
      signIn(browser);
      // The server has seen a higher counter than the authenticator presents now.
      WebAuthnCredentialRecord current = stored(key);
      assertTrue(credentials.update(current,
          current.afterAssertion(current.signCount() + 10, false, clock.instant())).isSuccess());
      CeremonyOptions options = secondFactor();
      assertInstanceOf(CeremonyError.SignCountRegressed.class, failure(finish(options, browser.get(options))));
    }

    @Test
    @DisplayName("a key that always reports 0 does not count and is not a clone signal")
    void zeroCounter() {
      EmulatedBrowser browser = packedKey(MODEL);
      browser.authenticator().setCountUpEnabled(false);
      WebAuthnCredentialRecord key = register(browser);
      assertEquals(0, key.signCount());
      signIn(browser);
      signIn(browser);
      assertEquals(0, stored(key).signCount());
      assertEquals(KeyStatus.ACTIVE, stored(key).status());
    }
  }

  @Nested
  @DisplayName("which key may answer")
  class KeySelection {

    @Test
    @DisplayName("a key the store does not know is refused")
    void unknownKey() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = secondFactor();
      String json = browser.get(options);
      credentials.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID);
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("second factor: another account's key is refused even if it verifies")
    void keyOfAnotherAccount() {
      EmulatedBrowser aliceKey = packedKey(MODEL);
      register(aliceKey);

      EmulatedBrowser bobKey = packedKey(MODEL);
      CeremonyBinding bobSession = new CeremonyBinding("session-bob", ORIGIN, Optional.of("198.51.100.4"));
      CeremonyOptions bobRegistration = startRegistration(BOB, bobSession);
      success(service.finishRegistration(bobRegistration.id(), bobKey.create(bobRegistration), bobSession));

      // Alice's password was accepted; Bob's key answers (allowCredentials stripped by the client).
      CeremonyOptions options = secondFactor();
      String json = bobKey.get(options, node -> node.remove("allowCredentials"));
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("a failing key store fails the ceremony closed")
    void storeDown() {
      EmulatedBrowser browser = packedKey(MODEL);
      register(browser);
      CeremonyOptions options = secondFactor();
      String json = browser.get(options);
      lookupOverride = id -> {
        throw new IllegalStateException("store unreachable");
      };
      assertInstanceOf(CeremonyError.Unavailable.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("a stored key whose public key is no COSE key fails the ceremony closed, without an exception")
    void corruptedStoredKey() {
      EmulatedBrowser browser = packedKey(MODEL);
      WebAuthnCredentialRecord key = register(browser);
      CeremonyOptions options = secondFactor();
      WebAuthnCredentialRecord corrupted = copy(key, key.rpId(), key.userHandle(), new byte[] {(byte) 0xff, 0x01, 0x02});
      lookupOverride = id -> Optional.of(corrupted);
      assertInstanceOf(CeremonyError.Unavailable.class, failure(finish(options, browser.get(options))));
    }

    @Test
    @DisplayName("a stored key of another RP ID is not accepted")
    void keyOfOtherRelyingParty() {
      EmulatedBrowser browser = packedKey(MODEL);
      WebAuthnCredentialRecord key = register(browser);
      CeremonyOptions options = secondFactor();
      String json = browser.get(options);
      WebAuthnCredentialRecord foreign = copy(key, "other.example", key.userHandle(), key.cosePublicKey());
      lookupOverride = id -> Optional.of(foreign);
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(finish(options, json)));
    }

    @Test
    @DisplayName("passwordless: a key whose user handle differs from the stored owner is refused")
    void passwordlessOwnerMismatch() {
      passwordless = true;
      EmulatedBrowser browser = packedKey(MODEL);
      WebAuthnCredentialRecord key = register(browser);
      WebAuthnCredentialRecord reassigned = copy(key, key.rpId(), UserHandle.random(new SecureRandom()),
          key.cosePublicKey());
      CeremonyOptions options = startPasswordless(SESSION);
      String json = browser.get(options);
      lookupOverride = id -> Optional.of(reassigned);
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(finish(options, json)));
    }
  }

  @Nested
  @DisplayName("capacity of the pending ceremonies (6.5)")
  class Capacity {

    private CeremonyBinding binding(String key) {
      return CeremonyBinding.of(key, ORIGIN);
    }

    @Test
    @DisplayName("per binding and in total: overflow is refused, nothing evicted, expiry frees room")
    void limits() {
      service = service(WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN).capacity(3, 2).build());
      CeremonyOptions first = startPasswordless(binding("a"));
      clock.advance(Duration.ofSeconds(30));
      startPasswordless(binding("a"));
      CeremonyError perBinding = failure(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, binding("a"))));
      assertEquals(new CeremonyError.Throttled(Duration.ofSeconds(90)), perBinding,
          "retry when the oldest of the binding expires");

      startPasswordless(binding("b"));
      assertInstanceOf(CeremonyError.Throttled.class, failure(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, binding("c")))));
      assertEquals(2, ceremonyStore.pending(TenantId.DEFAULT, binding("a")), "nothing was evicted");
      assertEquals(1, ceremonyStore.pending(TenantId.DEFAULT, binding("b")));

      clock.advance(Duration.ofSeconds(91));
      startPasswordless(binding("c"));
      assertEquals(1, ceremonyStore.pending(TenantId.DEFAULT, binding("a")), "the first ceremony expired");
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(
          service.finishAuthentication(first.id(), "{}", binding("a"))));
    }

    @Test
    @DisplayName("an expired ceremony is refused as expired and holds no room any more")
    void expiredRefusedAndFreed() {
      CeremonyOptions stale = startPasswordless(binding("a"));
      startPasswordless(binding("b"));
      assertEquals(1, ceremonyStore.pending(TenantId.DEFAULT, binding("a")));
      clock.advance(Duration.ofMinutes(2));
      assertInstanceOf(CeremonyError.ChallengeExpired.class, failure(
          service.finishAuthentication(stale.id(), "{}", binding("a"))));
      assertEquals(0, ceremonyStore.pending(TenantId.DEFAULT, binding("a")));
      assertEquals(0, ceremonyStore.pending(TenantId.DEFAULT, binding("b")), "the other expired ceremony as well");
    }
  }
}
