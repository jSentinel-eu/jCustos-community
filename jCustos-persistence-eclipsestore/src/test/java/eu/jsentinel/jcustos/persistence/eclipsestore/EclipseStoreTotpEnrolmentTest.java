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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpGenerator;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.service.OtherSecondFactors;
import eu.jsentinel.jcustos.authentication.totp.service.TotpActivation;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEligibility;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolment;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentRecord;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A TOTP enrolment over Eclipse Store across a real restart (T3 of 00.86.00): the pending
 * enrolment ({@link TotpEnrolmentRecord} in the single-use table of {@code totp-enrolment}) and the
 * activated credential survive closing and opening the storage, and the sealed secret opens
 * again afterwards. Real storage, real cipher, real services; no mocks.
 */
@DisplayName("T3 - TOTP enrolment over Eclipse Store across a restart")
class EclipseStoreTotpEnrolmentTest {

  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final Instant T0 = Instant.parse("2026-11-10T10:00:00Z");
  private static final SessionId SESSION = SessionId.of(SessionRef.of("session-of-alice"));

  @TempDir
  Path directory;

  private EclipseStoreJCustosStorage storage;
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private final AesGcmTotpSecretCipher cipher = cipher();

  @AfterEach
  void close() {
    if (storage != null) {
      storage.close();
    }
  }

  private static AesGcmTotpSecretCipher cipher() {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    Arrays.fill(key, (byte) 0x5a);
    return AesGcmTotpSecretCipher.builder().activeKey("totp-k1", key).build();
  }

  private StoreBackedStepUpService stepUp(Clock clock) {
    return new StoreBackedStepUpService(assurances, AvailableProofMethods.accepted(),
        AssuranceVocabulary.standard(), NoopJCustosAuditService.INSTANCE, clock);
  }

  private SignInPathPolicies paths(Clock clock) {
    return SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy(
            LoginAttemptConfiguration.defaults(), clock, NoopJCustosAuditService.INSTANCE))
        .clock(clock)
        .auditService(NoopJCustosAuditService.INSTANCE)
        .build();
  }

  private TotpEnrolmentService enrolment(Clock clock) {
    return new TotpEnrolmentService(storage.totpCredentialStore(),
        storage.singleUseTokenStore(TotpEnrolmentRecord.class), cipher, TotpEligibility.always(),
        stepUp(clock), paths(clock), "jCustos").withClock(clock)
        .withAudit(NoopJCustosAuditService.INSTANCE)
        // this test application has neither security keys nor recovery codes
        .withOtherSecondFactors(OtherSecondFactors.none());
  }

  private static LoginAttemptContext attempt() {
    return new LoginAttemptContext("alice", "198.51.100.7", "sid-1", T0);
  }

  @Test
  @DisplayName("start, restart, confirm, restart, sign in")
  void enrolmentSurvivesRestarts() {
    Clock start = Clock.fixed(T0, ZoneOffset.UTC);
    storage = EclipseStoreJCustosStorage.openAt(directory);
    assertTrue(stepUp(start).recordProof(SESSION, TENANT, ALICE,
        AuthenticationProof.password(T0)).isSuccess());
    TotpEnrolment started = enrolment(start).start(TENANT, ALICE, SESSION, "alice")
        .getOrThrow();
    byte[] secret = base32Decode(new String(started.manualKey().asChars()));
    TotpGenerator app = new TotpGenerator(TotpParameters.DEFAULT);

    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(directory);
    List<TotpEnrolmentRecord> pending = storage.singleUseTokenStore(TotpEnrolmentRecord.class)
        .openFor(new TokenOwner(TENANT, "alice"), TokenPurpose.TOTP_ENROLMENT, T0);
    assertEquals(1, pending.size(), "the pending enrolment survives the restart");
    assertEquals("totp-k1", pending.getFirst().sealed().keyId());

    Clock confirm = Clock.fixed(T0.plusSeconds(40), ZoneOffset.UTC);
    TotpActivation activation = enrolment(confirm).confirm(TENANT, ALICE, attempt(),
        started.enrolmentToken(), SecretValue.ofString(app.codeAt(secret,
            confirm.instant()))).getOrThrow();
    assertEquals(SingleUseState.CONSUMED, storage.singleUseTokenStore(TotpEnrolmentRecord.class)
        .find(TokenPurpose.TOTP_ENROLMENT, pending.getFirst().lookupKey()).orElseThrow()
        .state());

    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(directory);
    TotpCredentialRecord stored = storage.totpCredentialStore().find(TENANT, ALICE)
        .orElseThrow();
    assertEquals(activation.credentialId(), stored.credentialId());
    assertFalse(stored.toString().contains(new String(started.manualKey().asChars())));

    Clock later = Clock.fixed(T0.plusSeconds(90), ZoneOffset.UTC);
    TotpVerificationService verification = new TotpVerificationService(
        storage.totpCredentialStore(), cipher, TotpEligibility.always(), stepUp(later),
        paths(later)).withClock(later).withAudit(NoopJCustosAuditService.INSTANCE);
    assertTrue(verification.verifySecondFactor(TENANT, ALICE, attempt(),
        SecretValue.ofString(app.codeAt(secret, later.instant()))).isSuccess());
    started.destroy();
  }

  private static byte[] base32Decode(String text) {
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    byte[] out = new byte[text.length() * 5 / 8];
    int buffer = 0;
    int bits = 0;
    int next = 0;
    for (char c : text.toCharArray()) {
      buffer = (buffer << 5) | alphabet.indexOf(c);
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out[next++] = (byte) (buffer >>> bits);
      }
    }
    return out;
  }
}
