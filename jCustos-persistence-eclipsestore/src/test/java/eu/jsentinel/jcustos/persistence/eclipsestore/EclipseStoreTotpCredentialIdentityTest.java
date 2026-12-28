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
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpGenerator;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.service.OtherSecondFactors;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEligibility;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolment;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentRecord;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.TotpAccountKey;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC056 (CWE-345) over the shipped Eclipse-Store wiring: someone who can write the storage but
 * holds no cipher key copies the stored value of mallory unchanged into the slot of a victim. The
 * value opens with its own associated data, so before the fix {@code find(victim)} returned
 * mallory's record and the codes of mallory's app signed the victim in. Now the store refuses the
 * value as {@value TotpCredentialStore#IDENTITY_MISMATCH_CODE}, and the check ends unavailable.
 * Real storage across a restart, real cipher, real services; no mocks.
 */
@DisplayName("SC056 - Eclipse Store refuses a TOTP value stored under another account")
class EclipseStoreTotpCredentialIdentityTest {

  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId MALLORY = SubjectId.of("mallory");
  private static final SubjectId VICTIM = SubjectId.of("victim");
  private static final Instant T0 = Instant.parse("2026-11-10T10:00:00Z");

  @TempDir
  Path directory;

  private EclipseStoreJCustosStorage storage;
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private final AesGcmTotpSecretCipher cipher = cipher();
  private final TotpGenerator generator = new TotpGenerator(TotpParameters.DEFAULT);

  private PrintStream originalErr;
  private ByteArrayOutputStream stderr;

  @BeforeEach
  void captureStderr() {
    originalErr = System.err;
    stderr = new ByteArrayOutputStream();
    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
  }

  @AfterEach
  void close() {
    System.setErr(originalErr);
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

  private static SessionId session(SubjectId subject) {
    return SessionId.of(SessionRef.of("session-of-" + subject.value()));
  }

  private static LoginAttemptContext attempt(SubjectId subject) {
    return new LoginAttemptContext(subject.value(), "198.51.100.7", "sid-" + subject.value(), T0);
  }

  /** Enrols the subject through the real services; returns the secret its app holds. */
  private byte[] enrol(SubjectId subject) {
    Clock start = Clock.fixed(T0, ZoneOffset.UTC);
    assertTrue(stepUp(start).recordProof(session(subject), TENANT, subject,
        AuthenticationProof.password(T0)).isSuccess());
    TotpEnrolmentService enrolment = new TotpEnrolmentService(storage.totpCredentialStore(),
        storage.singleUseTokenStore(TotpEnrolmentRecord.class), cipher, TotpEligibility.always(),
        stepUp(start), paths(start), "jCustos").withClock(start)
        .withAudit(NoopJCustosAuditService.INSTANCE)
        .withOtherSecondFactors(OtherSecondFactors.none());
    TotpEnrolment started = enrolment.start(TENANT, subject, session(subject), subject.value())
        .getOrThrow();
    byte[] secret = base32Decode(new String(started.manualKey().asChars()));
    enrolment.confirm(TENANT, subject, attempt(subject), started.enrolmentToken(),
        SecretValue.ofString(generator.codeAt(secret, T0))).getOrThrow();
    started.destroy();
    return secret;
  }

  private TotpVerificationService verification(Clock clock) {
    return new TotpVerificationService(storage.totpCredentialStore(), cipher,
        TotpEligibility.always(), stepUp(clock), paths(clock)).withClock(clock)
        .withAudit(NoopJCustosAuditService.INSTANCE);
  }

  /** Copies mallory's stored value unchanged into the victim's slot, then restarts. */
  private void plantMalloryUnderVictimAndRestart() {
    storage.update(() -> {
      StoredTable<TotpAccountKey, StoredTotpCredential> table = storage.tables().totpCredentials;
      table.put(new TotpAccountKey(TENANT.value(), VICTIM.value()),
          table.get(new TotpAccountKey(TENANT.value(), MALLORY.value())));
    });
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(directory);
  }

  @Test
  @DisplayName("find, the check and the compare-and-set refuse mallory's value in the victim's slot")
  void swappedValueIsRefused() {
    storage = EclipseStoreJCustosStorage.openAt(directory);
    byte[] mallorysApp = enrol(MALLORY);
    byte[] victimsApp = enrol(VICTIM);
    plantMalloryUnderVictimAndRestart();
    TotpCredentialStore store = storage.totpCredentialStore();
    TotpCredentialRecord mallory = store.find(TENANT, MALLORY).orElseThrow();

    IllegalStateException refused =
        assertThrows(IllegalStateException.class, () -> store.find(TENANT, VICTIM));
    assertTrue(refused.getMessage().contains(TotpCredentialStore.IDENTITY_MISMATCH_CODE));
    assertFalse(refused.getMessage().contains(MALLORY.value()), "no account in the message");

    Clock later = Clock.fixed(T0.plusSeconds(60), ZoneOffset.UTC);
    assertInstanceOf(TotpVerificationError.Unavailable.class,
        verification(later).verifySecondFactor(TENANT, VICTIM, attempt(VICTIM),
                SecretValue.ofString(generator.codeAt(mallorysApp, later.instant())))
            .fold(ok -> null, error -> error),
        "the codes of mallory's app are not the victim's second factor");
    assertInstanceOf(TotpVerificationError.Unavailable.class,
        verification(later).verifySecondFactor(TENANT, VICTIM, attempt(VICTIM),
                SecretValue.ofString(generator.codeAt(victimsApp, later.instant())))
            .fold(ok -> null, error -> error),
        "the damaged slot is not silently used for the victim either");

    // a compare-and-set aimed at the victim's slot with mallory's record must not land there
    TotpCredentialRecord relabelled = new TotpCredentialRecord(TENANT, VICTIM,
        mallory.credentialId(), mallory.algorithm(), mallory.digits(), mallory.period(),
        mallory.sealed(), mallory.lastAcceptedStep(), mallory.createdAt(), mallory.lastUsedAt(),
        mallory.version());
    assertThrows(IllegalStateException.class,
        () -> store.advanceLastStep(relabelled, mallory.lastAcceptedStep() + 1, later.instant()));
    assertThrows(IllegalStateException.class, () -> store.find(TENANT, VICTIM),
        "the victim's slot is unchanged and still refused");
    assertEquals(mallory, store.find(TENANT, MALLORY).orElseThrow(),
        "mallory's own slot is untouched");
    assertTrue(verification(later).verifySecondFactor(TENANT, MALLORY, attempt(MALLORY),
            SecretValue.ofString(generator.codeAt(mallorysApp, later.instant()))).isSuccess(),
        "mallory's own slot keeps working");

    String log = stderr.toString(StandardCharsets.UTF_8);
    assertTrue(log.contains(TotpCredentialStore.IDENTITY_MISMATCH_CODE), "the damage is logged");
    log.lines().filter(line -> line.contains(TotpCredentialStore.IDENTITY_MISMATCH_CODE))
        .forEach(line -> {
          assertFalse(line.contains(MALLORY.value()), "no account in the line: " + line);
          assertFalse(line.contains(VICTIM.value()), "no account in the line: " + line);
          assertFalse(line.contains(mallory.credentialId().value()), "no enrolment: " + line);
        });

    assertTrue(store.remove(TENANT, VICTIM), "an operator can clear the damaged slot");
    assertTrue(store.find(TENANT, VICTIM).isEmpty());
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
