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
package eu.jsentinel.jcustos.authentication.totp.service;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.TotpEnrolmentRejected;
import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.audit.TotpVerified;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationContext;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ADMIN;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.BOB;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.CAROL;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ISSUER;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.OFFICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.EDITOR;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.TENANT;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.attempt;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.error;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.session;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Flow tests of the TOTP services (T3 of 00.86.00; TOTP concept A.1, A.4, A.5). The acceptance of
 * the work package:
 * <ul>
 *   <li>flows: enrolment with the first code, sign-in, step-up, removal and the administrative
 *       reset - {@link Enrolment}, {@link SignIn}, {@link StepUp}, {@link Removal},
 *       {@link AdministrativeReset};</li>
 *   <li>own failure limit on {@code SignInPath.TOTP}, independent of the password -
 *       {@link FailureLimit};</li>
 *   <li>a role with a hardware requirement is not offered TOTP - {@link HardwareRequirement};</li>
 *   <li>the password alone never adds TOTP next to another second factor -
 *       {@link DowngradeGuard}.</li>
 * </ul>
 * Everything runs over real implementations ({@link TotpFixture}); no mocks.
 */
@DisplayName("T3 - TOTP enrolment, sign-in, step-up and reset")
class TotpServicesFlowTest {

  private final TotpFixture f = new TotpFixture();
  private final TotpEnrolmentService enrolment = f.enrolment();
  private final TotpVerificationService verification = f.verification();

  private TotpEnrolment start(SubjectId subject) {
    return enrolment.start(TENANT, subject, session(subject), subject.value() + "@example.org")
        .getOrThrow();
  }

  /** Enrols the subject with a fresh password and the current code; returns the app. */
  private TotpFixture.App enrol(SubjectId subject) {
    f.freshPassword(subject);
    TotpEnrolment started = start(subject);
    TotpFixture.App app = new TotpFixture.App(started);
    enrolment.confirm(TENANT, subject, attempt(subject), started.enrolmentToken(),
        secret(app.codeAt(f.kit.clock.instant()))).getOrThrow();
    started.destroy();
    return app;
  }

  private Result<TotpVerification, TotpVerificationError> signIn(SubjectId subject, String code) {
    return verification.verifySecondFactor(TENANT, subject, attempt(subject), secret(code));
  }

  private TotpRejected.Reason lastRejection() {
    return f.events(TotpRejected.class).getLast().reason();
  }

  private TotpEnrolmentRejected.Reason lastEnrolmentRejection() {
    return f.events(TotpEnrolmentRejected.class).getLast().reason();
  }

  @Nested
  @DisplayName("enrolment")
  class Enrolment {

    @Test
    @DisplayName("a start needs a fresh proof; the password suffices for a first enrolment")
    void startNeedsFreshProof() {
      TotpEnrolmentError refused = error(enrolment.start(TENANT, ALICE, session(ALICE),
          "alice@example.org"));
      assertEquals(new TotpEnrolmentError.FreshProofRequired(
          TotpEnrolmentService.DEFAULT_FIRST_ENROLMENT_PROOF), refused);
      assertEquals(TotpEnrolmentRejected.Reason.FRESH_PROOF_MISSING, lastEnrolmentRejection());

      f.freshPassword(ALICE);
      assertTrue(enrolment.start(TENANT, ALICE, session(ALICE), "alice@example.org")
          .isSuccess());
    }

    @Test
    @DisplayName("the start hands out the otpauth URI, the manual key and a pending enrolment")
    void startHandsOutUriAndKey() {
      f.freshPassword(ALICE);
      TotpEnrolment started = start(ALICE);
      String uri = new String(started.otpauthUri().asChars());
      String key = new String(started.manualKey().asChars());

      assertEquals(32, key.length(), "160 bits in Base32 without padding");
      assertTrue(key.matches("[A-Z2-7]+"));
      assertEquals("otpauth://totp/jCustos%20Demo:alice%40example.org?secret=" + key
          + "&issuer=jCustos%20Demo&algorithm=SHA1&digits=6&period=30", uri);
      assertFalse(started.toString().contains(key), "the key never shows in toString");
      assertEquals(f.kit.clock.instant().plus(TotpEnrolmentService.DEFAULT_ENROLMENT_VALIDITY),
          started.expiresAt());
      // pending only: nothing is active, the pending record holds the secret sealed
      assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
      List<TotpEnrolmentRecord> pending = f.enrolments.openFor(
          TotpServiceSupport.ownerOf(TENANT, ALICE), TokenPurpose.TOTP_ENROLMENT,
          f.kit.clock.instant());
      assertEquals(1, pending.size());
      assertEquals("totp-k1", pending.getFirst().sealed().keyId());
      assertFalse(new String(pending.getFirst().sealed().ciphertext(),
          java.nio.charset.StandardCharsets.ISO_8859_1).contains(key));

      started.destroy();
      assertTrue(started.otpauthUri().isDestroyed() && started.manualKey().isDestroyed()
          && started.enrolmentToken().isDestroyed());
    }

    @Test
    @DisplayName("the first code activates the credential and cannot sign in afterwards")
    void confirmationActivates() {
      f.freshPassword(ALICE);
      TotpEnrolment started = start(ALICE);
      TotpFixture.App app = new TotpFixture.App(started);
      String code = app.codeAt(f.kit.clock.instant());

      TotpActivation activation = enrolment.confirm(TENANT, ALICE, attempt(ALICE),
          started.enrolmentToken(), secret(code)).getOrThrow();

      assertFalse(activation.replacedExisting());
      TotpCredentialRecord stored = f.credentials.find(TENANT, ALICE).orElseThrow();
      assertEquals(activation.credentialId(), stored.credentialId());
      assertEquals(app.stepAt(f.kit.clock.instant()), stored.lastAcceptedStep());
      TotpEnrolled enrolled = f.events(TotpEnrolled.class).getLast();
      assertEquals("alice", enrolled.subjectId());
      assertFalse(enrolled.replacedExisting());
      // the confirming code is used: it does not sign in
      assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, code)));
      assertEquals(TotpRejected.Reason.REPLAY, lastRejection());
      // the enrolment token is consumed
      assertInstanceOf(TotpEnrolmentError.EnrolmentInvalid.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), started.enrolmentToken(), secret(code))));
      assertEquals(TotpEnrolmentRejected.Reason.ENROLMENT_ALREADY_USED,
          lastEnrolmentRejection());
    }

    @Test
    @DisplayName("a wrong code keeps the enrolment pending; the right one still activates")
    void wrongCodeKeepsPending() {
      f.freshPassword(ALICE);
      TotpEnrolment started = start(ALICE);
      TotpFixture.App app = new TotpFixture.App(started);
      String right = app.codeAt(f.kit.clock.instant());
      String wrong = right.equals("000000") ? "111111" : "000000";

      assertInstanceOf(TotpEnrolmentError.CodeRejected.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), started.enrolmentToken(), secret(wrong))));
      assertEquals(TotpEnrolmentRejected.Reason.CODE_INVALID, lastEnrolmentRejection());
      assertInstanceOf(TotpEnrolmentError.CodeRejected.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), started.enrolmentToken(), secret("12a456"))));
      assertEquals(TotpEnrolmentRejected.Reason.MALFORMED, lastEnrolmentRejection());
      assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());

      assertTrue(enrolment.confirm(TENANT, ALICE, attempt(ALICE), started.enrolmentToken(),
          secret(right.substring(0, 3) + " " + right.substring(3))).isSuccess(),
          "blanks typed for readability are ignored");
    }

    @Test
    @DisplayName("an expired enrolment cannot be confirmed")
    void expiredEnrolment() {
      f.freshPassword(ALICE);
      TotpEnrolment started = start(ALICE);
      TotpFixture.App app = new TotpFixture.App(started);
      f.advance(TotpEnrolmentService.DEFAULT_ENROLMENT_VALIDITY);

      assertInstanceOf(TotpEnrolmentError.EnrolmentInvalid.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), started.enrolmentToken(),
          secret(app.codeAt(f.kit.clock.instant())))));
      assertEquals(TotpEnrolmentRejected.Reason.ENROLMENT_EXPIRED, lastEnrolmentRejection());
      assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
    }

    @Test
    @DisplayName("a new start retires the pending enrolment of the earlier one")
    void newStartRetiresEarlier() {
      f.freshPassword(ALICE);
      TotpEnrolment first = start(ALICE);
      TotpEnrolment second = start(ALICE);
      String firstCode = new TotpFixture.App(first).codeAt(f.kit.clock.instant());

      assertInstanceOf(TotpEnrolmentError.EnrolmentInvalid.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), first.enrolmentToken(), secret(firstCode))));
      assertTrue(enrolment.confirm(TENANT, ALICE, attempt(ALICE), second.enrolmentToken(),
          secret(new TotpFixture.App(second).codeAt(f.kit.clock.instant()))).isSuccess());
    }

    @Test
    @DisplayName("another account's enrolment token is unknown and stays pending for its owner")
    void foreignEnrolmentToken() {
      f.freshPassword(BOB);
      TotpEnrolment bobs = start(BOB);
      String code = new TotpFixture.App(bobs).codeAt(f.kit.clock.instant());

      assertInstanceOf(TotpEnrolmentError.EnrolmentInvalid.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), bobs.enrolmentToken(), secret(code))));
      assertEquals(TotpEnrolmentRejected.Reason.ENROLMENT_UNKNOWN, lastEnrolmentRejection());
      assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
      assertTrue(enrolment.confirm(TENANT, BOB, attempt(BOB), bobs.enrolmentToken(),
          secret(code)).isSuccess());
    }

    @Test
    @DisplayName("replacing an active credential needs a fresh second factor, not the password")
    void replacementNeedsSecondFactor() {
      TotpFixture.App old = enrol(ALICE);
      f.advance(Duration.ofMinutes(1));
      f.freshPassword(ALICE);

      assertEquals(new TotpEnrolmentError.FreshProofRequired(
              TotpEnrolmentService.DEFAULT_SECOND_FACTOR_PROOF),
          error(enrolment.start(TENANT, ALICE, session(ALICE), "alice@example.org")));

      f.freshTotpProof(ALICE);
      TotpEnrolment replacement = start(ALICE);
      TotpFixture.App app = new TotpFixture.App(replacement);
      TotpActivation activation = enrolment.confirm(TENANT, ALICE, attempt(ALICE),
          replacement.enrolmentToken(), secret(app.codeAt(f.kit.clock.instant()))).getOrThrow();

      assertTrue(activation.replacedExisting());
      assertTrue(f.events(TotpEnrolled.class).getLast().replacedExisting());
      f.nextStep();
      String oldCode = old.codeAt(f.kit.clock.instant());
      String newCode = app.codeAt(f.kit.clock.instant());
      if (!oldCode.equals(newCode)) {
        assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, oldCode)),
            "the replaced secret no longer signs in");
      }
      assertTrue(signIn(ALICE, newCode).isSuccess());
    }

    @Test
    @DisplayName("issuer and account name without a colon")
    void labelParts() {
      f.freshPassword(ALICE);
      assertThrows(IllegalArgumentException.class,
          () -> enrolment.start(TENANT, ALICE, session(ALICE), "alice:admin"));
      assertThrows(IllegalArgumentException.class,
          () -> enrolment.start(TENANT, ALICE, session(ALICE), " "));
      assertThrows(IllegalArgumentException.class,
          () -> new TotpEnrolmentService(f.credentials, f.enrolments, f.cipher, f.eligibility,
              f.stepUp, f.paths, "Acme:Corp"));
    }

    @Test
    @DisplayName("SHA-256 with eight digits is enrolled and verified with those parameters")
    void otherParameters() {
      TotpEnrolmentService sha256 = enrolment.withParameters(
          TotpParameters.DEFAULT.withAlgorithm(
              eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm.SHA256).withDigits(8));
      f.freshPassword(ALICE);
      TotpEnrolment started = sha256.start(TENANT, ALICE, session(ALICE), "alice").getOrThrow();
      assertTrue(new String(started.otpauthUri().asChars())
          .endsWith("&algorithm=SHA256&digits=8&period=30"));
      TotpFixture.App app = new TotpFixture.App(started);
      assertTrue(sha256.confirm(TENANT, ALICE, attempt(ALICE), started.enrolmentToken(),
          secret(app.codeAt(f.kit.clock.instant()))).isSuccess());
      f.nextStep();
      assertTrue(signIn(ALICE, app.codeAt(f.kit.clock.instant())).isSuccess());
    }

    @Test
    @DisplayName("the lifetime of a pending enrolment is bounded")
    void validityBounds() {
      assertThrows(IllegalArgumentException.class,
          () -> enrolment.withEnrolmentValidity(Duration.ZERO));
      assertThrows(IllegalArgumentException.class,
          () -> enrolment.withEnrolmentValidity(Duration.ofHours(2)));
      assertThrows(IllegalArgumentException.class,
          () -> enrolment.withSecondFactorProof(
              TotpEnrolmentService.DEFAULT_FIRST_ENROLMENT_PROOF),
          "the password alone never replaces a factor");
    }
  }

  @Nested
  @DisplayName("sign-in")
  class SignIn {

    @Test
    @DisplayName("a correct code proves TOTP; with the password the session is multi-factor")
    void correctCode() {
      TotpFixture.App app = enrol(ALICE);
      f.nextStep();
      Instant now = f.kit.clock.instant();

      TotpVerification verified = signIn(ALICE, app.codeAt(now)).getOrThrow();

      assertEquals(ProofMethod.TOTP, verified.proof().method());
      assertEquals(ProofUse.SECOND_FACTOR, verified.use());
      assertEquals(0, verified.drift());
      assertEquals(app.stepAt(now), f.credentials.find(TENANT, ALICE).orElseThrow()
          .lastAcceptedStep());
      assertEquals(ProofUse.SECOND_FACTOR, f.events(TotpVerified.class).getLast().use());
      AuthenticationContext context = AuthenticationContext.from(
          List.of(AuthenticationProof.password(now), verified.proof()),
          AssuranceVocabulary.standard()).getOrThrow();
      assertEquals(AssuranceLevel.MULTI_FACTOR, context.level());
      assertTrue(context.amr().contains("otp"));
    }

    @Test
    @DisplayName("the same code twice: the second is a replay")
    void sameCodeTwice() {
      TotpFixture.App app = enrol(ALICE);
      f.nextStep();
      String code = app.codeAt(f.kit.clock.instant());

      assertTrue(signIn(ALICE, code).isSuccess());
      assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, code)));
      assertEquals(TotpRejected.Reason.REPLAY, lastRejection());
    }

    @Test
    @DisplayName("an older code of the window after a newer one is a replay")
    void olderAfterNewer() {
      TotpFixture.App app = enrol(ALICE);
      f.advance(Duration.ofMinutes(2));
      long current = app.stepAt(f.kit.clock.instant());

      assertTrue(signIn(ALICE, app.codeFor(current)).isSuccess());
      String older = app.codeFor(current - 1);
      if (!older.equals(app.codeFor(current))) {
        assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, older)));
        assertEquals(TotpRejected.Reason.REPLAY, lastRejection());
      }
    }

    @Test
    @DisplayName("one step before or after is accepted, two steps are not")
    void window() {
      TotpFixture.App app = enrol(ALICE);
      f.advance(Duration.ofMinutes(5));
      long current = app.stepAt(f.kit.clock.instant());
      String twoBack = app.codeFor(current - 2);
      String twoAhead = app.codeFor(current + 2);

      if (!twoBack.equals(app.codeFor(current - 1)) && !twoBack.equals(app.codeFor(current))
          && !twoBack.equals(app.codeFor(current + 1))) {
        assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, twoBack)));
        assertEquals(TotpRejected.Reason.WRONG_CODE, lastRejection());
      }
      assertEquals(-1, signIn(ALICE, app.codeFor(current - 1)).getOrThrow().drift());
      if (!twoAhead.equals(app.codeFor(current + 1))) {
        assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, twoAhead)));
      }
      assertEquals(1, signIn(ALICE, app.codeFor(current + 1)).getOrThrow().drift());
    }

    @Test
    @DisplayName("of concurrent checks of the same code exactly one succeeds")
    void concurrentSameCode() throws Exception {
      TotpFixture.App app = enrol(ALICE);
      f.nextStep();
      String code = app.codeAt(f.kit.clock.instant());
      int threads = 8;
      CountDownLatch ready = new CountDownLatch(threads);
      CountDownLatch go = new CountDownLatch(1);
      ExecutorService pool = Executors.newFixedThreadPool(threads);
      try {
        List<Future<Result<TotpVerification, TotpVerificationError>>> results = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
          results.add(pool.submit(() -> {
            ready.countDown();
            go.await();
            return signIn(ALICE, code);
          }));
        }
        assertTrue(ready.await(10, TimeUnit.SECONDS));
        go.countDown();
        int successes = 0;
        for (Future<Result<TotpVerification, TotpVerificationError>> result : results) {
          Result<TotpVerification, TotpVerificationError> outcome =
              result.get(30, TimeUnit.SECONDS);
          if (outcome.isSuccess()) {
            successes++;
          } else {
            assertFalse(error(outcome) instanceof TotpVerificationError.Unavailable,
                "a lost race is a replay, not an outage");
          }
        }
        assertEquals(1, successes);
        assertEquals(1, f.events(TotpVerified.class).size());
      } finally {
        pool.shutdownNow();
      }
    }

    @Test
    @DisplayName("an account without a credential and a malformed code are rejected alike")
    void notEnrolledAndMalformed() {
      assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, "123456")));
      assertEquals(TotpRejected.Reason.NOT_ENROLLED, lastRejection());
      enrol(ALICE);
      assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, "12345")));
      assertEquals(TotpRejected.Reason.MALFORMED, lastRejection());
      assertFalse(verification.offers(TENANT, BOB), "no credential, no offer");
      assertTrue(verification.offers(TENANT, ALICE));
    }

    @Test
    @DisplayName("a secret sealed with a retired key is sealed again with the active key")
    void resealAfterRotation() {
      TotpFixture.App app = enrol(ALICE);
      byte[] oldKey = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
      Arrays.fill(oldKey, (byte) 0x11);
      byte[] newKey = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
      Arrays.fill(newKey, (byte) 0x22);
      AesGcmTotpSecretCipher rotated = AesGcmTotpSecretCipher.builder()
          .activeKey("totp-k2", newKey).retiredKey("totp-k1", oldKey).build();
      TotpVerificationService afterRotation = new TotpVerificationService(f.credentials, rotated,
          f.eligibility, f.stepUp, f.paths).withClock(f.kit.clock).withAudit(f.kit.audit);
      f.nextStep();

      assertTrue(afterRotation.verifySecondFactor(TENANT, ALICE, attempt(ALICE),
          secret(app.codeAt(f.kit.clock.instant()))).isSuccess());
      assertEquals("totp-k2", f.credentials.find(TENANT, ALICE).orElseThrow().sealed().keyId());
      f.nextStep();
      assertTrue(afterRotation.verifySecondFactor(TENANT, ALICE, attempt(ALICE),
          secret(app.codeAt(f.kit.clock.instant()))).isSuccess());
    }

    @Test
    @DisplayName("a cipher without the key fails closed and counts nothing")
    void cipherWithoutKey() {
      TotpFixture.App app = enrol(ALICE);
      TotpVerificationService wrongKey = new TotpVerificationService(f.credentials,
          TotpFixture.cipher("totp-k9", (byte) 0x33), f.eligibility, f.stepUp, f.paths)
          .withClock(f.kit.clock).withAudit(f.kit.audit);
      f.nextStep();
      for (int i = 0; i < 7; i++) {
        assertInstanceOf(TotpVerificationError.Unavailable.class,
            error(wrongKey.verifySecondFactor(TENANT, ALICE, attempt(ALICE),
                secret(app.codeAt(f.kit.clock.instant())))));
      }
      assertTrue(signIn(ALICE, app.codeAt(f.kit.clock.instant())).isSuccess(),
          "an outage is not a failed attempt");
    }

    @Test
    @DisplayName("the window is 0 or 1 step, never more")
    void windowBounds() {
      assertThrows(IllegalArgumentException.class, () -> verification.withWindow(2));
      assertThrows(IllegalArgumentException.class, () -> verification.withWindow(-1));
      assertEquals(0, verification.withWindow(0).window());
    }
  }

  @Nested
  @DisplayName("own failure limit")
  class FailureLimit {

    @Test
    @DisplayName("five failures lock the TOTP path, even for the right code, not the password")
    void totpFailuresLockTotpOnly() {
      TotpFixture.App app = enrol(ALICE);
      f.nextStep();
      String right = app.codeAt(f.kit.clock.instant());
      String wrong = right.equals("000000") ? "111111" : "000000";
      for (int i = 0; i < 5; i++) {
        assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, wrong)));
      }

      assertInstanceOf(TotpVerificationError.Throttled.class, error(signIn(ALICE, right)));
      assertEquals(TotpRejected.Reason.LOCKED, lastRejection());
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          f.paths.policy(SignInPath.PASSWORD).beforeAttempt(attempt(ALICE)),
          "failed TOTP codes do not lock the password");
      assertFalse(f.paths.policy(SignInPath.SECURITY_KEY).beforeAttempt(attempt(ALICE))
          instanceof LoginAttemptDecision.LockedOut, "nor the security key");

      f.advance(Duration.ofMinutes(16));
      assertTrue(signIn(ALICE, app.codeAt(f.kit.clock.instant())).isSuccess(),
          "the lockout ends");
    }

    @Test
    @DisplayName("the lockout query tells the locked TOTP path apart and counts nothing itself")
    void lockoutQuery() {
      TotpFixture.App app = enrol(ALICE);
      f.nextStep();
      String right = app.codeAt(f.kit.clock.instant());
      String wrong = right.equals("000000") ? "111111" : "000000";
      assertEquals(Optional.empty(), verification.lockout(attempt(ALICE)).getOrThrow());
      for (int i = 0; i < 4; i++) {
        assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, wrong)));
        assertEquals(Optional.empty(), verification.lockout(attempt(ALICE)).getOrThrow(),
            "open after " + (i + 1) + " failures");
      }

      assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, wrong)));

      Optional<Duration> remaining = verification.lockout(attempt(ALICE)).getOrThrow();
      assertTrue(remaining.isPresent(), "the fifth failure locks the path");
      assertTrue(remaining.get().compareTo(Duration.ofMinutes(15)) <= 0);
      assertEquals(Optional.empty(), verification.lockout(attempt(BOB)).getOrThrow(),
          "another account stays open");
      f.advance(Duration.ofMinutes(16));
      assertEquals(Optional.empty(), verification.lockout(attempt(ALICE)).getOrThrow());
      assertTrue(signIn(ALICE, app.codeAt(f.kit.clock.instant())).isSuccess(),
          "the queries reserved nothing");
      assertThrows(NullPointerException.class, () -> verification.lockout(null));
    }

    @Test
    @DisplayName("replays count as failures")
    void replaysCount() {
      TotpFixture.App app = enrol(ALICE);
      f.nextStep();
      String code = app.codeAt(f.kit.clock.instant());
      assertTrue(signIn(ALICE, code).isSuccess());
      for (int i = 0; i < 5; i++) {
        assertInstanceOf(TotpVerificationError.Rejected.class, error(signIn(ALICE, code)));
      }
      f.nextStep();
      assertInstanceOf(TotpVerificationError.Throttled.class,
          error(signIn(ALICE, app.codeAt(f.kit.clock.instant()))));
    }

    @Test
    @DisplayName("a locked password path does not lock TOTP")
    void passwordLockDoesNotLockTotp() {
      TotpFixture.App app = enrol(ALICE);
      for (int i = 0; i < 6; i++) {
        f.paths.policy(SignInPath.PASSWORD).beforeAttempt(attempt(ALICE));
        f.paths.policy(SignInPath.PASSWORD).recordFailure(attempt(ALICE));
      }
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          f.paths.policy(SignInPath.PASSWORD).beforeAttempt(attempt(ALICE)));
      f.nextStep();
      assertTrue(signIn(ALICE, app.codeAt(f.kit.clock.instant())).isSuccess());
    }

    @Test
    @DisplayName("the administrative lock refuses TOTP like every other path")
    void administrativeLockRefuses() {
      TotpFixture.App app = enrol(ALICE);
      f.kit.lifecycle().transition("alice", CredentialStatus.ACTIVE, CredentialStatus.LOCKED,
          "test");
      f.nextStep();
      assertInstanceOf(TotpVerificationError.Rejected.class,
          error(signIn(ALICE, app.codeAt(f.kit.clock.instant()))));
      assertEquals(TotpRejected.Reason.LOCKED, lastRejection());
    }

    @Test
    @DisplayName("wrong confirmation codes count on the TOTP path as well")
    void confirmationFailuresCount() {
      f.freshPassword(ALICE);
      TotpEnrolment started = start(ALICE);
      String right = new TotpFixture.App(started).codeAt(f.kit.clock.instant());
      String wrong = right.equals("000000") ? "111111" : "000000";
      for (int i = 0; i < 5; i++) {
        assertInstanceOf(TotpEnrolmentError.CodeRejected.class, error(enrolment.confirm(
            TENANT, ALICE, attempt(ALICE), started.enrolmentToken(), secret(wrong))));
      }
      assertInstanceOf(TotpEnrolmentError.Throttled.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), started.enrolmentToken(), secret(right))));
      assertEquals(TotpEnrolmentRejected.Reason.THROTTLED, lastEnrolmentRejection());
    }

    @Test
    @DisplayName("a rule that cannot be decided fails closed without counting")
    void undecidableRule() {
      TotpFixture.App app = enrol(ALICE);
      TotpVerificationService broken = new TotpVerificationService(f.credentials, f.cipher,
          (tenant, subject) -> {
            throw new IllegalStateException("role store down");
          }, f.stepUp, f.paths).withClock(f.kit.clock).withAudit(f.kit.audit);
      f.nextStep();
      for (int i = 0; i < 7; i++) {
        assertInstanceOf(TotpVerificationError.Unavailable.class,
            error(broken.verifySecondFactor(TENANT, ALICE, attempt(ALICE),
                secret(app.codeAt(f.kit.clock.instant())))));
      }
      assertTrue(signIn(ALICE, app.codeAt(f.kit.clock.instant())).isSuccess());
    }
  }

  @Nested
  @DisplayName("hardware requirement")
  class HardwareRequirement {

    @Test
    @DisplayName("a role with a hardware requirement is not offered TOTP and cannot enrol")
    void notOffered() {
      f.freshPassword(CAROL);
      assertFalse(verification.offers(TENANT, CAROL));
      assertInstanceOf(TotpEnrolmentError.NotAllowedForAccount.class,
          error(enrolment.start(TENANT, CAROL, session(CAROL), "carol")));
      assertEquals(TotpEnrolmentRejected.Reason.NOT_ALLOWED, lastEnrolmentRejection());
      assertFalse(f.eligibility.allows(TENANT, CAROL).getOrThrow());

      StepUpCheck check = f.stepUp.check(session(CAROL), TENANT, CAROL,
          StepUpRequirement.secondFactor(Duration.ofMinutes(5)));
      StepUpCheck.Required required = assertInstanceOf(StepUpCheck.Required.class, check);
      assertFalse(required.available().contains(ProofMethod.TOTP));
      assertTrue(required.available().contains(ProofMethod.SECURITY_KEY));
    }

    @Test
    @DisplayName("a credential enrolled before a hardware role was granted is no longer accepted")
    void grantedLater() {
      TotpFixture.App app = enrol(ALICE);
      assertTrue(verification.offers(TENANT, ALICE));
      f.roles.setRoles(new RoleAssignmentKey(TENANT, ALICE), Set.of(EDITOR, OFFICE));
      f.nextStep();

      assertFalse(verification.offers(TENANT, ALICE));
      assertInstanceOf(TotpVerificationError.Rejected.class,
          error(signIn(ALICE, app.codeAt(f.kit.clock.instant()))));
      assertEquals(TotpRejected.Reason.NOT_ALLOWED, lastRejection());
      StepUpCheck.Required required = assertInstanceOf(StepUpCheck.Required.class,
          f.stepUp.check(session(ALICE), TENANT, ALICE,
              StepUpRequirement.secondFactor(Duration.ofMinutes(5))));
      assertFalse(required.available().contains(ProofMethod.TOTP));
    }

    @Test
    @DisplayName("an optional role offers TOTP in the step-up once enrolled")
    void optionalRoleOffers() {
      f.freshPassword(ALICE);
      StepUpCheck.Required before = assertInstanceOf(StepUpCheck.Required.class,
          f.stepUp.check(session(ALICE), TENANT, ALICE,
              StepUpRequirement.secondFactor(Duration.ofMinutes(5))));
      assertFalse(before.available().contains(ProofMethod.TOTP), "not before the enrolment");
      enrol(ALICE);
      f.advance(Duration.ofMinutes(6));
      StepUpCheck.Required after = assertInstanceOf(StepUpCheck.Required.class,
          f.stepUp.check(session(ALICE), TENANT, ALICE,
              StepUpRequirement.secondFactor(Duration.ofMinutes(5))));
      assertTrue(after.available().contains(ProofMethod.TOTP));
    }
  }

  @Nested
  @DisplayName("step-up")
  class StepUp {

    private final StepUpRequirement secondFactor =
        StepUpRequirement.secondFactor(Duration.ofMinutes(5));

    @Test
    @DisplayName("a TOTP code meets a second-factor step-up and is recorded in the session")
    void meetsSecondFactor() {
      TotpFixture.App app = enrol(ALICE);
      f.advance(Duration.ofMinutes(6));
      assertInstanceOf(StepUpCheck.Required.class,
          f.stepUp.check(session(ALICE), TENANT, ALICE, secondFactor));

      TotpVerification verified = verification.stepUp(session(ALICE), TENANT, ALICE,
          attempt(ALICE), secret(app.codeAt(f.kit.clock.instant())), secondFactor, "/payments")
          .getOrThrow();

      assertEquals(ProofUse.STEP_UP, verified.use());
      assertInstanceOf(StepUpCheck.Satisfied.class,
          f.stepUp.check(session(ALICE), TENANT, ALICE, secondFactor));
      assertEquals(ProofUse.STEP_UP, f.events(TotpVerified.class).getLast().use());
      assertFalse(f.events(StepUpSatisfied.class).isEmpty());
    }

    @Test
    @DisplayName("a security-key or phishing-resistant step-up is not met with TOTP")
    void notAccepted() {
      TotpFixture.App app = enrol(ALICE);
      f.nextStep();
      String code = app.codeAt(f.kit.clock.instant());
      int rejectionsBefore = f.events(TotpRejected.class).size();
      for (StepUpRequirement requirement : List.of(
          StepUpRequirement.securityKey(Duration.ofMinutes(5)),
          secondFactor.withMinimumLevel(AssuranceLevel.PHISHING_RESISTANT))) {
        assertEquals(new TotpVerificationError.NotAccepted(requirement),
            error(verification.stepUp(session(ALICE), TENANT, ALICE, attempt(ALICE),
                secret(code), requirement, null)));
      }
      assertEquals(rejectionsBefore, f.events(TotpRejected.class).size(), "nothing checked");
      assertTrue(signIn(ALICE, code).isSuccess(), "the code was not consumed");
    }

    @Test
    @DisplayName("a multi-factor step-up needs a fresh password beside the TOTP code")
    void multiFactorLevel() {
      TotpFixture.App app = enrol(ALICE);
      StepUpRequirement multiFactor = secondFactor.withMinimumLevel(AssuranceLevel.MULTI_FACTOR);
      f.advance(Duration.ofMinutes(6));

      assertEquals(new TotpVerificationError.NotAccepted(multiFactor),
          error(verification.stepUp(session(ALICE), TENANT, ALICE, attempt(ALICE),
              secret(app.codeAt(f.kit.clock.instant())), multiFactor, null)));

      f.nextStep();
      f.freshPassword(ALICE);
      assertTrue(verification.stepUp(session(ALICE), TENANT, ALICE, attempt(ALICE),
          secret(app.codeAt(f.kit.clock.instant())), multiFactor, null).isSuccess());
    }
  }

  @Nested
  @DisplayName("no password-only enrolment next to another second factor")
  class DowngradeGuard {

    @Test
    @DisplayName("an account with a security key cannot add TOTP with a fresh password alone")
    void securityKeyHolderNeedsSecondFactor() {
      f.addSecurityKey(BOB, KeyStatus.ACTIVE);
      f.freshPassword(BOB);

      assertEquals(new TotpEnrolmentError.FreshProofRequired(
              TotpEnrolmentService.DEFAULT_SECOND_FACTOR_PROOF),
          error(enrolment.start(TENANT, BOB, session(BOB), "bob@example.org")));
      assertEquals(TotpEnrolmentRejected.Reason.FRESH_PROOF_MISSING, lastEnrolmentRejection());
      assertTrue(f.enrolments.openFor(TotpServiceSupport.ownerOf(TENANT, BOB),
          TokenPurpose.TOTP_ENROLMENT, f.kit.clock.instant()).isEmpty(), "nothing pending");

      f.prove(BOB, AuthenticationProof.deviceBoundKey(f.kit.clock.instant(), true));
      TotpEnrolment started = start(BOB);
      TotpFixture.App app = new TotpFixture.App(started);
      assertTrue(enrolment.confirm(TENANT, BOB, attempt(BOB), started.enrolmentToken(),
          secret(app.codeAt(f.kit.clock.instant()))).isSuccess(),
          "with the key proved, the enrolment proceeds");
    }

    @Test
    @DisplayName("an account with unused recovery codes needs a second factor as well")
    void recoveryCodeHolderNeedsSecondFactor() {
      f.prove(ALICE, AuthenticationProof.deviceBoundKey(f.kit.clock.instant(), true));
      assertTrue(f.recoveryCodes.regenerate(TENANT, ALICE, session(ALICE)).isSuccess());
      f.advance(Duration.ofMinutes(10)); // the key proof is no longer fresh
      f.freshPassword(ALICE);

      assertEquals(new TotpEnrolmentError.FreshProofRequired(
              TotpEnrolmentService.DEFAULT_SECOND_FACTOR_PROOF),
          error(enrolment.start(TENANT, ALICE, session(ALICE), "alice@example.org")));

      f.recoveryCodes.retireAll(TENANT, ALICE);
      assertTrue(enrolment.start(TENANT, ALICE, session(ALICE), "alice@example.org").isSuccess(),
          "without codes the account has no second factor; the password suffices");
    }

    @Test
    @DisplayName("a revoked security key is no second factor")
    void revokedKeyDoesNotCount() {
      f.addSecurityKey(BOB, KeyStatus.REVOKED);
      f.freshPassword(BOB);
      assertTrue(enrolment.start(TENANT, BOB, session(BOB), "bob@example.org").isSuccess());
    }

    @Test
    @DisplayName("out of the box every account is assumed to hold another second factor")
    void failsClosedByDefault() {
      TotpEnrolmentService unconfigured = new TotpEnrolmentService(f.credentials, f.enrolments,
          f.cipher, f.eligibility, f.stepUp, f.paths, ISSUER)
          .withClock(f.kit.clock).withAudit(f.kit.audit);
      f.freshPassword(ALICE);
      assertEquals(new TotpEnrolmentError.FreshProofRequired(
              TotpEnrolmentService.DEFAULT_SECOND_FACTOR_PROOF),
          error(unconfigured.start(TENANT, ALICE, session(ALICE), "alice@example.org")));

      assertTrue(unconfigured.withOtherSecondFactors(OtherSecondFactors.none())
          .start(TENANT, ALICE, session(ALICE), "alice@example.org").isSuccess(),
          "an application without keys and recovery codes declares none()");
    }

    @Test
    @DisplayName("an undecidable inventory refuses the start")
    void undecidableInventory() {
      f.freshPassword(ALICE);
      TotpEnrolmentService broken = enrolment.withOtherSecondFactors(
          (tenant, subject) -> Result.failure("store down"));
      assertInstanceOf(TotpEnrolmentError.Unavailable.class,
          error(broken.start(TENANT, ALICE, session(ALICE), "alice@example.org")));
      TotpEnrolmentService throwing = enrolment.withOtherSecondFactors((tenant, subject) -> {
        throw new IllegalStateException("store down");
      });
      assertInstanceOf(TotpEnrolmentError.Unavailable.class,
          error(throwing.start(TENANT, ALICE, session(ALICE), "alice@example.org")));
    }
  }

  @Nested
  @DisplayName("removal by the holder")
  class Removal {

    @Test
    @DisplayName("an optional account removes TOTP with a fresh second factor")
    void removesWithSecondFactor() {
      TotpFixture.App app = enrol(ALICE);
      f.advance(Duration.ofMinutes(1));
      assertEquals(new TotpEnrolmentError.FreshProofRequired(
              TotpEnrolmentService.DEFAULT_SECOND_FACTOR_PROOF),
          error(enrolment.remove(TENANT, ALICE, session(ALICE))), "the password is not enough");

      assertEquals(TotpEnrolmentRejected.Reason.FRESH_PROOF_MISSING, lastEnrolmentRejection(),
          "a removal refused for a missing proof is audited");

      List<String> changes = new CopyOnWriteArrayList<>();
      f.freshTotpProof(ALICE);
      assertTrue(enrolment.withChangeListener((username, cause, at) ->
          changes.add(username + "/" + cause)).remove(TENANT, ALICE, session(ALICE)).getOrThrow());

      assertEquals(List.of("alice/" + CredentialChangeListener.Cause.TOTP_RESET), changes,
          "a stolen phone's sessions are revoked by the listener");
      assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
      TotpReset reset = f.events(TotpReset.class).getLast();
      assertEquals("alice", reset.actor());
      assertEquals(TotpEnrolmentService.HOLDER_REMOVAL_REASON, reset.reason());
      f.nextStep();
      assertInstanceOf(TotpVerificationError.Rejected.class,
          error(signIn(ALICE, app.codeAt(f.kit.clock.instant()))));
      assertEquals(TotpRejected.Reason.NOT_ENROLLED, lastRejection());
      assertInstanceOf(TotpEnrolmentError.NotEnrolled.class,
          error(enrolment.remove(TENANT, ALICE, session(ALICE))));
    }

    @Test
    @DisplayName("an account whose rule demands a second factor keeps its only factor")
    void requiredAccountKeepsFactor() {
      enrol(BOB);
      f.freshTotpProof(BOB);
      assertInstanceOf(TotpEnrolmentError.RemovalRefused.class,
          error(enrolment.remove(TENANT, BOB, session(BOB))));
      assertTrue(f.credentials.find(TENANT, BOB).isPresent());
      assertEquals(TotpEnrolmentRejected.Reason.REMOVAL_REFUSED, lastEnrolmentRejection());
    }

    @Test
    @DisplayName("a replacement informs the change listener; a first enrolment does not")
    void replacementInformsListener() {
      List<String> changes = new CopyOnWriteArrayList<>();
      TotpEnrolmentService listening = enrolment.withChangeListener(
          (username, cause, at) -> changes.add(username + "/" + cause));
      f.freshPassword(ALICE);
      TotpEnrolment first = listening.start(TENANT, ALICE, session(ALICE), "alice@example.org")
          .getOrThrow();
      listening.confirm(TENANT, ALICE, attempt(ALICE), first.enrolmentToken(),
          secret(new TotpFixture.App(first).codeAt(f.kit.clock.instant()))).getOrThrow();
      assertTrue(changes.isEmpty());

      f.nextStep();
      f.freshTotpProof(ALICE);
      TotpEnrolment second = listening.start(TENANT, ALICE, session(ALICE), "alice@example.org")
          .getOrThrow();
      listening.confirm(TENANT, ALICE, attempt(ALICE), second.enrolmentToken(),
          secret(new TotpFixture.App(second).codeAt(f.kit.clock.instant()))).getOrThrow();
      assertEquals(List.of("alice/" + CredentialChangeListener.Cause.TOTP_RESET), changes);
    }
  }

  @Nested
  @DisplayName("administrative reset")
  class AdministrativeReset {

    private final List<String> changes = new CopyOnWriteArrayList<>();
    private final TotpAdministration administration = f.administration()
        .withChangeListener((username, cause, at) -> changes.add(username + "/" + cause));

    private TotpAdminAction action(SubjectId actor) {
      return new TotpAdminAction(TENANT, actor, "lost phone, ticket 4711", session(actor));
    }

    @Test
    @DisplayName("an administrator with a fresh second factor resets the credential")
    void resets() {
      TotpFixture.App app = enrol(ALICE);
      f.freshTotpProof(ALICE);
      TotpEnrolment pending = start(ALICE); // a pending replacement is retired as well
      String pendingKey = f.enrolments.openFor(TotpServiceSupport.ownerOf(TENANT, ALICE),
          TokenPurpose.TOTP_ENROLMENT, f.kit.clock.instant()).getFirst().lookupKey();
      assertTrue(f.credentials.find(TENANT, ALICE).isPresent());
      f.prove(ADMIN, AuthenticationProof.totp(f.kit.clock.instant()));

      TotpResetOutcome outcome = administration.reset(TENANT, ALICE, action(ADMIN)).getOrThrow();

      assertTrue(outcome.credentialRemoved());
      assertEquals(1, outcome.enrolmentsRetired());
      assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
      TotpReset reset = f.events(TotpReset.class).getLast();
      assertEquals("admin", reset.actor());
      assertEquals("lost phone, ticket 4711", reset.reason());
      assertEquals(List.of("alice/" + CredentialChangeListener.Cause.TOTP_RESET), changes);
      assertEquals(SingleUseState.RETIRED, f.enrolments.find(TokenPurpose.TOTP_ENROLMENT,
          pendingKey).orElseThrow().state());
      assertInstanceOf(TotpEnrolmentError.EnrolmentInvalid.class, error(enrolment.confirm(
          TENANT, ALICE, attempt(ALICE), pending.enrolmentToken(),
          secret(new TotpFixture.App(pending).codeAt(f.kit.clock.instant())))));
      f.nextStep();
      assertInstanceOf(TotpVerificationError.Rejected.class,
          error(signIn(ALICE, app.codeAt(f.kit.clock.instant()))));
    }

    @Test
    @DisplayName("an administrator never resets their own credential")
    void selfResetRefused() {
      enrol(ADMIN);
      f.freshTotpProof(ADMIN);
      assertInstanceOf(TotpAdministrationError.SelfResetRefused.class,
          error(administration.reset(TENANT, ADMIN, action(ADMIN))));
      assertTrue(f.credentials.find(TENANT, ADMIN).isPresent());
      assertTrue(changes.isEmpty());
      TotpEnrolmentRejected refused = f.events(TotpEnrolmentRejected.class).getLast();
      assertEquals(TotpEnrolmentRejected.Reason.RESET_SELF_REFUSED, refused.reason());
      assertEquals("admin", refused.subjectId());
    }

    @Test
    @DisplayName("without a fresh second factor of the administrator nothing changes")
    void needsFreshProof() {
      enrol(ALICE);
      f.freshPassword(ADMIN);
      assertEquals(new TotpAdministrationError.FreshProofRequired(
              administration.freshProofRequirement()),
          error(administration.reset(TENANT, ALICE, action(ADMIN))));
      assertTrue(f.credentials.find(TENANT, ALICE).isPresent());
      assertTrue(f.events(TotpReset.class).isEmpty());
      TotpEnrolmentRejected refused = f.events(TotpEnrolmentRejected.class).getLast();
      assertEquals(TotpEnrolmentRejected.Reason.RESET_FRESH_PROOF_MISSING, refused.reason());
      assertEquals("alice", refused.subjectId());
    }

    @Test
    @DisplayName("an account without TOTP is answered NotEnrolled, its sessions are revoked all "
        + "the same (SC009-D1)")
    void notEnrolled() {
      f.freshTotpProof(ADMIN);
      assertInstanceOf(TotpAdministrationError.NotEnrolled.class,
          error(administration.reset(TENANT, ALICE, action(ADMIN))));
      // the repeat of an incomplete reset completes the revocation, and is audited
      assertEquals(1, f.events(TotpReset.class).size());
      assertEquals(List.of("alice/" + CredentialChangeListener.Cause.TOTP_RESET), changes);
    }

    @Test
    @DisplayName("a reset needs a reason, and the summary never shows the secret")
    void reasonAndSummary() {
      assertThrows(IllegalArgumentException.class,
          () -> new TotpAdminAction(TENANT, ADMIN, " ", session(ADMIN)));
      enrol(ALICE);
      TotpCredentialSummary summary = administration.credentialOf(TENANT, ALICE).orElseThrow();
      assertEquals(6, summary.digits());
      assertNotEquals(-1, summary.toString().indexOf("SHA1"));
      assertTrue(administration.credentialOf(TENANT, BOB).isEmpty());
      assertEquals(ISSUER, enrolment.issuer());
      assertEquals(TotpAdministration.PERMISSION, "admin:second-factors");
    }
  }
}
