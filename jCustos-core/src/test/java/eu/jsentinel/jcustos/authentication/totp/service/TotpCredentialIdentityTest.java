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

import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.audit.TotpVerified;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.BOB;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.TENANT;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.attempt;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.error;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.session;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC056 (CWE-345, CWE-287): the check of an account binds the sealed secret to the account it
 * checks, not to the record the store returned. A store that answers {@code find(T, bob)} with
 * the whole record of alice - a value copied by someone who can write the storage but holds no
 * key, a wrong join or cache key - must not let the codes of alice's app pass as bob's second
 * factor. Before the fix the record opened with its own associated data and bob was signed in
 * with {@code {PASSWORD, TOTP}}.
 *
 * <p>Real services over the real in-memory store ({@link TotpFixture}); the swapped answer comes
 * from a JDK dynamic proxy that delegates every call to that store and changes only the answer of
 * {@code find} for bob. No mocks.</p>
 */
@DisplayName("SC056 - a TOTP record of another account does not open for the account checked")
class TotpCredentialIdentityTest {

  private final TotpFixture f = new TotpFixture();
  private final StepUpRequirement secondFactor =
      StepUpRequirement.secondFactor(Duration.ofMinutes(5));

  private PrintStream originalErr;
  private ByteArrayOutputStream stderr;

  @BeforeEach
  void captureStderr() {
    originalErr = System.err;
    stderr = new ByteArrayOutputStream();
    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
  }

  @AfterEach
  void restoreStderr() {
    System.setErr(originalErr);
  }

  /** Enrols the subject with a fresh password and the current code; returns the app. */
  private TotpFixture.App enrol(SubjectId subject) {
    TotpEnrolmentService enrolment = f.enrolment();
    f.freshPassword(subject);
    TotpEnrolment started = enrolment.start(TENANT, subject, session(subject),
        subject.value() + "@example.org").getOrThrow();
    TotpFixture.App app = new TotpFixture.App(started);
    enrolment.confirm(TENANT, subject, attempt(subject), started.enrolmentToken(),
        secret(app.codeAt(f.kit.clock.instant()))).getOrThrow();
    started.destroy();
    return app;
  }

  /**
   * The real store of the fixture, except that {@code find(tenant, bob)} answers with the record
   * of alice - what a slot of bob holding alice's copied value returns from a store that does
   * not compare key and value.
   */
  private TotpCredentialStore swapping() {
    TotpCredentialStore real = f.credentials;
    return (TotpCredentialStore) Proxy.newProxyInstance(
        TotpCredentialStore.class.getClassLoader(), new Class<?>[] {TotpCredentialStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("find") && args != null && args.length == 2
              && BOB.equals(args[1])) {
            return real.find((TenantId) args[0], ALICE);
          }
          if (method.getName().equals("toString") && args == null) {
            return "SwappingTotpCredentialStore";
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }

  private TotpVerificationService verificationOver(TotpCredentialStore store,
                                                   AesGcmTotpSecretCipher cipher) {
    return new TotpVerificationService(store, cipher, f.eligibility, f.stepUp, f.paths)
        .withClock(f.kit.clock).withAudit(f.kit.audit);
  }

  private TotpCredentialRecord storedAlice() {
    return f.credentials.find(TENANT, ALICE).orElseThrow();
  }

  private List<String> mismatchLines() {
    return stderr.toString(StandardCharsets.UTF_8).lines()
        .filter(line -> line.contains(TotpCredentialStore.IDENTITY_MISMATCH_CODE))
        .toList();
  }

  private void assertMismatchLoggedWithoutIds(TotpCredentialRecord alice) {
    List<String> lines = mismatchLines();
    assertFalse(lines.isEmpty(), "the mismatch is logged as "
        + TotpCredentialStore.IDENTITY_MISMATCH_CODE);
    for (String line : lines) {
      assertTrue(line.contains("WARN"), "logged as a warning: " + line);
      assertFalse(line.contains(ALICE.value()), "no account in the line: " + line);
      assertFalse(line.contains(BOB.value()), "no account in the line: " + line);
      assertFalse(line.contains(alice.credentialId().value()), "no enrolment id: " + line);
    }
  }

  @Test
  @DisplayName("sign-in: alice's record under bob's key is refused as unavailable, nothing is stored or counted")
  void signInWithForeignRecordIsRefused() {
    TotpFixture.App alicesApp = enrol(ALICE);
    TotpFixture.App bobsApp = enrol(BOB);
    f.nextStep();
    TotpCredentialRecord aliceBefore = storedAlice();
    int verifiedBefore = f.events(TotpVerified.class).size();
    int rejectedBefore = f.events(TotpRejected.class).size();
    TotpVerificationService swapped = verificationOver(swapping(), f.cipher);

    for (int i = 0; i < 7; i++) {
      assertInstanceOf(TotpVerificationError.Unavailable.class,
          error(swapped.verifySecondFactor(TENANT, BOB, attempt(BOB),
              secret(alicesApp.codeAt(f.kit.clock.instant())))),
          "the code of alice's app is not bob's second factor");
    }

    assertEquals(aliceBefore, storedAlice(), "alice's last accepted step is unchanged");
    assertEquals(verifiedBefore, f.events(TotpVerified.class).size(), "no TotpVerified");
    assertEquals(rejectedBefore, f.events(TotpRejected.class).size(),
        "damage of the store is not a failed attempt of bob");
    assertMismatchLoggedWithoutIds(aliceBefore);
    assertTrue(f.verification().verifySecondFactor(TENANT, BOB, attempt(BOB),
            secret(bobsApp.codeAt(f.kit.clock.instant()))).isSuccess(),
        "bob's counter was not raised: his own code still signs him in");
    assertTrue(f.verification().verifySecondFactor(TENANT, ALICE, attempt(ALICE),
            secret(alicesApp.codeAt(f.kit.clock.instant()))).isSuccess(),
        "alice's own check still works, her step was not consumed");
  }

  @Test
  @DisplayName("step-up: alice's record under bob's key does not satisfy bob's step-up")
  void stepUpWithForeignRecordIsRefused() {
    TotpFixture.App alicesApp = enrol(ALICE);
    enrol(BOB);
    f.advance(Duration.ofMinutes(6));
    assertInstanceOf(StepUpCheck.Required.class,
        f.stepUp.check(session(BOB), TENANT, BOB, secondFactor));
    TotpCredentialRecord aliceBefore = storedAlice();

    assertInstanceOf(TotpVerificationError.Unavailable.class,
        error(verificationOver(swapping(), f.cipher).stepUp(session(BOB), TENANT, BOB,
            attempt(BOB), secret(alicesApp.codeAt(f.kit.clock.instant())), secondFactor,
            "/payments")));

    assertInstanceOf(StepUpCheck.Required.class,
        f.stepUp.check(session(BOB), TENANT, BOB, secondFactor),
        "bob's session does not meet the requirement");
    assertEquals(aliceBefore, storedAlice());
    assertMismatchLoggedWithoutIds(aliceBefore);
  }

  @Test
  @DisplayName("reseal: a record of another account is not sealed again after a key rotation")
  void foreignRecordIsNotResealed() {
    TotpFixture.App alicesApp = enrol(ALICE);
    enrol(BOB);
    byte[] oldKey = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    Arrays.fill(oldKey, (byte) 0x11);
    byte[] newKey = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    Arrays.fill(newKey, (byte) 0x22);
    AesGcmTotpSecretCipher rotated = AesGcmTotpSecretCipher.builder()
        .activeKey("totp-k2", newKey).retiredKey("totp-k1", oldKey).build();
    f.nextStep();

    assertInstanceOf(TotpVerificationError.Unavailable.class,
        error(verificationOver(swapping(), rotated).verifySecondFactor(TENANT, BOB,
            attempt(BOB), secret(alicesApp.codeAt(f.kit.clock.instant())))));

    assertEquals("totp-k1", storedAlice().sealed().keyId(),
        "the swapped record keeps its seal; nothing confirms the damage");
    assertEquals(Optional.of(storedAlice()), f.credentials.find(TENANT, ALICE));
  }

  @Test
  @DisplayName("control: with the real store both accounts pass with their own apps only")
  void realStoreKeepsAccountsApart() {
    TotpFixture.App alicesApp = enrol(ALICE);
    TotpFixture.App bobsApp = enrol(BOB);
    f.nextStep();
    TotpVerificationService verification = f.verification();
    assertInstanceOf(TotpVerificationError.Rejected.class,
        error(verification.verifySecondFactor(TENANT, BOB, attempt(BOB),
            secret(alicesApp.codeAt(f.kit.clock.instant())))));
    assertTrue(verification.verifySecondFactor(TENANT, BOB, attempt(BOB),
        secret(bobsApp.codeAt(f.kit.clock.instant()))).isSuccess());
    assertTrue(mismatchLines().isEmpty(), "no mismatch with a correct store");
  }
}
