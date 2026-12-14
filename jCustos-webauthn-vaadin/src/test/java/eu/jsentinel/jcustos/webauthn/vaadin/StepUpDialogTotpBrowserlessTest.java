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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.svenruppert.functional.result.Result;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpGenerator;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEligibility;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolment;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentRecord;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpProofMethods;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.totp.vaadin.TotpStepUpForm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00, TOTP concept A.1; Architecture 5.4): {@link StepUpDialog#withTotp} offers a TOTP
 * code next to the security key. Browserless with the real TOTP services of {@code jCustos-core}
 * (in-memory stores, AES-GCM with a test key, the store-backed step-up service over the session
 * assurance) and the real security-key ceremonies of {@link SecurityKeyFixture}. No mocks.
 */
@DisplayName("T4 - StepUpDialog with TOTP next to the security key")
class StepUpDialogTotpBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final StepUpRequirement SECOND_FACTOR =
      StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE);

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private final InMemoryTotpCredentialStore credentials = new InMemoryTotpCredentialStore();
  private final InMemorySingleUseTokenStore<TotpEnrolmentRecord> enrolments =
      new InMemorySingleUseTokenStore<>();
  private final AesGcmTotpSecretCipher cipher = cipher();
  private final TotpEligibility eligibility = TotpEligibility.always();
  private final StoreBackedStepUpService stepUps = new StoreBackedStepUpService(assurances,
      TotpProofMethods.including(AvailableProofMethods.accepted(), credentials, eligibility),
      AssuranceVocabulary.standard(), audit, Clock.systemUTC());
  private final SignInPathPolicies paths =
      SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).auditService(audit).build();
  private final TotpVerificationService totp = new TotpVerificationService(credentials, cipher,
      eligibility, stepUps, paths).withAudit(audit);
  private final SecurityKeyFixture keys = new SecurityKeyFixture();
  private final AtomicInteger satisfied = new AtomicInteger();
  private final AtomicInteger canceled = new AtomicInteger();

  private static AesGcmTotpSecretCipher cipher() {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    Arrays.fill(key, (byte) 0x3C);
    return AesGcmTotpSecretCipher.builder().activeKey("test-key", key).build();
  }

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(assurances);
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  /** Enrols alice outside the UI; returns the secret the app holds. */
  private byte[] enrolAlice() {
    SessionId setUp = SessionId.of(SessionRef.of("set-up-session"));
    stepUps.recordProof(setUp, TenantId.DEFAULT, ALICE,
        AuthenticationProof.password(Instant.now())).getOrThrow();
    TotpEnrolmentService enrolment = new TotpEnrolmentService(credentials, enrolments, cipher,
        eligibility, stepUps, paths, "jCustos Demo").withAudit(audit)
        .withOtherSecondFactors((tenant, subject) ->
            Result.success(Boolean.FALSE));
    TotpEnrolment started = enrolment.start(TenantId.DEFAULT, ALICE, setUp, "alice")
        .getOrThrow();
    byte[] secret = base32(new String(started.manualKey().asChars()));
    // confirm with the code of the previous step, so that the current one stays usable
    long previous = generator().stepAt(Instant.now()) - 1;
    enrolment.confirm(TenantId.DEFAULT, ALICE, LoginAttemptContext.now("alice", null, null),
        started.enrolmentToken(), SecretValue.ofString(generator().codeFor(secret, previous)))
        .getOrThrow();
    started.destroy();
    return secret;
  }

  private static TotpGenerator generator() {
    return new TotpGenerator(TotpParameters.DEFAULT);
  }

  private static byte[] base32(String text) {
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

  private void signInWithPassword() {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(
        Instant.now())).isSuccess());
  }

  private StepUpDialog openDialog(StepUpRequirement requirement) {
    return openDialog(requirement, totp);
  }

  private StepUpDialog openDialog(StepUpRequirement requirement,
                                  TotpVerificationService verification) {
    StepUpDialog dialog = new StepUpDialog(keys.ceremonies, stepUps, requirement, "test-route",
        satisfied::incrementAndGet, canceled::incrementAndGet).withTotp(verification);
    dialog.open();
    roundTrip();
    return dialog;
  }

  private static <T extends Component> Optional<T> find(Class<T> type, String id) {
    return descendants(UI.getCurrent())
        .filter(type::isInstance)
        .filter(component -> component.getId().filter(id::equals).isPresent())
        .map(type::cast)
        .findFirst();
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root),
        root.getChildren().flatMap(StepUpDialogTotpBrowserlessTest::descendants));
  }

  /** A code that no step around now accepts. */
  private static String wrongCode(byte[] secret) {
    Instant now = Instant.now();
    List<String> valid = Stream.of(-2, -1, 0, 1, 2)
        .map(offset -> generator().codeAt(secret,
            now.plus(TotpParameters.DEFAULT_PERIOD.multipliedBy(offset))))
        .toList();
    return Stream.of("000000", "111111", "222222", "333333", "444444", "555555")
        .filter(candidate -> !valid.contains(candidate))
        .findFirst()
        .orElseThrow();
  }

  private boolean sessionEnded() {
    return audit.all(SessionInvalidated.class).stream()
        .anyMatch(ended -> TotpStepUpForm.REASON_LOCKED_OUT.equals(ended.reason()));
  }

  private SessionId session() {
    return VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow();
  }

  @Test
  @DisplayName("a second-factor step-up offers the key and a TOTP code; the code satisfies it and closes the dialog")
  void codeNextToTheKey() {
    byte[] secret = enrolAlice();
    signInWithPassword();
    StepUpDialog dialog = openDialog(SECOND_FACTOR);

    assertTrue(dialog.totpForm().isPresent());
    assertTrue(find(Button.class, StepUpDialog.BTN_CONFIRM_ID).orElseThrow().isVisible(),
        "the key stays offered");
    assertEquals("Confirm this step with your security key.",
        find(Span.class, StepUpDialog.PROMPT_ID).orElseThrow().getText());
    assertEquals("Or enter a code from your authenticator app.",
        find(Span.class, StepUpDialog.OR_TOTP_ID).orElseThrow().getText());
    test(find(TextField.class, TotpStepUpForm.TF_CODE_ID).orElseThrow())
        .setValue(generator().codeAt(secret, Instant.now()));
    test(find(Button.class, TotpStepUpForm.BTN_CONFIRM_ID).orElseThrow()).click();

    assertEquals(1, satisfied.get());
    assertEquals(0, canceled.get());
    assertFalse(dialog.isOpened());
    StepUpCheck check = stepUps.check(session(), TenantId.DEFAULT, ALICE, SECOND_FACTOR);
    assertEquals(ProofMethod.TOTP,
        assertInstanceOf(StepUpCheck.Satisfied.class, check).proof().method());
  }

  @Test
  @DisplayName("a TOTP-only requirement: no key message, the code is the way")
  void totpOnly() {
    enrolAlice();
    signInWithPassword();
    StepUpDialog dialog = openDialog(new StepUpRequirement(Duration.ofMinutes(5),
        EnumSet.of(ProofMethod.TOTP), false, "TOTP required"));

    assertTrue(dialog.totpForm().isPresent());
    assertFalse(find(Button.class, StepUpDialog.BTN_CONFIRM_ID).orElseThrow().isVisible());
    assertFalse(find(Span.class, StepUpDialog.MESSAGE_ID).orElseThrow().isVisible(),
        "no 'cannot be confirmed with a security key'");
    assertEquals("Confirm this step with a code from your authenticator app.",
        find(Span.class, StepUpDialog.PROMPT_ID).orElseThrow().getText(),
        "the prompt asks for the code, not for a key");

    UI.getCurrent().setLocale(Locale.GERMAN);
    assertEquals("Bestätigen Sie diesen Schritt mit einem Code aus Ihrer Authenticator-App.",
        find(Span.class, StepUpDialog.PROMPT_ID).orElseThrow().getText());
  }

  @Test
  @DisplayName("the TOTP failure that locks the path ends the session; the dialog closes and reports onCancelled once")
  void totpLockoutEndsTheSession() {
    LoginAttemptConfiguration perAccount = new LoginAttemptConfiguration(2,
        Duration.ofMinutes(15), Duration.ofMinutes(15), Duration.ofHours(1));
    LoginAttemptLimits limits = new LoginAttemptLimits(perAccount, Optional.empty(),
        LoginAttemptLimits.UNBOUNDED_CREDENTIAL_CHECKS, Duration.ZERO,
        LoginAttemptLimits.DEFAULT_GATE_RETRY_AFTER);
    TotpVerificationService strict = new TotpVerificationService(credentials, cipher,
        eligibility, stepUps, SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
        .path(SignInPath.TOTP, new InMemoryLoginAttemptPolicy(limits, Clock.systemUTC(), audit))
        .build()).withAudit(audit);
    byte[] secret = enrolAlice();
    signInWithPassword();
    StepUpDialog dialog = openDialog(SECOND_FACTOR, strict);
    TotpStepUpForm form = dialog.totpForm().orElseThrow();
    TextField code = find(TextField.class, TotpStepUpForm.TF_CODE_ID).orElseThrow();

    test(code).setValue(wrongCode(secret));
    test(find(Button.class, TotpStepUpForm.BTN_CONFIRM_ID).orElseThrow()).click();
    assertFalse(sessionEnded(), "below the limit the session stays");
    assertTrue(dialog.isOpened());
    assertEquals(0, canceled.get());
    // the confirming call ends the Vaadin session; it runs without the tester's round trip,
    // which would need the session afterwards
    test(code).setValue(wrongCode(secret));
    form.confirm();

    assertTrue(sessionEnded(), "Architecture 5.4 step 5: the limit reached ends the session");
    assertEquals(0, satisfied.get(), "a lockout never reports onSatisfied");
    assertEquals(1, canceled.get());
    assertFalse(dialog.isOpened());
    form.confirm();
    dialog.cancel();
    assertEquals(1, canceled.get(), "reported once");
  }

  @Test
  @DisplayName("a security-key requirement, a phishing-resistant level or an account without TOTP: the dialog is unchanged")
  void notOffered() {
    signInWithPassword();
    assertTrue(openDialog(SECOND_FACTOR).totpForm().isEmpty(), "alice has no app yet");

    enrolAlice();
    assertTrue(openDialog(StepUpRequirement.securityKey(Duration.ofMinutes(5))).totpForm()
        .isEmpty());
    assertTrue(openDialog(SECOND_FACTOR.withMinimumLevel(AssuranceLevel.PHISHING_RESISTANT))
        .totpForm().isEmpty());
  }

  @Test
  @DisplayName("withTotp is called once")
  void once() {
    enrolAlice();
    signInWithPassword();
    StepUpDialog dialog = openDialog(SECOND_FACTOR);

    assertThrows(IllegalStateException.class, () -> dialog.withTotp(totp));
    assertThrows(NullPointerException.class,
        () -> new StepUpDialog(keys.ceremonies, stepUps, SECOND_FACTOR, "r", () -> { },
            () -> { }).withTotp(null));
  }
}
