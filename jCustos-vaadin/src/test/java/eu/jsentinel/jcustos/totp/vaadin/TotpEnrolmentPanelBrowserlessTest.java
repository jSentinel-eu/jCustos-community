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
package eu.jsentinel.jcustos.totp.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Svg;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.function.SerializableFunction;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.TotpEnrolmentRejected;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.BoundSubject;
import eu.jsentinel.jcustos.authentication.totp.service.TotpActivation;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00, TOTP concept A.4, A.6; decision TOTP-2 a): the {@link TotpEnrolmentPanel} on the
 * account page. The holder scans the QR code - the test reads the SVG back and decodes it with
 * {@link QrTestDecoder} - and the app computes the code with the real generator. Browserless over
 * a real route and the real services of {@link TotpTestKit}. No mocks.
 */
@DisplayName("T4 - TotpEnrolmentPanel")
class TotpEnrolmentPanelBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");

  private TotpTestKit kit;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    kit = new TotpTestKit();
    JCustosServiceResolver.setJCustosAuditService(kit.audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(kit.assurances);
    EnrolmentTestView.service = kit.enrolment;
    EnrolmentTestView.freshProofRequests.clear();
    EnrolmentTestView.activations.clear();
    EnrolmentTestView.panels.clear();
    EnrolmentTestView.accountNames = EnrolmentTestView.E_MAIL;
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private TotpEnrolmentPanel open() {
    UI.getCurrent().navigate(EnrolmentTestView.class);
    return $view(TotpEnrolmentPanel.class).single();
  }

  private SessionId session() {
    return VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow();
  }

  private void freshPassword() {
    kit.prove(session(), ALICE, AuthenticationProof.password(kit.clock.instant()));
  }

  private void click(String id) {
    test($view(Button.class).id(id)).click();
  }

  private String text(String id) {
    return $view(Span.class).id(id).getText();
  }

  private boolean visible(String id) {
    return !$view(Component.class).withId(id).all().isEmpty();
  }

  /** The app scans the QR code on the page. */
  private TotpTestKit.App scan() {
    String svg = $view(Svg.class).id(TotpEnrolmentPanel.QR_ID).getElement()
        .getProperty("innerHTML");
    String uri = QrTestDecoder.decode(
        QrTestDecoder.matrixOfSvg(svg, TotpEnrolmentPanel.QR_BORDER)).text();
    return TotpTestKit.App.fromOtpauth(uri);
  }

  /** The QR code's markup, found in the component tree whether it is visible or not. */
  private String qrContent() {
    Component qr = find(EnrolmentTestView.panels.getLast(), TotpEnrolmentPanel.QR_ID);
    return qr.getElement().getProperty("innerHTML", "");
  }

  private static Component find(Component root, String id) {
    if (root.getId().filter(id::equals).isPresent()) {
      return root;
    }
    return root.getChildren().map(child -> find(child, id)).filter(java.util.Objects::nonNull)
        .findFirst().orElse(null);
  }

  private void enter(String code) {
    test($view(TextField.class).id(TotpEnrolmentPanel.TF_CODE_ID)).setValue(code);
    click(TotpEnrolmentPanel.BTN_CONFIRM_ID);
  }

  @Test
  @DisplayName("set-up: the QR code decodes to the otpauth URI of the manual key; the first code activates the app")
  void enrolment() {
    open();
    freshPassword();
    assertEquals("No authenticator app is set up.", text(TotpEnrolmentPanel.STATUS_ID));
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));

    click(TotpEnrolmentPanel.BTN_START_ID);

    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID));
    String svg = $view(Svg.class).id(TotpEnrolmentPanel.QR_ID).getElement()
        .getProperty("innerHTML");
    String uri = QrTestDecoder.decode(
        QrTestDecoder.matrixOfSvg(svg, TotpEnrolmentPanel.QR_BORDER)).text();
    assertTrue(uri.startsWith("otpauth://totp/jCustos%20Demo:alice%40example.com?secret="), uri);
    assertTrue(uri.contains("&issuer=jCustos%20Demo&algorithm=SHA1&digits=6&period=30"), uri);
    String manual = text(TotpEnrolmentPanel.MANUAL_KEY_ID);
    assertTrue(manual.matches("Key: [A-Z2-7]{4}( [A-Z2-7]{1,4})+"), manual);
    String secret = uri.substring(uri.indexOf("secret=") + 7, uri.indexOf('&'));
    assertEquals(secret, manual.substring("Key: ".length()).replace(" ", ""),
        "QR code and manual key carry the same secret");
    String expires = text(TotpEnrolmentPanel.EXPIRES_ID);
    assertTrue(expires.startsWith("Complete the set-up by 10:10"), expires);
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isEmpty(), "not active yet");
    String openSetUp = openSetUpText(EnrolmentTestView.panels.getLast());
    assertTrue(openSetUp.contains("manualKey=***"), openSetUp);
    assertFalse(openSetUp.contains(secret),
        "JS-SEC-127: toString of the open set-up masks the key");
    assertFalse(openSetUp.contains(secret.substring(0, 4) + " " + secret.substring(4, 8)),
        "nor in groups of four");

    TotpTestKit.App app = scan();
    // the app shows the code with a blank in the middle
    String code = app.code(kit.clock.instant());
    enter(code.substring(0, 3) + " " + code.substring(3));

    assertEquals("The authenticator app is set up.", text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isPresent());
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID), "QR code and key are gone");
    assertEquals("", qrContent(), "the secret is taken off the page");
    assertEquals("An authenticator app is set up (since Dec 14, 2026).",
        text(TotpEnrolmentPanel.STATUS_ID));
    assertEquals("Set up again", $view(Button.class).id(TotpEnrolmentPanel.BTN_START_ID)
        .getText());
    assertEquals(1, kit.audit.all(TotpEnrolled.class).size());
    assertEquals(1, EnrolmentTestView.activations.size());

    // exactly the confirming code cannot sign in afterwards
    assertTrue(kit.verification.verifySecondFactor(TenantId.DEFAULT, ALICE,
            TotpUi.attempt(ALICE, null),
            SecretValue.ofString(code))
        .isFailure(), "the confirming code is used up");
  }

  @Test
  @DisplayName("a wrong code keeps the set-up open; the right code then activates")
  void wrongCodeKeepsSetUpOpen() {
    open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    TotpTestKit.App app = scan();

    enter(kit.wrongCode(app));

    assertEquals("The code was not accepted. Check the time on your device and try again.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID));
    assertEquals("", $view(TextField.class).id(TotpEnrolmentPanel.TF_CODE_ID).getValue());
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isEmpty());
    assertEquals(TotpEnrolmentRejected.Reason.CODE_INVALID,
        kit.audit.single(TotpEnrolmentRejected.class).reason());

    enter(app.code(kit.clock.instant()));

    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isPresent());
  }

  @Test
  @DisplayName("without a fresh proof nothing starts: the panel says so, calls the hook and retries after the proof")
  void freshProofFirst() {
    TotpEnrolmentPanel panel = open();

    click(TotpEnrolmentPanel.BTN_START_ID);

    assertEquals("Confirm your sign-in first, then try again.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
    assertEquals(List.of(TotpEnrolmentService.DEFAULT_FIRST_ENROLMENT_PROOF),
        EnrolmentTestView.freshProofRequests);

    freshPassword();
    panel.retryPending();

    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID), "the start is repeated");
  }

  @Test
  @DisplayName("set up again: a password no longer suffices; a fresh TOTP code does, and the new app replaces the old one")
  void setUpAgainNeedsSecondFactor() {
    TotpTestKit.App old = kit.enrolOutsideTheUi(ALICE);
    TotpEnrolmentPanel panel = open();
    freshPassword();

    click(TotpEnrolmentPanel.BTN_START_ID);

    assertEquals(List.of(TotpEnrolmentService.DEFAULT_SECOND_FACTOR_PROOF),
        EnrolmentTestView.freshProofRequests);
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));

    kit.prove(session(), ALICE, AuthenticationProof.totp(kit.clock.instant()));
    panel.retryPending();
    TotpTestKit.App replacement = scan();
    kit.nextStep();
    enter(replacement.code(kit.clock.instant()));

    assertEquals("The authenticator app is set up.", text(TotpEnrolmentPanel.MESSAGE_ID));
    kit.nextStep();
    assertTrue(kit.verification.verifySecondFactor(TenantId.DEFAULT, ALICE,
        TotpUi.attempt(ALICE, null), SecretValue.ofString(old.code(kit.clock.instant())))
        .isFailure(), "the old app is replaced");
  }

  @Test
  @DisplayName("remove: asks first, needs a second factor, refuses while the rule needs the app")
  void remove() {
    kit.enrolOutsideTheUi(ALICE);
    open();
    assertTrue(visible(TotpEnrolmentPanel.BTN_REMOVE_ID));

    click(TotpEnrolmentPanel.BTN_REMOVE_ID);
    assertTrue(visible(TotpEnrolmentPanel.REMOVE_QUESTION_ID));
    click(TotpEnrolmentPanel.BTN_KEEP_ID);
    assertFalse(visible(TotpEnrolmentPanel.REMOVE_QUESTION_ID));

    click(TotpEnrolmentPanel.BTN_REMOVE_ID);
    click(TotpEnrolmentPanel.BTN_CONFIRM_REMOVE_ID);
    assertEquals("Confirm your sign-in first, then try again.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isPresent());

    kit.prove(session(), ALICE, AuthenticationProof.totp(kit.clock.instant()));
    kit.required.add(ALICE);
    click(TotpEnrolmentPanel.BTN_REMOVE_ID);
    click(TotpEnrolmentPanel.BTN_CONFIRM_REMOVE_ID);
    assertEquals("The authenticator app cannot be removed: your account needs a second factor.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isPresent());

    kit.required.remove(ALICE);
    click(TotpEnrolmentPanel.BTN_REMOVE_ID);
    click(TotpEnrolmentPanel.BTN_CONFIRM_REMOVE_ID);

    assertEquals("The authenticator app was removed.", text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isEmpty());
    assertEquals("No authenticator app is set up.", text(TotpEnrolmentPanel.STATUS_ID));
    assertFalse(visible(TotpEnrolmentPanel.BTN_REMOVE_ID));
    assertEquals(1, kit.audit.all(TotpReset.class).size());
  }

  @Test
  @DisplayName("TOTP concept A.4: the account name is mandatory; one the otpauth label cannot carry starts nothing")
  void accountName() {
    assertThrows(NullPointerException.class, () -> new TotpEnrolmentPanel(kit.enrolment, null));
    List<SerializableFunction<BoundSubject, String>> invalidNames = List.of(
        bound -> "urn:example:" + bound.subject().value(), bound -> " ", bound -> null,
        bound -> "alice\n", bound -> {
          throw new IllegalStateException("directory down");
        });
    for (SerializableFunction<BoundSubject, String> invalid : invalidNames) {
      EnrolmentTestView.accountNames = invalid;
      open();
      freshPassword();

      click(TotpEnrolmentPanel.BTN_START_ID);

      assertEquals(
          "The authenticator app cannot be changed at the moment. Please try again later.",
          text(TotpEnrolmentPanel.MESSAGE_ID));
      assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
      assertEquals("", qrContent());
    }
    assertTrue(kit.audit.all(TotpEnrolled.class).isEmpty());
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isEmpty());
  }

  /** The {@code toString} of the panel's open set-up, as a debugger or a log line would print it. */
  private static String openSetUpText(TotpEnrolmentPanel panel) {
    try {
      java.lang.reflect.Field open = TotpEnrolmentPanel.class.getDeclaredField("open");
      open.setAccessible(true);
      return String.valueOf(open.get(panel));
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
  }

  @Test
  @DisplayName("an account with a hardware requirement cannot set up an app")
  void hardwareRequirement() {
    kit.hardware.add(ALICE);
    open();
    freshPassword();

    click(TotpEnrolmentPanel.BTN_START_ID);

    assertEquals("An authenticator app cannot be used for this account.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
  }

  @Test
  @DisplayName("an expired set-up is refused; cancel and detach take the QR code off the page")
  void expiryAndCancel() {
    open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    TotpTestKit.App app = scan();
    kit.clock.advance(TotpEnrolmentService.DEFAULT_ENROLMENT_VALIDITY.plus(Duration.ofSeconds(1)));

    enter(app.code(kit.clock.instant()));

    assertEquals("The set-up has expired. Please start again.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isEmpty());

    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID));
    click(TotpEnrolmentPanel.BTN_CANCEL_ID);
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
    assertEquals("", qrContent());
    assertEquals("", ((Span) find(EnrolmentTestView.panels.getLast(),
        TotpEnrolmentPanel.MANUAL_KEY_ID)).getText());

    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    assertFalse(qrContent().isEmpty());
    UI.getCurrent().navigate(OtherTestView.class);
    assertFalse(EnrolmentTestView.panels.getLast().isAttached());
    assertEquals("", qrContent(), "detaching takes the QR code off the page");
  }

  @Test
  @DisplayName("a set-up started for alice is not confirmed once the session belongs to bob")
  void setUpBoundToTheAccount() {
    open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    TotpTestKit.App app = scan();
    SubjectStores.subjectStore().setCurrentSubject("bob", String.class);

    enter(app.code(kit.clock.instant()));

    assertEquals("Please sign in first.", text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isEmpty());
    assertTrue(kit.credentials.find(TenantId.DEFAULT, SubjectId.of("bob")).isEmpty());
  }

  @Test
  @DisplayName("German from translations_de.properties; the open panel follows UI.setLocale")
  void germanTranslation() {
    UI.getCurrent().setLocale(Locale.GERMAN);
    open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);

    assertEquals("Authenticator-App", $view(H3.class).id(TotpEnrolmentPanel.TITLE_ID).getText());
    assertEquals("Es ist keine Authenticator-App eingerichtet.",
        text(TotpEnrolmentPanel.STATUS_ID));
    assertTrue($view(Paragraph.class).id(TotpEnrolmentPanel.INSTRUCTIONS_ID).getText()
        .startsWith("Scannen Sie den QR-Code"));
    assertEquals("Aktivieren", $view(Button.class).id(TotpEnrolmentPanel.BTN_CONFIRM_ID)
        .getText());

    UI.getCurrent().setLocale(Locale.ENGLISH);

    assertEquals("Authenticator app", $view(H3.class).id(TotpEnrolmentPanel.TITLE_ID).getText());
    assertEquals("Activate", $view(Button.class).id(TotpEnrolmentPanel.BTN_CONFIRM_ID).getText());
  }

  @Test
  @DisplayName("the key contract is stable: jcustos.totp.enrolment.*")
  void keysAreStable() {
    assertEquals("jcustos.totp.enrolment.title", TotpEnrolmentPanel.KEY_TITLE);
    assertEquals("jcustos.totp.enrolment.start", TotpEnrolmentPanel.KEY_START);
    assertEquals("jcustos.totp.enrolment.confirm", TotpEnrolmentPanel.KEY_CONFIRM);
    assertEquals("jcustos.totp.enrolment.code-rejected", TotpEnrolmentPanel.KEY_CODE_REJECTED);
  }

  /** The account page of the tests. */
  @Route("test/t4-totp-enrolment")
  public static class EnrolmentTestView extends Div {
    /** The account name of the tests: an e-mail address, as an application would give it. */
    static final SerializableFunction<BoundSubject, String> E_MAIL =
        bound -> bound.subject().value() + "@example.com";
    static TotpEnrolmentService service;
    static SerializableFunction<BoundSubject, String> accountNames = E_MAIL;
    static final List<StepUpRequirement> freshProofRequests = new ArrayList<>();
    static final List<TotpActivation> activations = new ArrayList<>();
    static final List<TotpEnrolmentPanel> panels = new ArrayList<>();

    public EnrolmentTestView() {
      TotpEnrolmentPanel panel = new TotpEnrolmentPanel(service, accountNames) {
        @Override
        protected void onFreshProofRequired(StepUpRequirement requirement) {
          freshProofRequests.add(requirement);
        }

        @Override
        protected void onActivated(TotpActivation activation) {
          activations.add(activation);
        }
      };
      panels.add(panel);
      add(panel);
    }
  }

  /** Another page, to leave the account page. */
  @Route("test/t4-other")
  public static class OtherTestView extends Div {
  }
}
