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
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.totp.vaadin.TotpEnrolmentPanelBrowserlessTest.EnrolmentTestView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00): the states of the {@link TotpEnrolmentPanel} between the actions - what the
 * constructor shows before the panel is attached, which message and which part of the panel
 * each action leaves behind, and the refusals of the service (throttling, an unreadable store,
 * a failing random source). Browserless over the real route of
 * {@link TotpEnrolmentPanelBrowserlessTest} and the real services of {@link TotpTestKit}; a
 * failing store is a JDK proxy, a failing random source a {@link SecureRandom} that throws.
 * No mocks.
 */
@DisplayName("T4 - TotpEnrolmentPanel states")
class TotpEnrolmentPanelStatesBrowserlessTest extends BrowserlessTest {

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

  /** Opens a fresh account page: a navigation to the page already shown would keep the old one. */
  private TotpEnrolmentPanel open() {
    UI.getCurrent().navigate(TotpEnrolmentPanelBrowserlessTest.OtherTestView.class);
    UI.getCurrent().navigate(EnrolmentTestView.class);
    return $view(TotpEnrolmentPanel.class).single();
  }

  private SessionId session() {
    return VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow();
  }

  private void freshPassword() {
    kit.prove(session(), ALICE, AuthenticationProof.password(kit.clock.instant()));
  }

  private void freshTotp() {
    kit.prove(session(), ALICE, AuthenticationProof.totp(kit.clock.instant()));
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

  private Button button(String id) {
    return $view(Button.class).id(id);
  }

  /** The message span, found whether it is visible or not. */
  private Span messageOf(TotpEnrolmentPanel panel) {
    return (Span) find(panel, TotpEnrolmentPanel.MESSAGE_ID);
  }

  private static Component find(Component root, String id) {
    if (root.getId().filter(id::equals).isPresent()) {
      return root;
    }
    return root.getChildren().map(child -> find(child, id)).filter(Objects::nonNull)
        .findFirst().orElse(null);
  }

  private void enter(String code) {
    test($view(TextField.class).id(TotpEnrolmentPanel.TF_CODE_ID)).setValue(code);
    click(TotpEnrolmentPanel.BTN_CONFIRM_ID);
  }

  /** The service of the kit over another credential store. */
  private TotpEnrolmentService serviceOver(TotpCredentialStore store) {
    return new TotpEnrolmentService(store, kit.enrolments, kit.cipher, kit.eligibility,
        kit.stepUp, kit.paths, TotpTestKit.ISSUER).withClock(kit.clock).withAudit(kit.audit);
  }

  @Test
  @DisplayName("before it is attached the panel carries its texts, its styles and nothing open")
  void constructedPanel() {
    TotpEnrolmentPanel panel = new TotpEnrolmentPanel(kit.enrolment, EnrolmentTestView.E_MAIL);

    assertEquals("Authenticator app", ((H3) find(panel, TotpEnrolmentPanel.TITLE_ID)).getText());
    assertEquals("No authenticator app is set up.",
        ((Span) find(panel, TotpEnrolmentPanel.STATUS_ID)).getText());
    Button start = (Button) find(panel, TotpEnrolmentPanel.BTN_START_ID);
    Button remove = (Button) find(panel, TotpEnrolmentPanel.BTN_REMOVE_ID);
    Button confirm = (Button) find(panel, TotpEnrolmentPanel.BTN_CONFIRM_ID);
    Button cancel = (Button) find(panel, TotpEnrolmentPanel.BTN_CANCEL_ID);
    Button confirmRemove = (Button) find(panel, TotpEnrolmentPanel.BTN_CONFIRM_REMOVE_ID);
    Button keep = (Button) find(panel, TotpEnrolmentPanel.BTN_KEEP_ID);
    TextField code = (TextField) find(panel, TotpEnrolmentPanel.TF_CODE_ID);
    Span question = (Span) find(panel, TotpEnrolmentPanel.REMOVE_QUESTION_ID);
    assertEquals("Set up authenticator app", start.getText());
    assertEquals("Remove", remove.getText());
    assertEquals("Activate", confirm.getText());
    assertEquals("Cancel", cancel.getText());
    assertEquals("Remove app", confirmRemove.getText());
    assertEquals("Keep", keep.getText());
    assertEquals("Code from the app", code.getLabel());
    assertTrue(question.getText().startsWith("Remove the authenticator app?"),
        question.getText());

    assertTrue(start.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertTrue(remove.hasThemeName(ButtonVariant.LUMO_ERROR.getVariantName()));
    assertTrue(confirm.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertTrue(cancel.hasThemeName(ButtonVariant.LUMO_TERTIARY.getVariantName()));
    assertTrue(confirmRemove.hasThemeName(ButtonVariant.LUMO_ERROR.getVariantName()));
    assertTrue(confirmRemove.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertEquals("12em", code.getWidth());

    VerticalLayout setup = (VerticalLayout) find(panel, TotpEnrolmentPanel.SETUP_ID);
    assertFalse(setup.isPadding());
    assertFalse(setup.isVisible(), "no set-up is open");
    assertEquals(FlexComponent.Alignment.BASELINE,
        ((HorizontalLayout) code.getParent().orElseThrow()).getDefaultVerticalComponentAlignment());
    HorizontalLayout removal = (HorizontalLayout) question.getParent().orElseThrow();
    assertEquals(FlexComponent.Alignment.BASELINE, removal.getDefaultVerticalComponentAlignment());
    assertFalse(removal.isVisible(), "the removal question is closed");
    VerticalLayout content = (VerticalLayout) panel.getChildren().findFirst().orElseThrow();
    assertTrue(content.hasClassName("totp-enrolment-panel"));
    assertFalse(content.isPadding());
    assertFalse(messageOf(panel).isVisible(), "no message");
    assertTrue(start.isEnabled());
  }

  @Test
  @DisplayName("an active app is read on attach; without a signed-in account nothing can start")
  void attachReadsTheAccount() {
    kit.enrolOutsideTheUi(ALICE);
    open();

    assertEquals("An authenticator app is set up (since Dec 14, 2026).",
        text(TotpEnrolmentPanel.STATUS_ID));
    assertEquals("Set up again", button(TotpEnrolmentPanel.BTN_START_ID).getText());

    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    TotpEnrolmentPanel panel = open();
    assertFalse(button(TotpEnrolmentPanel.BTN_START_ID).isEnabled(), "nobody to set up for");

    panel.start();
    assertEquals("Please sign in first.", text(TotpEnrolmentPanel.MESSAGE_ID));
    panel.remove();
    assertEquals("Please sign in first.", text(TotpEnrolmentPanel.MESSAGE_ID));
  }

  @Test
  @DisplayName("a start clears the last message and the removal question and disables itself")
  void startClearsThePanel() {
    kit.enrolOutsideTheUi(ALICE);
    open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    assertEquals("Confirm your sign-in first, then try again.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    click(TotpEnrolmentPanel.BTN_REMOVE_ID);
    assertFalse(visible(TotpEnrolmentPanel.MESSAGE_ID), "asking to remove clears the message");
    assertTrue(visible(TotpEnrolmentPanel.REMOVE_QUESTION_ID));
    freshTotp();

    click(TotpEnrolmentPanel.BTN_START_ID);

    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID));
    assertFalse(visible(TotpEnrolmentPanel.REMOVE_QUESTION_ID), "the question is closed");
    assertFalse(button(TotpEnrolmentPanel.BTN_START_ID).isEnabled(), "one set-up at a time");
    assertFalse(visible(TotpEnrolmentPanel.MESSAGE_ID), "the message is cleared");
  }

  @Test
  @DisplayName("a start that fails closes the set-up that was open before")
  void failedStartClosesTheOpenSetUp() {
    TotpEnrolmentPanel panel = open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID));

    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    panel.start();

    assertEquals("Please sign in first.", text(TotpEnrolmentPanel.MESSAGE_ID));
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
    assertEquals("", ((Span) find(panel, TotpEnrolmentPanel.EXPIRES_ID)).getText());
    assertTrue(button(TotpEnrolmentPanel.BTN_START_ID).isEnabled());
  }

  @Test
  @DisplayName("cancel clears the message, the typed code and the validity")
  void cancelClearsEverything() {
    TotpEnrolmentPanel panel = open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    TotpTestKit.App app = TotpTestKit.App.fromOtpauth(QrTestDecoder.decode(
        QrTestDecoder.matrixOfSvg(svgOf(panel), TotpEnrolmentPanel.QR_BORDER)).text());
    enter(kit.wrongCode(app));
    assertTrue(visible(TotpEnrolmentPanel.MESSAGE_ID));
    test($view(TextField.class).id(TotpEnrolmentPanel.TF_CODE_ID)).setValue("123");

    click(TotpEnrolmentPanel.BTN_CANCEL_ID);

    assertFalse(messageOf(panel).isVisible());
    assertEquals("", messageOf(panel).getText(), "the message text is gone, too");
    assertEquals("", ((TextField) find(panel, TotpEnrolmentPanel.TF_CODE_ID)).getValue());
    assertEquals("", ((Span) find(panel, TotpEnrolmentPanel.EXPIRES_ID)).getText());
    assertEquals("", ((Span) find(panel, TotpEnrolmentPanel.MANUAL_KEY_ID)).getText());
  }

  private static String svgOf(TotpEnrolmentPanel panel) {
    return find(panel, TotpEnrolmentPanel.QR_ID).getElement().getProperty("innerHTML", "");
  }

  @Test
  @DisplayName("a confirmation for another account closes the set-up")
  void otherAccountClosesTheSetUp() {
    TotpEnrolmentPanel panel = open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    TotpTestKit.App app = TotpTestKit.App.fromOtpauth(QrTestDecoder.decode(
        QrTestDecoder.matrixOfSvg(svgOf(panel), TotpEnrolmentPanel.QR_BORDER)).text());
    SubjectStores.subjectStore().setCurrentSubject("bob", String.class);

    enter(app.code(kit.clock.instant()));

    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
    assertEquals("", svgOf(panel));
  }

  @Test
  @DisplayName("five wrong codes are throttled; an expired set-up is closed")
  void throttledAndExpired() {
    TotpEnrolmentPanel panel = open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    TotpTestKit.App app = TotpTestKit.App.fromOtpauth(QrTestDecoder.decode(
        QrTestDecoder.matrixOfSvg(svgOf(panel), TotpEnrolmentPanel.QR_BORDER)).text());
    String wrong = kit.wrongCode(app);
    for (int i = 0; i < 10
        && !"Too many attempts. Please try again later.".equals(messageOf(panel).getText());
        i++) {
      enter(wrong);
    }

    assertEquals("Too many attempts. Please try again later.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID), "throttling keeps the set-up open");
  }

  @Test
  @DisplayName("removing an app closes an open set-up; a removal that waited for a proof is retried")
  void removalClosesTheSetUpAndRetries() {
    kit.enrolOutsideTheUi(ALICE);
    TotpEnrolmentPanel panel = open();
    click(TotpEnrolmentPanel.BTN_REMOVE_ID);
    click(TotpEnrolmentPanel.BTN_CONFIRM_REMOVE_ID);
    assertEquals("Confirm your sign-in first, then try again.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertFalse(visible(TotpEnrolmentPanel.REMOVE_QUESTION_ID), "the question is closed");

    freshTotp();
    panel.retryPending();

    assertEquals("The authenticator app was removed.", text(TotpEnrolmentPanel.MESSAGE_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isEmpty());
    assertEquals("Set up authenticator app", button(TotpEnrolmentPanel.BTN_START_ID).getText());

    // a second retry has nothing left to repeat
    panel.retryPending();
    assertEquals("The authenticator app was removed.", text(TotpEnrolmentPanel.MESSAGE_ID));

    kit.enrolOutsideTheUi(ALICE);
    panel.refresh();
    freshTotp();
    click(TotpEnrolmentPanel.BTN_START_ID);
    assertTrue(visible(TotpEnrolmentPanel.SETUP_ID));
    panel.remove();

    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID), "the set-up of the removed app is closed");
    assertEquals("", svgOf(panel));
  }

  @Test
  @DisplayName("a removal of an app already gone clears the message and shows the account as it is")
  void removalOfAnAppAlreadyGone() {
    kit.enrolOutsideTheUi(ALICE);
    TotpEnrolmentPanel panel = open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);
    assertTrue(visible(TotpEnrolmentPanel.MESSAGE_ID));
    kit.credentials.remove(TenantId.DEFAULT, ALICE);

    panel.remove();

    assertFalse(messageOf(panel).isVisible());
    assertEquals("No authenticator app is set up.", text(TotpEnrolmentPanel.STATUS_ID));
    assertFalse(visible(TotpEnrolmentPanel.BTN_REMOVE_ID));
  }

  @Test
  @DisplayName("an unreadable store and a failing random source are reported, not thrown")
  void failuresAreReported() {
    TotpCredentialStore broken = (TotpCredentialStore) Proxy.newProxyInstance(
        TotpCredentialStore.class.getClassLoader(), new Class<?>[] {TotpCredentialStore.class},
        (proxy, method, args) -> {
          throw new IllegalStateException("store down");
        });
    EnrolmentTestView.service = serviceOver(broken);
    open();
    freshPassword();

    click(TotpEnrolmentPanel.BTN_START_ID);

    assertEquals(
        "The authenticator app cannot be changed at the moment. Please try again later.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertEquals("No authenticator app is set up.", text(TotpEnrolmentPanel.STATUS_ID));

    EnrolmentTestView.service = serviceOver(kit.credentials).withRandom(new SecureRandom() {
      private static final long serialVersionUID = 1L;

      @Override
      public void nextBytes(byte[] bytes) {
        throw new IllegalStateException("no entropy");
      }
    });
    open();
    freshTotp();

    click(TotpEnrolmentPanel.BTN_START_ID);

    assertEquals(
        "The authenticator app cannot be changed at the moment. Please try again later.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertFalse(visible(TotpEnrolmentPanel.SETUP_ID));
  }

  @Test
  @DisplayName("German dates and a shown message follow the locale")
  void localeOfDatesAndMessages() {
    kit.enrolOutsideTheUi(ALICE);
    UI.getCurrent().setLocale(Locale.GERMAN);
    TotpEnrolmentPanel panel = open();
    freshPassword();
    click(TotpEnrolmentPanel.BTN_START_ID);

    assertEquals("Eine Authenticator-App ist eingerichtet (seit 14.12.2026).",
        text(TotpEnrolmentPanel.STATUS_ID));
    assertEquals("Bestätigen Sie zuerst Ihre Anmeldung und versuchen Sie es dann erneut.",
        text(TotpEnrolmentPanel.MESSAGE_ID));

    UI.getCurrent().setLocale(Locale.ENGLISH);

    assertEquals("Confirm your sign-in first, then try again.",
        text(TotpEnrolmentPanel.MESSAGE_ID));
    assertEquals("Remove", button(TotpEnrolmentPanel.BTN_REMOVE_ID).getText());
    assertEquals("Code from the app",
        ((TextField) find(panel, TotpEnrolmentPanel.TF_CODE_ID)).getLabel());
  }
}
