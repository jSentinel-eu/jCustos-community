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
package eu.jsentinel.jcustos.authorization;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.radiobutton.RadioButtonGroup;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.LoginViewSecondFactorBrowserlessTest.TestSecondFactorView;
import eu.jsentinel.jcustos.authorization.LoginViewSecondFactorBrowserlessTest.TwoFactorLoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4a (00.86.00, Architecture-WebAuthn 7.1, TOTP concept A.5): the {@link SecondFactorView}
 * scaffold - the choice of the offered factors, the component of the chosen one, cancel, the
 * failure limit, the forward without a pending login and the translations (German from the
 * test bundle, English fallback).
 *
 * <p>Browserless over real routes and the real {@link SecondFactorLogin}; the factor components
 * of the fixture stand in for the adapters of S4b/T4. No mocks.
 */
@DisplayName("S4a - SecondFactorView scaffold")
class SecondFactorViewBrowserlessTest extends BrowserlessTest {

  private static final Set<ProofMethod> ALL = Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP,
      ProofMethod.RECOVERY_CODE);

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    TwoFactorLoginView.answer = null;
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  private static void pendingLoginWith(Set<ProofMethod> factors) {
    pendingLoginOf("alice", factors);
  }

  private static void pendingLoginOf(String subject, Set<ProofMethod> factors) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
    SecondFactorLogin.begin(subject, factors, SecondFactorLogin.DEFAULT_TIMEOUT).getOrThrow();
  }

  private TestSecondFactorView open() {
    UI.getCurrent().navigate(TestSecondFactorView.class);
    return assertInstanceOf(TestSecondFactorView.class, getCurrentView());
  }

  @SuppressWarnings("unchecked")
  private RadioButtonGroup<ProofMethod> choice() {
    return $view(RadioButtonGroup.class).id(SecondFactorView.RG_FACTOR_ID);
  }

  private List<String> choiceLabels() {
    RadioButtonGroup<ProofMethod> choice = choice();
    return choice.getListDataView().getItems()
        .map(item -> choice.getItemLabelGenerator().apply(item)).toList();
  }

  private boolean shows(String id) {
    return !$view(com.vaadin.flow.component.Component.class).withId(id).all().isEmpty();
  }

  @Test
  @DisplayName("without a pending login the view forwards to the login view before rendering anything")
  void noPending_forwardsToLogin() {
    UI.getCurrent().navigate(TestSecondFactorView.class);

    assertInstanceOf(TwoFactorLoginView.class, getCurrentView());
  }

  @Test
  @DisplayName("the choice lists the offered factors in a fixed order; the first is chosen and its component shown")
  void choiceOfFactors() {
    pendingLoginWith(ALL);
    UI.getCurrent().setLocale(Locale.ENGLISH);

    TestSecondFactorView view = open();

    assertTrue(choice().isVisible());
    assertEquals(List.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        choice().getListDataView().getItems().toList());
    assertEquals(List.of("Security key", "Authenticator app (TOTP)", "Use a recovery code"),
        choiceLabels());
    assertEquals(Optional.of(ProofMethod.SECURITY_KEY), view.selectedFactor());
    assertTrue(shows(LoginViewSecondFactorBrowserlessTest.CONFIRM_KEY_ID));

    view.selectFactor(ProofMethod.TOTP);
    assertTrue(shows(LoginViewSecondFactorBrowserlessTest.CONFIRM_TOTP_ID));
    assertFalse(shows(LoginViewSecondFactorBrowserlessTest.CONFIRM_KEY_ID));

    view.selectFactor(ProofMethod.RECOVERY_CODE);
    assertTrue(shows(SecondFactorView.NOT_AVAILABLE_ID), "no component: the view says so");
    assertEquals("This method is not available here.",
        $view(Span.class).id(SecondFactorView.NOT_AVAILABLE_ID).getText());
  }

  @Test
  @DisplayName("with a single factor there is nothing to choose: the choice is hidden")
  void singleFactor_hidesTheChoice() {
    pendingLoginWith(Set.of(ProofMethod.TOTP));

    TestSecondFactorView view = open();

    assertTrue($view(RadioButtonGroup.class).all().isEmpty(), "no visible choice");
    assertEquals(Optional.of(ProofMethod.TOTP), view.selectedFactor());
    assertTrue(shows(LoginViewSecondFactorBrowserlessTest.CONFIRM_TOTP_ID));
    assertThrows(IllegalArgumentException.class,
        () -> view.selectFactor(ProofMethod.SECURITY_KEY));
  }

  @Test
  @DisplayName("cancel drops the pending login and returns to the login view")
  void cancel() {
    pendingLoginWith(ALL);
    open();

    test($view(Button.class).id(SecondFactorView.BTN_CANCEL_ID)).click();

    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertInstanceOf(TwoFactorLoginView.class, getCurrentView());
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());
  }

  @Test
  @DisplayName("the fifth failed attempt drops the pending login and returns to the login view")
  void failures_dropTheLogin() {
    pendingLoginWith(ALL);
    TestSecondFactorView view = open();

    for (int i = 1; i < SecondFactorLogin.MAX_FAILURES; i++) {
      view.fail();
      assertEquals(i, view.pendingLogin().orElseThrow().failures());
    }
    view.fail();

    assertEquals(List.of(SecondFactorLogin.TOO_MANY_FAILURES), view.refusals);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertInstanceOf(TwoFactorLoginView.class, getCurrentView());
    List<SecondFactorFailedAfterPassword> failed = audit.events().stream()
        .filter(SecondFactorFailedAfterPassword.class::isInstance)
        .map(SecondFactorFailedAfterPassword.class::cast).toList();
    assertEquals(SecondFactorLogin.MAX_FAILURES, failed.size(),
        "reportFailedFactor audits every failed attempt centrally");
    assertEquals("alice", failed.getFirst().subjectId());
    assertEquals(ProofMethod.TOTP, failed.getFirst().factor());
    failed.forEach(event -> assertEquals(Optional.of(TenantId.DEFAULT), audit.tenantOf(event),
        "SC022: published in the audit tenant scope of the account"));
  }

  @Test
  @DisplayName("CWE-287: bob's login started in another tab replaces alice's - the factor proved in alice's view binds nobody")
  void loginReplacedInAnotherTab_bindsNothing() {
    // tab 1: the attacker's own account alice, whose factor the attacker holds
    pendingLoginWith(ALL);
    TestSecondFactorView view = open();
    assertEquals(SubjectId.of("alice"), view.componentAccount);
    // tab 2 of the same session: bob's stolen password
    pendingLoginOf("bob", ALL);
    String before = VaadinSession.getCurrent().getSession().getId();

    // tab 1: the adapter verified alice's factor against the state it was handed
    test($view(Button.class).id(LoginViewSecondFactorBrowserlessTest.CONFIRM_KEY_ID)).click();

    assertFalse(view.navigated);
    assertEquals(List.of(SecondFactorLogin.PENDING_MISMATCH), view.refusals);
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "neither bob nor alice may be bound");
    assertEquals(before, VaadinSession.getCurrent().getSession().getId(), "nothing rotated");
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertInstanceOf(TwoFactorLoginView.class, getCurrentView());
  }

  @Test
  @DisplayName("a failure reported in a view whose login was replaced drops the pending login and counts nothing for bob")
  void failureInReplacedView_dropsThePendingLogin() {
    pendingLoginWith(ALL);
    TestSecondFactorView view = open();
    pendingLoginOf("bob", ALL);

    view.fail();

    assertEquals(List.of(SecondFactorLogin.PENDING_MISMATCH), view.refusals);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertTrue(audit.events().stream()
        .noneMatch(SecondFactorFailedAfterPassword.class::isInstance));
  }

  @Test
  @DisplayName("a pending login that ended while the view was open binds nothing; the view reports it and returns to the login")
  void endedMeanwhile_bindsNothing() {
    pendingLoginWith(ALL);
    TestSecondFactorView view = open();
    SecondFactorLogin.abandon();

    test($view(Button.class).id(LoginViewSecondFactorBrowserlessTest.CONFIRM_KEY_ID)).click();

    assertFalse(view.navigated);
    assertEquals(List.of(SecondFactorLogin.NOT_PENDING), view.refusals);
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());
    assertInstanceOf(TwoFactorLoginView.class, getCurrentView());
  }

  @Test
  @DisplayName("English without a translation: the fallback texts")
  void englishFallback() {
    pendingLoginWith(Set.of(ProofMethod.SECURITY_KEY, ProofMethod.RECOVERY_CODE));
    UI.getCurrent().setLocale(Locale.ENGLISH);
    open();

    assertEquals(List.of("Second factor", "Confirm your sign-in with a second factor.", "Method",
        "Cancel"), shownTexts());
    assertEquals(List.of("Security key", "Use a recovery code"), choiceLabels());
  }

  @Test
  @DisplayName("German from translations_de.properties, and the open view follows UI.setLocale")
  void germanTranslation() {
    pendingLoginWith(ALL);
    UI.getCurrent().setLocale(Locale.GERMAN);
    TestSecondFactorView view = open();
    view.selectFactor(ProofMethod.RECOVERY_CODE);

    assertEquals(List.of("Zweiter Faktor", "Bestätigen Sie die Anmeldung mit einem zweiten Faktor.",
        "Verfahren", "Abbrechen"), shownTexts());
    assertEquals(List.of("Sicherheitsschlüssel", "Authenticator-App (TOTP)",
        "Wiederherstellungscode verwenden"), choiceLabels());
    assertEquals("Dieses Verfahren steht hier nicht zur Verfügung.",
        $view(Span.class).id(SecondFactorView.NOT_AVAILABLE_ID).getText());

    UI.getCurrent().setLocale(Locale.ENGLISH);

    assertEquals(List.of("Second factor", "Confirm your sign-in with a second factor.", "Method",
        "Cancel"), shownTexts());
    assertEquals("This method is not available here.",
        $view(Span.class).id(SecondFactorView.NOT_AVAILABLE_ID).getText());
  }

  @Test
  @DisplayName("the key contract is stable: jcustos.webauthn.second-factor.*")
  void keysAreStable() {
    assertEquals("jcustos.webauthn.second-factor.title", SecondFactorView.KEY_TITLE);
    assertEquals("jcustos.webauthn.second-factor.prompt", SecondFactorView.KEY_PROMPT);
    assertEquals("jcustos.webauthn.second-factor.choice", SecondFactorView.KEY_CHOICE);
    assertEquals("jcustos.webauthn.second-factor.security-key", SecondFactorView.KEY_SECURITY_KEY);
    assertEquals("jcustos.webauthn.second-factor.totp", SecondFactorView.KEY_TOTP);
    assertEquals("jcustos.webauthn.second-factor.use-recovery-code",
        SecondFactorView.KEY_USE_RECOVERY_CODE);
    assertEquals("jcustos.webauthn.second-factor.not-available",
        SecondFactorView.KEY_NOT_AVAILABLE);
    assertEquals("jcustos.webauthn.second-factor.cancel", SecondFactorView.KEY_CANCEL);
  }

  /** Title, prompt, choice label and cancel caption, in this order. */
  private List<String> shownTexts() {
    return List.of(
        $view(H2.class).id(SecondFactorView.TITLE_ID).getText(),
        $view(Paragraph.class).id(SecondFactorView.PROMPT_ID).getText(),
        choice().getLabel(),
        $view(Button.class).id(SecondFactorView.BTN_CANCEL_ID).getText());
  }
}
