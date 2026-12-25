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
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.totp.vaadin.TotpAdministrationViewBrowserlessTest.AdminView;
import eu.jsentinel.jcustos.totp.vaadin.TotpAdministrationViewBrowserlessTest.GuardedAdminView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00): the states of the {@link TotpAdministrationView} between the actions - what the
 * constructor shows before the view is attached, what each action leaves behind, a reason or a
 * sign-in that went missing before the confirmation, an administrator who holds the permission
 * of the default guard, an unreadable store and the switch of the locale. Browserless over the
 * routes of {@link TotpAdministrationViewBrowserlessTest} and the real
 * {@link TotpAdministration} of {@link TotpTestKit}; a failing store is a JDK proxy. No mocks.
 */
@DisplayName("T4 - TOTP administration states")
class TotpAdministrationViewStatesBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final String REASON = "phone lost, ticket 4711";

  private TotpTestKit kit;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    kit = new TotpTestKit();
    JCustosServiceResolver.setJCustosAuditService(kit.audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(kit.assurances);
    AdminView.administration = kit.administration;
    AdminView.freshProofRequests.clear();
    GuardedAdminView.administration = kit.administration;
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private void signInAdminWithTotp() {
    SubjectStores.subjectStore().setCurrentSubject("admin", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.totp(kit.clock.instant()), kit.clock).isSuccess());
  }

  /** Opens a fresh page: a navigation to the page already shown would keep the old one. */
  private TotpAdministrationView open(Class<? extends TotpAdministrationView> page) {
    UI.getCurrent().navigate(TotpEnrolmentPanelBrowserlessTest.OtherTestView.class);
    UI.getCurrent().navigate(page);
    return (TotpAdministrationView) UI.getCurrent().getCurrentView();
  }

  private void showAccount(String subject) {
    test($view(TextField.class).id(TotpAdministrationView.TF_ACCOUNT_ID)).setValue(subject);
    click(TotpAdministrationView.BTN_SHOW_ID);
  }

  private void reason(String text) {
    test($view(TextField.class).id(TotpAdministrationView.TF_REASON_ID)).setValue(text);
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

  private static Component find(Component root, String id) {
    if (root.getId().filter(id::equals).isPresent()) {
      return root;
    }
    return root.getChildren().map(child -> find(child, id)).filter(Objects::nonNull)
        .findFirst().orElse(null);
  }

  private boolean enrolled(SubjectId subject) {
    return kit.credentials.find(TenantId.DEFAULT, subject).isPresent();
  }

  @Test
  @DisplayName("before it is attached the view carries its texts and styles, no account and no question")
  void constructedView() {
    TotpAdministrationView view = new TotpAdministrationView(kit.administration);

    assertEquals("Authenticator apps", ((H2) find(view, TotpAdministrationView.TITLE_ID))
        .getText());
    TextField account = (TextField) find(view, TotpAdministrationView.TF_ACCOUNT_ID);
    TextField reason = (TextField) find(view, TotpAdministrationView.TF_REASON_ID);
    Button show = (Button) find(view, TotpAdministrationView.BTN_SHOW_ID);
    Button reset = (Button) find(view, TotpAdministrationView.BTN_RESET_ID);
    Button confirm = (Button) find(view, TotpAdministrationView.BTN_CONFIRM_ID);
    Button cancel = (Button) find(view, TotpAdministrationView.BTN_CANCEL_ID);
    assertEquals("Account (subject id)", account.getLabel());
    assertEquals("Reason", reason.getLabel());
    assertEquals("Show", show.getText());
    assertEquals("Reset authenticator app", reset.getText());
    assertEquals("Reset", confirm.getText());
    assertEquals("Cancel", cancel.getText());
    assertEquals(TotpAdministrationView.MAX_REASON_LENGTH, reason.getMaxLength());
    assertTrue(reset.hasThemeName(ButtonVariant.LUMO_ERROR.getVariantName()));
    assertTrue(confirm.hasThemeName(ButtonVariant.LUMO_ERROR.getVariantName()));
    assertTrue(confirm.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertFalse(reset.isEnabled(), "no account shown, nothing to reset");

    for (Component field : new Component[] {account, reason, confirm}) {
      assertEquals(FlexComponent.Alignment.BASELINE,
          ((HorizontalLayout) field.getParent().orElseThrow())
              .getDefaultVerticalComponentAlignment());
    }
    assertFalse(confirm.getParent().orElseThrow().isVisible(), "no question open");
    assertFalse(find(view, TotpAdministrationView.MESSAGE_ID).isVisible(), "no message");
    assertTrue(((VerticalLayout) view.getChildren().findFirst().orElseThrow())
        .hasClassName("totp-administration-view"));
    assertEquals(Optional.empty(), view.shownAccount());
  }

  @Test
  @DisplayName("show: the account is trimmed and remembered; a blank one clears the lines and asks for an account")
  void showAndClear() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    TotpAdministrationView view = open(AdminView.class);

    showAccount("  alice ");

    assertEquals("alice",
        $view(TextField.class).id(TotpAdministrationView.TF_ACCOUNT_ID).getValue());
    assertEquals(Optional.of(ALICE), view.shownAccount());
    assertTrue($view(Button.class).id(TotpAdministrationView.BTN_RESET_ID).isEnabled());

    showAccount(" ");

    assertEquals("Please enter an account.", text(TotpAdministrationView.MESSAGE_ID));
    assertEquals("", text(TotpAdministrationView.ACCOUNT_ID));
    assertEquals("", text(TotpAdministrationView.STATUS_ID));
    assertFalse($view(Button.class).id(TotpAdministrationView.BTN_RESET_ID).isEnabled());
    assertEquals(Optional.empty(), view.shownAccount());

    showAccount("alice");
    assertFalse(visible(TotpAdministrationView.MESSAGE_ID), "a new account clears the message");

    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    view.showAccount("alice");
    assertEquals("Please sign in first.", text(TotpAdministrationView.MESSAGE_ID));
  }

  @Test
  @DisplayName("the question closes on confirm, on cancel and on showing an account; cancel drops the reset")
  void questionCloses() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    TotpAdministrationView view = open(AdminView.class);
    showAccount("alice");
    click(TotpAdministrationView.BTN_RESET_ID);
    assertEquals("Please enter a reason.", text(TotpAdministrationView.MESSAGE_ID));
    reason(REASON);

    click(TotpAdministrationView.BTN_RESET_ID);
    assertFalse(visible(TotpAdministrationView.MESSAGE_ID), "asking clears the message");
    assertTrue(visible(TotpAdministrationView.CONFIRM_ID));
    click(TotpAdministrationView.BTN_CANCEL_ID);

    assertFalse(visible(TotpAdministrationView.CONFIRM_ID));
    assertEquals("", ((Span) find(view, TotpAdministrationView.CONFIRM_ID)).getText());
    view.retryPending();
    assertTrue(enrolled(ALICE), "the cancelled reset does not run");

    click(TotpAdministrationView.BTN_RESET_ID);
    showAccount("alice");
    assertFalse(visible(TotpAdministrationView.CONFIRM_ID), "showing an account closes it");

    click(TotpAdministrationView.BTN_RESET_ID);
    click(TotpAdministrationView.BTN_CONFIRM_ID);

    assertFalse(visible(TotpAdministrationView.CONFIRM_ID), "confirming closes it");
    assertFalse(enrolled(ALICE));
    assertEquals("", $view(TextField.class).id(TotpAdministrationView.TF_REASON_ID).getValue(),
        "the reason is not carried over to the next reset");
  }

  @Test
  @DisplayName("a reason emptied or a sign-in lost before the confirmation resets nothing")
  void missingAtConfirmation() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    TotpAdministrationView view = open(AdminView.class);
    showAccount("alice");
    reason(REASON);
    click(TotpAdministrationView.BTN_RESET_ID);
    reason("   ");

    click(TotpAdministrationView.BTN_CONFIRM_ID);

    assertEquals("Please enter a reason.", text(TotpAdministrationView.MESSAGE_ID));
    assertTrue(enrolled(ALICE));

    reason(REASON);
    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    view.retryPending();

    assertEquals("Please sign in first.", text(TotpAdministrationView.MESSAGE_ID));
    assertTrue(enrolled(ALICE));
    SubjectStores.subjectStore().setCurrentSubject("admin", String.class);
    view.retryPending();
    assertTrue(enrolled(ALICE), "the reset was dropped with the lost sign-in");
  }

  @Test
  @DisplayName("an administrator holding admin:second-factors passes the default guard")
  void defaultGuardAdmits() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    JCustosServiceResolver.setAuthorizationService(new FakeAuthorizationService<String>()
        .putPermissions("admin", Set.of(new PermissionName(TotpAdministration.PERMISSION))));
    TotpAdministrationView view = open(GuardedAdminView.class);

    showAccount("alice");
    reason(REASON);
    click(TotpAdministrationView.BTN_RESET_ID);
    click(TotpAdministrationView.BTN_CONFIRM_ID);

    assertEquals(Optional.of(ALICE), view.shownAccount());
    assertEquals("The authenticator app was reset.", text(TotpAdministrationView.MESSAGE_ID));
    assertFalse(enrolled(ALICE));
    assertTrue(kit.audit.all(AccessDenied.class).isEmpty());
    assertEquals(1, kit.audit.all(TotpReset.class).size());
  }

  @Test
  @DisplayName("the refusal of the default guard names the administrator in the audit")
  void defaultGuardAuditsTheAdministrator() {
    signInAdminWithTotp();
    open(GuardedAdminView.class);

    showAccount("alice");

    assertEquals("admin", kit.audit.single(AccessDenied.class).subjectId());
  }

  @Test
  @DisplayName("an unreadable store is reported and shows no account")
  void unreadableStore() {
    TotpCredentialStore broken = (TotpCredentialStore) Proxy.newProxyInstance(
        TotpCredentialStore.class.getClassLoader(), new Class<?>[] {TotpCredentialStore.class},
        (proxy, method, args) -> {
          throw new IllegalStateException("store down");
        });
    AdminView.administration = new TotpAdministration(broken, kit.enrolments, kit.stepUp)
        .withClock(kit.clock).withAudit(kit.audit).withChangeListener(kit.revoking);
    signInAdminWithTotp();
    TotpAdministrationView view = open(AdminView.class);

    showAccount("alice");

    assertEquals("The authenticator app cannot be reset at the moment. Please try again later.",
        text(TotpAdministrationView.MESSAGE_ID));
    assertEquals(Optional.empty(), view.shownAccount());
  }

  @Test
  @DisplayName("SC009: a revocation that fails after the removal shows the unavailable message, "
      + "not the success")
  void failedRevocationIsUnavailable() {
    kit.enrolOutsideTheUi(ALICE);
    AdminView.administration = kit.administration.withChangeListener(
        (CredentialChangeListener) (username, cause, at) -> {
          throw new IllegalStateException("version store down");
        });
    signInAdminWithTotp();
    open(AdminView.class);
    showAccount("alice");
    reason(REASON);

    click(TotpAdministrationView.BTN_RESET_ID);
    click(TotpAdministrationView.BTN_CONFIRM_ID);

    assertEquals("The authenticator app cannot be reset at the moment. Please try again later.",
        text(TotpAdministrationView.MESSAGE_ID));
  }

  @Test
  @DisplayName("SC009: without a change listener the reset is refused and the app stays")
  void withoutListenerNothingIsReset() {
    kit.enrolOutsideTheUi(ALICE);
    AdminView.administration = new TotpAdministration(kit.credentials, kit.enrolments,
        kit.stepUp).withClock(kit.clock).withAudit(kit.audit);
    signInAdminWithTotp();
    open(AdminView.class);
    showAccount("alice");
    reason(REASON);

    click(TotpAdministrationView.BTN_RESET_ID);
    click(TotpAdministrationView.BTN_CONFIRM_ID);

    assertEquals("The authenticator app cannot be reset at the moment. Please try again later.",
        text(TotpAdministrationView.MESSAGE_ID));
    assertTrue(kit.credentials.find(TenantId.DEFAULT, ALICE).isPresent());
    assertTrue(kit.audit.all(TotpReset.class).isEmpty());
  }

  @Test
  @DisplayName("a locale switch translates the open question, the account lines, the date and the message")
  void localeSwitch() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    open(AdminView.class);
    showAccount("alice");
    reason(REASON);
    click(TotpAdministrationView.BTN_RESET_ID);
    showAccount("");
    showAccount("alice");
    reason(REASON);
    click(TotpAdministrationView.BTN_RESET_ID);

    UI.getCurrent().setLocale(Locale.GERMAN);

    assertEquals("Authenticator-Apps", $view(H2.class).id(TotpAdministrationView.TITLE_ID)
        .getText());
    assertEquals("Konto (Subject-ID)",
        $view(TextField.class).id(TotpAdministrationView.TF_ACCOUNT_ID).getLabel());
    assertEquals("Anzeigen", $view(Button.class).id(TotpAdministrationView.BTN_SHOW_ID)
        .getText());
    assertEquals("Begründung",
        $view(TextField.class).id(TotpAdministrationView.TF_REASON_ID).getLabel());
    assertEquals("Zurücksetzen", $view(Button.class).id(TotpAdministrationView.BTN_CONFIRM_ID)
        .getText());
    assertEquals("Abbrechen", $view(Button.class).id(TotpAdministrationView.BTN_CANCEL_ID)
        .getText());
    assertEquals("Konto: alice", text(TotpAdministrationView.ACCOUNT_ID));
    assertEquals("Eine Authenticator-App ist eingerichtet (seit 14.12.2026).",
        text(TotpAdministrationView.STATUS_ID));
    assertEquals("Authenticator-App von alice zurücksetzen? Das Konto richtet sie nach der "
        + "nächsten Anmeldung neu ein.", text(TotpAdministrationView.CONFIRM_ID));

    click(TotpAdministrationView.BTN_CANCEL_ID);
    showAccount("");
    UI.getCurrent().setLocale(Locale.ENGLISH);

    assertEquals("Please enter an account.", text(TotpAdministrationView.MESSAGE_ID));
    assertFalse(visible(TotpAdministrationView.CONFIRM_ID), "a closed question stays closed");
  }
}
