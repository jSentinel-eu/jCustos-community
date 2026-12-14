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
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00, TOTP concept A.5, A.6): the {@link TotpAdministrationView} - the administrative
 * reset with reason, fresh second factor of the administrator, four-eyes rule, binding to the
 * shown account and the permission guard. Browserless over real routes and the real
 * {@link TotpAdministration} of {@link TotpTestKit}. No mocks.
 */
@DisplayName("T4 - TOTP administration")
class TotpAdministrationViewBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SubjectId BOB = SubjectId.of("bob");
  private static final SubjectId ADMIN = SubjectId.of("admin");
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

  private void signInAdmin(AuthenticationProof proof) {
    SubjectStores.subjectStore().setCurrentSubject("admin", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(proof, kit.clock).isSuccess());
  }

  private void signInAdminWithTotp() {
    signInAdmin(AuthenticationProof.totp(kit.clock.instant()));
  }

  private TotpAdministrationView openAdmin() {
    UI.getCurrent().navigate(AdminView.class);
    return (TotpAdministrationView) UI.getCurrent().getCurrentView();
  }

  private void showAccount(String subject) {
    test($view(TextField.class).id(TotpAdministrationView.TF_ACCOUNT_ID)).setValue(subject);
    click(TotpAdministrationView.BTN_SHOW_ID);
  }

  private void reason(String text) {
    test($view(TextField.class).id(TotpAdministrationView.TF_REASON_ID)).setValue(text);
  }

  private void resetAndConfirm() {
    click(TotpAdministrationView.BTN_RESET_ID);
    click(TotpAdministrationView.BTN_CONFIRM_ID);
  }

  private void click(String id) {
    test($view(Button.class).id(id)).click();
  }

  private String text(String id) {
    return $view(Span.class).id(id).getText();
  }

  private boolean enrolled(SubjectId subject) {
    return kit.credentials.find(TenantId.DEFAULT, subject).isPresent();
  }

  @Test
  @DisplayName("reset: the shown account loses its app, the audit names administrator and reason")
  void reset() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    openAdmin();

    showAccount("alice");
    assertEquals("Account: alice", text(TotpAdministrationView.ACCOUNT_ID));
    assertEquals("An authenticator app is set up (since Dec 14, 2026).",
        text(TotpAdministrationView.STATUS_ID));
    reason(REASON);
    click(TotpAdministrationView.BTN_RESET_ID);
    assertEquals("Reset the authenticator app of alice? The holder sets it up again after the "
        + "next sign-in.", text(TotpAdministrationView.CONFIRM_ID));
    click(TotpAdministrationView.BTN_CONFIRM_ID);

    assertEquals("The authenticator app was reset.", text(TotpAdministrationView.MESSAGE_ID));
    assertFalse(enrolled(ALICE));
    assertEquals("No authenticator app is set up.", text(TotpAdministrationView.STATUS_ID));
    TotpReset reset = kit.audit.single(TotpReset.class);
    assertEquals("alice", reset.subjectId());
    assertEquals("admin", reset.actor());
    assertEquals(REASON, reset.reason());
  }

  @Test
  @DisplayName("the password alone resets nothing; the hook asks for a second factor and the reset repeats after it")
  void freshSecondFactorFirst() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdmin(AuthenticationProof.password(kit.clock.instant()));
    TotpAdministrationView view = openAdmin();
    showAccount("alice");
    reason(REASON);

    resetAndConfirm();

    assertEquals("Confirm your sign-in with a second factor first.",
        text(TotpAdministrationView.MESSAGE_ID));
    assertTrue(enrolled(ALICE));
    assertEquals(List.of(kit.administration.freshProofRequirement()),
        AdminView.freshProofRequests);

    assertTrue(VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.totp(kit.clock.instant()), kit.clock).isSuccess());
    view.retryPending();

    assertFalse(enrolled(ALICE));
    assertEquals(1, kit.audit.all(TotpReset.class).size());
  }

  @Test
  @DisplayName("CWE-367: a reset waiting for the proof is dropped when another account is shown")
  void pendingResetBoundToTheAccount() {
    kit.enrolOutsideTheUi(ALICE);
    kit.enrolOutsideTheUi(BOB);
    signInAdmin(AuthenticationProof.password(kit.clock.instant()));
    TotpAdministrationView view = openAdmin();
    showAccount("alice");
    reason(REASON);
    resetAndConfirm();

    showAccount("bob");
    assertTrue(VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.totp(kit.clock.instant()), kit.clock).isSuccess());
    view.retryPending();

    assertTrue(enrolled(ALICE), "the dropped reset does not run for alice");
    assertTrue(enrolled(BOB), "bob was never confirmed");
    assertTrue(kit.audit.all(TotpReset.class).isEmpty());
  }

  @Test
  @DisplayName("four eyes: an administrator does not reset their own app")
  void selfResetRefused() {
    kit.enrolOutsideTheUi(ADMIN);
    signInAdminWithTotp();
    openAdmin();
    showAccount("admin");
    reason(REASON);

    resetAndConfirm();

    assertEquals("Your own authenticator app is reset by another administrator.",
        text(TotpAdministrationView.MESSAGE_ID));
    assertTrue(enrolled(ADMIN));
  }

  @Test
  @DisplayName("without a reason nothing is asked and nothing reset; an account without TOTP says so")
  void reasonAndNotEnrolled() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    openAdmin();
    showAccount("alice");

    click(TotpAdministrationView.BTN_RESET_ID);

    assertEquals("Please enter a reason.", text(TotpAdministrationView.MESSAGE_ID));
    assertTrue($view(Component.class).withId(TotpAdministrationView.CONFIRM_ID).all().isEmpty());
    assertTrue(enrolled(ALICE));

    showAccount("bob");
    assertEquals("No authenticator app is set up.", text(TotpAdministrationView.STATUS_ID));
    reason(REASON);
    resetAndConfirm();
    assertEquals("This account has no authenticator app.",
        text(TotpAdministrationView.MESSAGE_ID));
  }

  @Test
  @DisplayName("the default guard refuses a subject without admin:second-factors even the reading, and audits it")
  void defaultGuardRefuses() {
    kit.enrolOutsideTheUi(ALICE);
    signInAdminWithTotp();
    UI.getCurrent().navigate(GuardedAdminView.class);
    TotpAdministrationView view = (TotpAdministrationView) UI.getCurrent().getCurrentView();

    showAccount("alice");

    assertEquals("You may not administer authenticator apps.",
        text(TotpAdministrationView.MESSAGE_ID));
    assertEquals(Optional.empty(), view.shownAccount());
    assertEquals("", text(TotpAdministrationView.STATUS_ID));
    assertFalse($view(Button.class).id(TotpAdministrationView.BTN_RESET_ID).isEnabled());
    AccessDenied denied = kit.audit.single(AccessDenied.class);
    assertEquals(TotpAdministrationView.AUDIT_ROUTE, denied.route());
    assertTrue(enrolled(ALICE));
  }

  @Test
  @DisplayName("German from translations_de.properties")
  void germanTranslation() {
    signInAdminWithTotp();
    UI.getCurrent().setLocale(Locale.GERMAN);
    openAdmin();

    assertEquals("Authenticator-Apps", $view(H2.class).id(TotpAdministrationView.TITLE_ID)
        .getText());
    assertEquals("Authenticator-App zurücksetzen",
        $view(Button.class).id(TotpAdministrationView.BTN_RESET_ID).getText());
  }

  /** The administration page of the tests; the route guard is the application's. */
  @Route("test/t4-totp-admin")
  public static class AdminView extends TotpAdministrationView {
    static TotpAdministration administration;
    static final List<StepUpRequirement> freshProofRequests = new ArrayList<>();

    public AdminView() {
      super(administration, Requirement.none());
    }

    @Override
    protected void onFreshProofRequired(StepUpRequirement requirement) {
      freshProofRequests.add(requirement);
    }
  }

  /** The administration page with the default guard: the permission of the administration. */
  @Route("test/t4-totp-admin-guarded")
  public static class GuardedAdminView extends TotpAdministrationView {
    static TotpAdministration administration;

    public GuardedAdminView() {
      super(administration);
    }
  }
}
