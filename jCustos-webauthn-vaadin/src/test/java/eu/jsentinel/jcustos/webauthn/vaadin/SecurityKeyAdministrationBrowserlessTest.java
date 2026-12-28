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

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.EnrolmentLinkIssued;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistered;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SecurityKeysReset;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answer;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answerWithKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.bridgeCall;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.optionsOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S6 acceptance (00.86.00; Architecture-WebAuthn 4.5, 5.6, 5.8, 7.1): an administrator removes
 * a key of another account and resets all keys with a one-time enrolment link - never the own
 * (four-eyes rule), only with a fresh security key and a reason, always audited; the holder
 * redeems the link once on the {@link EnrolmentLinkView} and registers new keys. Browserless,
 * through the real views, {@link WebAuthnBridge}, the operational ceremony service, the
 * administration, the redemption and the in-memory stores; the browser's answers are the JSON of
 * emulated authenticators (webauthn4j-test). No mocks.
 */
@DisplayName("S6 - SecurityKeyAdministrationView and EnrolmentLinkView (browserless)")
class SecurityKeyAdministrationBrowserlessTest extends BrowserlessTest {

  private static final String REASON = "Ticket 4711: keys lost";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private AdministrationFixture fixture;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(assurances);
    UI.getCurrent().setLocale(Locale.ENGLISH);
    fixture = new AdministrationFixture(assurances, audit);
    AdministrationFixture.AdminView.fixture = fixture;
    AdministrationFixture.AdminView.listed = List.of();
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** Binds the administrator to the session and records the given proof. */
  private void signInAdmin(AuthenticationProof proof) {
    SubjectStores.subjectStore().setCurrentSubject("admin", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(proof, Clock.systemUTC()).isSuccess());
  }

  private void signInAdminWithKey() {
    signInAdmin(AuthenticationProof.deviceBoundKey(Instant.now(), true));
  }

  private SecurityKeyAdministrationView openAdmin() {
    navigate(AdministrationFixture.AdminView.class);
    return (SecurityKeyAdministrationView) UI.getCurrent().getCurrentView();
  }

  private void showAccount(String subject) {
    test($view(TextField.class).id(SecurityKeyAdministrationView.TF_ACCOUNT_ID)).setValue(subject);
    click(SecurityKeyAdministrationView.BTN_SHOW_ID);
  }

  private void reason(String text) {
    test($view(TextField.class).id(SecurityKeyAdministrationView.TF_REASON_ID)).setValue(text);
  }

  private void resetAndConfirm() {
    click(SecurityKeyAdministrationView.BTN_RESET_ID);
    click(SecurityKeyAdministrationView.BTN_CONFIRM_ID);
  }

  /** The token of the link the administration view shows (SC090: in the fragment). */
  private static String shownToken() {
    String line = text(SecurityKeyAdministrationView.LINK_ID);
    String marker = "#" + EnrolmentLinkView.FRAGMENT_PARAMETER + "=";
    int at = line.indexOf(marker);
    assertTrue(at > 0, line);
    return URLDecoder.decode(line.substring(at + marker.length()), StandardCharsets.UTF_8);
  }

  /**
   * Opens the page as a browser opens the link of the fragment form (SC090): the request carries
   * no token; the page asks the browser for the fragment, which answers {@code #token=...}.
   */
  private EnrolmentLinkView openEnrolment(String token) {
    navigate("test/s6-enrolment", AdministrationFixture.EnrolmentView.class);
    PendingJavaScriptInvocation read = SecurityKeyFixture.fragmentRead();
    assertTrue(read.getInvocation().getExpression().contains("history.replaceState"),
        "the token leaves the address bar and the history");
    answer(read, "#" + EnrolmentLinkView.FRAGMENT_PARAMETER + "="
        + URLEncoder.encode(token, StandardCharsets.UTF_8));
    return (EnrolmentLinkView) UI.getCurrent().getCurrentView();
  }

  private void registerWith(EmulatedBrowser key) {
    click(EnrolmentLinkView.BTN_REGISTER_ID);
    PendingJavaScriptInvocation call = bridgeCall();
    assertTrue(call.getInvocation().getExpression().contains("window.jcustosWebAuthn.create("));
    answer(call, WebAuthnClientOutcome.OK_PREFIX + key.create(optionsOf(call)));
  }

  /** The text of a span, or "" when it is hidden. */
  private static String text(String id) {
    return find(Span.class, id).filter(Span::isVisible).map(Span::getText).orElse("");
  }

  private static Button button(String id) {
    return find(Button.class, id).orElseThrow(() -> new AssertionError("no button " + id));
  }

  private static <T extends Component> Optional<T> find(Class<T> type, String id) {
    return descendants(UI.getCurrent())
        .filter(type::isInstance)
        .filter(component -> component.getId().filter(id::equals).isPresent())
        .map(type::cast)
        .findFirst();
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root), root.getChildren().flatMap(
        SecurityKeyAdministrationBrowserlessTest::descendants));
  }

  private void click(String id) {
    test(button(id)).click();
  }

  // ---------------------------------------------------------------------------------------
  // administration

  @Test
  @DisplayName("an account's keys and standing are shown; one key is removed with the reason")
  void showAndRemoveOneKey() {
    fixture.grant("alice", AdministrationFixture.OFFICE);
    WebAuthnCredentialRecord lost = fixture.register("alice", newKey());
    WebAuthnCredentialRecord kept = fixture.register("alice", newKey());
    signInAdminWithKey();
    SecurityKeyAdministrationView view = openAdmin();

    showAccount("alice");

    assertEquals("Account: alice", text(SecurityKeyAdministrationView.ACCOUNT_ID));
    assertEquals("The account meets its requirement.",
        text(SecurityKeyAdministrationView.STATUS_ID));
    assertEquals(2, view.shownAccount().orElseThrow().keys().keys().size());
    assertTrue(button(SecurityKeyAdministrationView.BTN_REMOVE_ID_PREFIX + lost.keyRef())
        .isVisible());

    reason(REASON);
    click(SecurityKeyAdministrationView.BTN_REMOVE_ID_PREFIX + lost.keyRef());
    assertEquals("Remove the security key “Security key” of alice?",
        text(SecurityKeyAdministrationView.CONFIRM_ID));
    click(SecurityKeyAdministrationView.BTN_CONFIRM_ID);

    assertEquals("The security key was removed.", text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertEquals(List.of(kept.credentialId()), fixture.keysOf("alice").stream()
        .map(WebAuthnCredentialRecord::credentialId).toList());
    SecurityKeyRemoved removed = audit.single(SecurityKeyRemoved.class);
    assertEquals("admin", removed.actor());
    assertEquals(REASON, removed.reason());
    assertEquals(lost.keyRef(), removed.keyRef());
    assertTrue(text(SecurityKeyAdministrationView.STATUS_ID).startsWith("1 more security key(s) "
        + "required by "), text(SecurityKeyAdministrationView.STATUS_ID));

    click(SecurityKeyAdministrationView.BTN_REMOVE_ID_PREFIX + kept.keyRef());
    click(SecurityKeyAdministrationView.BTN_CONFIRM_ID);

    assertEquals("This is the last security key the account's role requires. Reset all keys "
        + "instead; the holder receives an enrolment link.",
        text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertEquals(1, fixture.keysOf("alice").size());
  }

  @Test
  @DisplayName("a reset without a reason changes nothing; with one it resets, audits and shows the link once")
  void resetWithReason_showsTheLinkOnce() {
    fixture.grant("alice", AdministrationFixture.OFFICE);
    fixture.register("alice", newKey());
    fixture.register("alice", newKey());
    signInAdminWithKey();
    openAdmin();
    showAccount("alice");

    resetAndConfirm();
    assertEquals("Enter a reason (up to 500 characters, one line).",
        text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertEquals(2, fixture.keysOf("alice").size(), "nothing without a reason");

    reason(REASON);
    click(SecurityKeyAdministrationView.BTN_RESET_ID);
    assertTrue(text(SecurityKeyAdministrationView.CONFIRM_ID).startsWith("Reset all security keys "
        + "of alice?"));
    click(SecurityKeyAdministrationView.BTN_CONFIRM_ID);

    assertEquals("2 security key(s) were reset.", text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertTrue(fixture.keysOf("alice").isEmpty());
    String link = text(SecurityKeyAdministrationView.LINK_ID);
    assertTrue(link.startsWith("Enrolment link, valid once until "), link);
    assertTrue(link.contains("https://example.com/test/s6-enrolment#token="), link);
    assertFalse(link.contains("?"), "SC090: no token in the query: " + link);
    assertTrue(text(SecurityKeyAdministrationView.STATUS_ID).contains("An enrolment link is open "
        + "until"), text(SecurityKeyAdministrationView.STATUS_ID));
    SecurityKeysReset reset = audit.single(SecurityKeysReset.class);
    assertEquals("admin", reset.actor());
    assertEquals(REASON, reset.reason());
    assertEquals(2, reset.revokedKeys());
    EnrolmentLinkIssued issued = audit.single(EnrolmentLinkIssued.class);
    assertFalse(issued.toString().contains(shownToken()), "no token in the audit trail");
    assertEquals(List.of("alice:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET),
        fixture.changes);

    click(SecurityKeyAdministrationView.BTN_HIDE_LINK_ID);
    assertEquals("", text(SecurityKeyAdministrationView.LINK_ID), "the link leaves the page");
  }

  @Test
  @DisplayName("four-eyes rule: the administrator cannot reset the own keys")
  void ownKeys_areRefused() {
    fixture.register("admin", newKey());
    signInAdminWithKey();
    openAdmin();
    showAccount("admin");
    reason(REASON);

    resetAndConfirm();

    assertEquals("You cannot change your own security keys here. Another administrator does it.",
        text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertEquals(1, fixture.keysOf("admin").size());
    assertTrue(audit.all(SecurityKeysReset.class).isEmpty());
    assertEquals("", text(SecurityKeyAdministrationView.LINK_ID));
  }

  @Test
  @DisplayName("without a fresh key the administrator confirms with the own key, then the reset runs")
  void freshProof_isConfirmedWithTheAdminKey() {
    EmulatedBrowser adminKey = newKey();
    fixture.register("admin", adminKey);
    fixture.register("bob", newKey());
    signInAdmin(AuthenticationProof.password(Instant.now()));
    openAdmin();
    showAccount("bob");
    reason(REASON);

    resetAndConfirm();

    assertEquals("Confirm with your security key first.",
        text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertEquals(1, fixture.keysOf("bob").size(), "the password alone resets nothing");
    assertTrue(button(SecurityKeyAdministrationView.BTN_CONFIRM_WITH_KEY_ID).isVisible());

    click(SecurityKeyAdministrationView.BTN_CONFIRM_WITH_KEY_ID);
    PendingJavaScriptInvocation call = bridgeCall();
    assertTrue(call.getInvocation().getExpression().contains("window.jcustosWebAuthn.get("));
    answerWithKey(call, adminKey);

    assertEquals(1, audit.all(StepUpSatisfied.class).size());
    assertTrue(fixture.keysOf("bob").isEmpty(), "the pending reset runs after the confirmation");
    assertEquals("1 security key(s) were reset.", text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertTrue(text(SecurityKeyAdministrationView.LINK_ID).contains("#token="));
  }

  @Test
  @DisplayName("the default guard refuses a subject without the permission even the reading, and audits it")
  void defaultGuard_refusesWithoutPermission() {
    fixture.register("bob", newKey());
    signInAdminWithKey();
    navigate(AdministrationFixture.GuardedAdminView.class);
    SecurityKeyAdministrationView view =
        (SecurityKeyAdministrationView) UI.getCurrent().getCurrentView();

    showAccount("bob");

    assertEquals("You may not administer security keys.",
        text(SecurityKeyAdministrationView.MESSAGE_ID));
    assertTrue(view.shownAccount().isEmpty(), "nothing of the account is read");
    assertEquals("", text(SecurityKeyAdministrationView.ACCOUNT_ID));
    assertFalse(button(SecurityKeyAdministrationView.BTN_RESET_ID).isEnabled());
    assertEquals(1, fixture.keysOf("bob").size());
    AccessDenied denied = audit.single(AccessDenied.class);
    assertEquals(SecurityKeyAdministrationView.AUDIT_ROUTE, denied.route());
    assertTrue(audit.all(SecurityKeysReset.class).isEmpty());
  }

  @Test
  @DisplayName("a pending reset is bound to its account: another account shown during the step-up stays untouched")
  void pendingReset_isBoundToTheConfirmedAccount() {
    EmulatedBrowser adminKey = newKey();
    fixture.register("admin", adminKey);
    fixture.register("alice", newKey());
    fixture.register("bob", newKey());
    signInAdmin(AuthenticationProof.password(Instant.now()));
    openAdmin();
    showAccount("alice");
    reason(REASON);
    resetAndConfirm();
    assertEquals("Confirm with your security key first.",
        text(SecurityKeyAdministrationView.MESSAGE_ID));
    click(SecurityKeyAdministrationView.BTN_CONFIRM_WITH_KEY_ID);
    PendingJavaScriptInvocation call = bridgeCall();

    // while the authenticator asks, the administrator opens another account
    showAccount("bob");
    answerWithKey(call, adminKey);

    assertEquals(1, audit.all(StepUpSatisfied.class).size(), "the proof itself is recorded");
    assertEquals(1, fixture.keysOf("bob").size(), "bob was never confirmed and keeps his key");
    assertEquals(1, fixture.keysOf("alice").size(), "the dropped change does not run for alice");
    assertTrue(audit.all(SecurityKeysReset.class).isEmpty());
    assertTrue(audit.all(EnrolmentLinkIssued.class).isEmpty());
    assertTrue(fixture.changes.isEmpty(), "no session is revoked");
    assertEquals("", text(SecurityKeyAdministrationView.LINK_ID));

    // a reset confirmed for bob now runs for bob, with the fresh proof just recorded
    resetAndConfirm();
    assertTrue(fixture.keysOf("bob").isEmpty());
    assertEquals(1, fixture.keysOf("alice").size());
  }

  @Test
  @DisplayName("a removal asked for one account does not run after another account is shown")
  void pendingRemoval_isDroppedWithTheAccount() {
    fixture.grant("alice", AdministrationFixture.OFFICE);
    WebAuthnCredentialRecord first = fixture.register("alice", newKey());
    fixture.register("alice", newKey());
    fixture.register("alice", newKey());
    fixture.register("bob", newKey());
    signInAdminWithKey();
    openAdmin();
    showAccount("alice");
    reason(REASON);
    click(SecurityKeyAdministrationView.BTN_REMOVE_ID_PREFIX + first.keyRef());

    showAccount("bob");

    assertFalse(button(SecurityKeyAdministrationView.BTN_CONFIRM_ID).isVisible(),
        "the question for alice is gone");
    assertEquals(3, fixture.keysOf("alice").size());
    assertTrue(audit.all(SecurityKeyRemoved.class).isEmpty());
  }

  @Test
  @DisplayName("the listed accounts show their key count and standing and open on click")
  void listedAccounts() {
    fixture.register("bob", newKey());
    fixture.register("bob", newKey());
    fixture.register("dave", newKey());
    fixture.grant("dave", AdministrationFixture.OFFICE);
    AdministrationFixture.AdminView.listed = List.of(SubjectId.of("bob"), SubjectId.of("carol"),
        SubjectId.of("dave"));
    signInAdminWithKey();
    SecurityKeyAdministrationView view = openAdmin();

    assertEquals("bob - 2 key(s) - No security key is required.",
        button(SecurityKeyAdministrationView.BTN_ACCOUNT_ID_PREFIX + 0).getText());
    assertTrue(button(SecurityKeyAdministrationView.BTN_ACCOUNT_ID_PREFIX + 2).getText()
        .startsWith("dave - 1 key(s) - 1 more security key(s) required by "),
        button(SecurityKeyAdministrationView.BTN_ACCOUNT_ID_PREFIX + 2).getText());

    click(SecurityKeyAdministrationView.BTN_ACCOUNT_ID_PREFIX + 0);

    assertEquals(SubjectId.of("bob"), view.shownAccount().orElseThrow().subject());
  }

  // ---------------------------------------------------------------------------------------
  // enrolment link

  @Test
  @DisplayName("a passwordless holder redeems the link once, registers a key and is sent to sign in")
  void enrolment_passwordless_once() {
    fixture.register("dave", newKey());
    signInAdminWithKey();
    openAdmin();
    showAccount("dave");
    reason(REASON);
    resetAndConfirm();
    String token = shownToken();

    openEnrolment(token);

    assertTrue(text(EnrolmentLinkView.INTRO_ID).startsWith("Set up the security keys of dave."),
        text(EnrolmentLinkView.INTRO_ID));
    assertFalse(find(PasswordField.class, EnrolmentLinkView.PF_PASSWORD_ID).orElseThrow()
        .isVisible(), "a passwordless account redeems the link alone");
    assertTrue(audit.all(EnrolmentLinkRedeemed.class).isEmpty(), "inspection consumes nothing");

    click(EnrolmentLinkView.BTN_CONTINUE_ID);

    assertEquals(1, audit.all(EnrolmentLinkRedeemed.class).size());
    assertEquals("Register 1 security key(s) now.", text(EnrolmentLinkView.GUIDANCE_ID));
    test($view(TextField.class).id(EnrolmentLinkView.TF_LABEL_ID)).setValue("New key");

    registerWith(newKey());

    assertEquals("Your security keys are set up. Sign in with one of them.",
        text(EnrolmentLinkView.MESSAGE_ID));
    assertTrue(button(EnrolmentLinkView.BTN_SIGN_IN_ID).isVisible());
    assertEquals(1, fixture.keysOf("dave").size());
    assertEquals("New key", fixture.keysOf("dave").getFirst().label());
    assertEquals(2, audit.all(SecurityKeyRegistered.class).stream()
        .filter(registered -> "dave".equals(registered.subjectId())).count(),
        "the key of the set-up before the reset and the key registered through the link");

    openEnrolment(token);

    assertEquals("This enrolment link is not valid. Ask your administrator for a new one.",
        text(EnrolmentLinkView.MESSAGE_ID), "the link works once");
    assertEquals(EnrolmentLinkRejected.Reason.ALREADY_USED,
        audit.all(EnrolmentLinkRejected.class).getLast().reason());
    assertFalse(find(Button.class, EnrolmentLinkView.BTN_REGISTER_ID).orElseThrow().isVisible(),
        "a used link offers no registration");
    assertEquals(1, fixture.keysOf("dave").size());
  }

  @Test
  @DisplayName("a holder with a password needs it; the two-key rule asks for the second key")
  void enrolment_withPassword_twoKeys() {
    fixture.grant("carol", AdministrationFixture.OFFICE);
    signInAdminWithKey();
    openAdmin();
    showAccount("carol");
    reason(REASON);
    click(SecurityKeyAdministrationView.BTN_ISSUE_LINK_ID);
    String token = shownToken();

    openEnrolment(token);
    assertTrue(find(PasswordField.class, EnrolmentLinkView.PF_PASSWORD_ID).orElseThrow()
        .isVisible());

    test($view(PasswordField.class).id(EnrolmentLinkView.PF_PASSWORD_ID)).setValue("wrong");
    click(EnrolmentLinkView.BTN_CONTINUE_ID);
    assertEquals("The link or the password was not accepted.", text(EnrolmentLinkView.MESSAGE_ID));
    assertEquals(EnrolmentLinkRejected.Reason.PASSWORD_MISMATCH,
        audit.all(EnrolmentLinkRejected.class).getLast().reason());

    test($view(PasswordField.class).id(EnrolmentLinkView.PF_PASSWORD_ID))
        .setValue(AdministrationFixture.CAROL_PASSWORD);
    click(EnrolmentLinkView.BTN_CONTINUE_ID);
    assertEquals("Register 2 security key(s) now.", text(EnrolmentLinkView.GUIDANCE_ID));

    registerWith(newKey());
    assertEquals("The key was registered. Register another security key now - a different one. "
        + "1 more required.", text(EnrolmentLinkView.GUIDANCE_ID));

    registerWith(newKey());
    assertEquals("Your security keys are set up. Sign in with one of them.",
        text(EnrolmentLinkView.MESSAGE_ID));
    assertEquals(2, fixture.keysOf("carol").size());
  }

  @Test
  @DisplayName("a pasted link is inspected like one from the address; an unknown one is refused")
  void pastedLink() {
    navigate(AdministrationFixture.EnrolmentView.class);
    test($view(TextField.class).id(EnrolmentLinkView.TF_LINK_ID)).setValue("not-a-link");
    click(EnrolmentLinkView.BTN_CHECK_ID);

    assertEquals("This enrolment link is not valid. Ask your administrator for a new one.",
        text(EnrolmentLinkView.MESSAGE_ID));
    assertTrue(audit.all(EnrolmentLinkRedeemed.class).isEmpty());
  }

  @Test
  @DisplayName("the texts come from the application's translations")
  void germanTexts() {
    signInAdminWithKey();
    UI.getCurrent().setLocale(Locale.GERMAN);
    openAdmin();
    assertEquals("Sicherheitsschlüssel der Konten",
        $view(H2.class).id(SecurityKeyAdministrationView.TITLE_ID).getText());

    navigate(AdministrationFixture.EnrolmentView.class);
    assertEquals("Sicherheitsschlüssel einrichten",
        $view(H2.class).id(EnrolmentLinkView.TITLE_ID).getText());
  }

  @Test
  @DisplayName("an expired link is refused before anything is offered")
  void expiredLink_registersNothing() throws InterruptedException {
    fixture.register("dave", newKey());
    SecretValue token = fixture.links.issue(TenantId.DEFAULT, SubjectId.of("dave"),
        SecurityKeyFixture.RP_ID, EnrolmentLinkPurpose.ADMIN_RESET,
        Optional.of(SubjectId.of("admin")), Duration.ofMillis(1)).getOrThrow().token();
    String plain = new String(token.asChars());
    Thread.sleep(20);

    openEnrolment(plain);

    assertEquals("This enrolment link is not valid. Ask your administrator for a new one.",
        text(EnrolmentLinkView.MESSAGE_ID));
    assertEquals(EnrolmentLinkRejected.Reason.EXPIRED,
        audit.all(EnrolmentLinkRejected.class).getLast().reason());
  }
}
