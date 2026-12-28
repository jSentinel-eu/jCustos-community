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
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistered;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.RP_ID;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answer;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answerWithKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.bridgeCall;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.optionsOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4c acceptance (00.86.00; Architecture-WebAuthn 4.5, 5.1, 5.6, 7.1): the account page lists the
 * holder's keys, adds keys with the guidance to register the second one at once, renames and
 * removes them - and refuses the last key the requirement depends on. Browserless, through the
 * real {@link SecurityKeyManagementPanel}, {@link WebAuthnBridge}, the operational
 * {@code DefaultWebAuthnCeremonyService} and the {@code DefaultSecurityKeyAccountService}; the
 * browser's answers are the JSON of emulated authenticators (webauthn4j-test), delivered to the
 * bridge's pending JavaScript call. No mocks.
 */
@DisplayName("S4c - SecurityKeyManagementPanel (browserless, emulator JSON)")
class SecurityKeyManagementPanelBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private KeyManagementFixture fixture;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(assurances);
    UI.getCurrent().setLocale(Locale.ENGLISH);
    fixture = new KeyManagementFixture(assurances, audit);
    KeyManagementFixture.KeysView.fixture = fixture;
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** Binds alice to the session, as a completed login does, and records the given proof. */
  private void signIn(AuthenticationProof proof, Clock clock) {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(proof, clock).isSuccess());
  }

  private void signInWithPasswordNow() {
    signIn(AuthenticationProof.password(Instant.now()), Clock.systemUTC());
  }

  private void signInWithKeyNow() {
    signIn(AuthenticationProof.deviceBoundKey(Instant.now(), true), Clock.systemUTC());
  }

  private SecurityKeyManagementPanel open() {
    navigate(KeyManagementFixture.KeysView.class);
    return ((KeyManagementFixture.KeysView) UI.getCurrent().getCurrentView()).panel;
  }

  private PendingJavaScriptInvocation add(String label) {
    test($view(TextField.class).id(SecurityKeyManagementPanel.TF_NEW_LABEL_ID)).setValue(label);
    test($view(Button.class).id(SecurityKeyManagementPanel.BTN_ADD_ID)).click();
    return bridgeCall();
  }

  private void addWith(EmulatedBrowser key, String label) {
    PendingJavaScriptInvocation call = add(label);
    assertTrue(call.getInvocation().getExpression().contains("window.jcustosWebAuthn.create("),
        "the bridge calls navigator.credentials.create through the module");
    answer(call, WebAuthnClientOutcome.OK_PREFIX + key.create(optionsOf(call)));
  }

  /** The text of a span, or "" when it is hidden ({@code $view} finds visible components only). */
  private static String text(String id) {
    return find(Span.class, id).filter(Span::isVisible).map(Span::getText).orElse("");
  }

  private static Button button(String id) {
    return find(Button.class, id).orElseThrow(() -> new AssertionError("no button " + id));
  }

  /** Any component of the UI with the id, visible or not. */
  private static <T extends Component> Optional<T> find(Class<T> type, String id) {
    return descendants(UI.getCurrent())
        .filter(type::isInstance)
        .filter(component -> component.getId().filter(id::equals).isPresent())
        .map(type::cast)
        .findFirst();
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root), root.getChildren().flatMap(
        SecurityKeyManagementPanelBrowserlessTest::descendants));
  }

  private void click(String id) {
    test(button(id)).click();
  }

  private static List<WebAuthnCredentialRecord> keys(KeyManagementFixture fixture) {
    return fixture.keysOf("alice");
  }

  private static String liveSessionRef() {
    return SessionRef.of(VaadinSession.getCurrent().getSession().getId());
  }

  // ---------------------------------------------------------------------------------------

  @Test
  @DisplayName("without a signed-in account nothing can be changed")
  void notSignedIn_offersNothing() {
    open();

    assertEquals("Sign in to manage your security keys.",
        text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertFalse(test(button(SecurityKeyManagementPanel.BTN_ADD_ID)).isUsable());
  }

  @Test
  @DisplayName("the list shows label, kind and use of each key, and the account's standing")
  void list_showsKeysAndStanding() {
    fixture.grant("alice", KeyManagementFixture.OFFICE);
    WebAuthnCredentialRecord key = fixture.register("alice", newKey());
    signInWithPasswordNow();

    SecurityKeyManagementPanel panel = open();

    assertEquals("Security keys", $view(H3.class).id(SecurityKeyManagementPanel.TITLE_ID).getText());
    assertEquals("Security key",
        text(SecurityKeyManagementPanel.LABEL_ID_PREFIX + key.keyRef()));
    String details = text(SecurityKeyManagementPanel.DETAILS_ID_PREFIX + key.keyRef());
    assertTrue(details.startsWith("Device-bound security key"), details);
    assertTrue(details.contains("Not used yet"), details);
    assertTrue(text(SecurityKeyManagementPanel.STATUS_ID)
        .startsWith("1 of 2 required security keys are registered."),
        text(SecurityKeyManagementPanel.STATUS_ID));
    assertInstanceOf(AccountKeyStatus.UnderProvisioned.class,
        panel.accountKeys().orElseThrow().status().orElseThrow());
    assertFalse(text(SecurityKeyManagementPanel.DETAILS_ID_PREFIX + key.keyRef())
        .contains(key.credentialId().toBase64Url()), "no credential id on the page");
  }

  @Test
  @DisplayName("adding the first of two keys asks for the second at once; the second completes it")
  void addTwoKeys_withTwoKeyGuidance() {
    fixture.grant("alice", KeyManagementFixture.OFFICE);
    signInWithPasswordNow();
    SecurityKeyManagementPanel panel = open();
    assertTrue(text(SecurityKeyManagementPanel.STATUS_ID).startsWith("Your role requires 2"),
        text(SecurityKeyManagementPanel.STATUS_ID));

    EmulatedBrowser first = newKey();
    addWith(first, "Nitrokey A");

    assertEquals(1, keys(fixture).size());
    assertEquals("Nitrokey A", keys(fixture).getFirst().label(), "the label typed is stored");
    assertEquals("The security key was registered.", text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertEquals("Register another security key now - a different one. Your role requires 1 "
        + "more.", text(SecurityKeyManagementPanel.GUIDANCE_ID),
        "Architecture 5.1: the second key at once");
    SecurityKeyRegistered registered = audit.all(SecurityKeyRegistered.class).getFirst();
    assertEquals(liveSessionRef(), registered.sessionRef());

    // SC049: the second key needs a proof of a second factor - the step-up with the first key
    test($view(TextField.class).id(SecurityKeyManagementPanel.TF_NEW_LABEL_ID))
        .setValue("Nitrokey B");
    click(SecurityKeyManagementPanel.BTN_ADD_ID);
    assertEquals("Confirm with one of your security keys first.",
        text(SecurityKeyManagementPanel.MESSAGE_ID), "the password alone adds no further key");
    assertEquals(1, keys(fixture).size());
    assertTrue(button(SecurityKeyManagementPanel.BTN_CONFIRM_WITH_KEY_ID).isVisible());
    click(SecurityKeyManagementPanel.BTN_CONFIRM_WITH_KEY_ID);
    answerWithKey(bridgeCall(), first);

    addWith(newKey(), "Nitrokey B");

    assertEquals(2, keys(fixture).size());
    assertEquals("", text(SecurityKeyManagementPanel.GUIDANCE_ID), "nothing more is needed");
    assertEquals("", text(SecurityKeyManagementPanel.STATUS_ID), "the requirement is met");
    assertEquals(2, panel.accountKeys().orElseThrow().keys().size());
    assertEquals("Nitrokey B", text(SecurityKeyManagementPanel.LABEL_ID_PREFIX
        + keys(fixture).get(1).keyRef()));
  }

  @Test
  @DisplayName("a key the authenticator already holds for the account is reported, not stored")
  void sameKeyTwice_isReported() {
    fixture.grant("alice", KeyManagementFixture.OFFICE);
    signInWithPasswordNow();
    open();

    PendingJavaScriptInvocation call = add("");
    answer(call, WebAuthnClientOutcome.ERROR_PREFIX + "invalid-state");

    assertEquals(SecurityKeyMessages.ALREADY_REGISTERED.fallback(),
        text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertTrue(keys(fixture).isEmpty());
  }

  @Test
  @DisplayName("an invalid label is refused before the browser is asked")
  void invalidLabel_isRefusedFirst() {
    signInWithPasswordNow();
    open();

    test($view(TextField.class).id(SecurityKeyManagementPanel.TF_NEW_LABEL_ID))
        .setValue("line\nbreak");
    click(SecurityKeyManagementPanel.BTN_ADD_ID);

    assertEquals("Use 1 to 64 characters without line breaks.",
        text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertTrue(UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations().stream()
        .noneMatch(call -> call.getInvocation().getExpression().contains("jcustosWebAuthn")));
  }

  @Test
  @DisplayName("a registration without a fresh proof asks to sign in again")
  void registrationWithoutFreshProof_asksToSignInAgain() {
    signIn(AuthenticationProof.password(Instant.now().minus(Duration.ofMinutes(30))),
        Clock.fixed(Instant.now().minus(Duration.ofMinutes(30)), ZoneOffset.UTC));
    open();

    click(SecurityKeyManagementPanel.BTN_ADD_ID);

    assertEquals("Sign in again to change your security keys.",
        text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertFalse(button(SecurityKeyManagementPanel.BTN_CONFIRM_WITH_KEY_ID).isVisible(),
        "without a key there is nothing to confirm with");
    assertTrue(keys(fixture).isEmpty());
  }

  @Test
  @DisplayName("rename stores the new label and shows it")
  void rename_storesTheLabel() {
    WebAuthnCredentialRecord key = fixture.register("alice", newKey());
    signInWithPasswordNow();
    open();

    click(SecurityKeyManagementPanel.BTN_RENAME_ID_PREFIX + key.keyRef());
    test($view(TextField.class).id(SecurityKeyManagementPanel.TF_RENAME_ID))
        .setValue("Office key");
    click(SecurityKeyManagementPanel.BTN_SAVE_LABEL_ID);

    assertEquals("Office key", keys(fixture).getFirst().label());
    assertEquals("Office key", text(SecurityKeyManagementPanel.LABEL_ID_PREFIX + key.keyRef()));
  }

  @Test
  @DisplayName("one of two keys is removed; the last required key is refused and stays")
  void removeOneOfTwo_thenLastIsRefused() {
    fixture.grant("alice", KeyManagementFixture.OFFICE);
    WebAuthnCredentialRecord lost = fixture.register("alice", newKey());
    WebAuthnCredentialRecord remaining = fixture.register("alice", newKey());
    signInWithKeyNow();
    open();
    assertEquals("", text(SecurityKeyManagementPanel.STATUS_ID), "two keys meet the rule");

    click(SecurityKeyManagementPanel.BTN_REMOVE_ID_PREFIX + lost.keyRef());
    assertEquals("Remove the security key “Security key”?",
        text(SecurityKeyManagementPanel.CONFIRM_REMOVE_ID));
    click(SecurityKeyManagementPanel.BTN_CONFIRM_REMOVE_ID);

    assertEquals(List.of(remaining.credentialId()),
        keys(fixture).stream().map(WebAuthnCredentialRecord::credentialId).toList());
    assertEquals("The security key was removed.", text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertTrue(text(SecurityKeyManagementPanel.GUIDANCE_ID).startsWith("Register a replacement "
        + "key by "), text(SecurityKeyManagementPanel.GUIDANCE_ID));
    assertTrue(text(SecurityKeyManagementPanel.STATUS_ID)
        .startsWith("1 of 2 required security keys are registered."));
    SecurityKeyAccountState state = fixture.accounts
        .find(TenantId.DEFAULT, SubjectId.of("alice"), RP_ID).orElseThrow();
    assertTrue(state.enrolmentDeadline().orElseThrow().isAfter(Instant.now().plus(Duration.ofDays(6))),
        "the replacement period runs from the removal (S5c hand-over)");
    SecurityKeyRemoved removed = audit.single(SecurityKeyRemoved.class);
    assertEquals(lost.keyRef(), removed.keyRef());
    assertEquals("alice", removed.actor());

    click(SecurityKeyManagementPanel.BTN_REMOVE_ID_PREFIX + remaining.keyRef());
    click(SecurityKeyManagementPanel.BTN_CONFIRM_REMOVE_ID);

    assertEquals("This is the last security key your role requires. It cannot be removed here; "
        + "an administrator can reset your keys.", text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertEquals(1, keys(fixture).size(), "the last required key stays");
    assertTrue(button(SecurityKeyManagementPanel.BTN_REMOVE_ID_PREFIX + remaining.keyRef())
        .isVisible(), "and stays in the list");
    assertEquals(1, audit.all(SecurityKeyRemoved.class).size());
  }

  @Test
  @DisplayName("the last key of a one-key requirement is refused as well")
  void lastKeyOfOneKeyRequirement_isRefused() {
    fixture.grant("alice", KeyManagementFixture.EDITOR);
    WebAuthnCredentialRecord only = fixture.register("alice", newKey());
    signInWithKeyNow();
    open();

    click(SecurityKeyManagementPanel.BTN_REMOVE_ID_PREFIX + only.keyRef());
    click(SecurityKeyManagementPanel.BTN_CONFIRM_REMOVE_ID);

    assertEquals("This is the last security key your role requires. It cannot be removed here; "
        + "an administrator can reset your keys.", text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertEquals(1, keys(fixture).size());
    assertTrue(audit.all(SecurityKeyRemoved.class).isEmpty());
  }

  @Test
  @DisplayName("a removal without a fresh second factor is confirmed with a key, then carried out")
  void removalWithoutFreshProof_isConfirmedWithAKey() {
    EmulatedBrowser kept = newKey();
    WebAuthnCredentialRecord keptKey = fixture.register("alice", kept);
    WebAuthnCredentialRecord lost = fixture.register("alice", newKey());
    signInWithPasswordNow();
    open();

    click(SecurityKeyManagementPanel.BTN_REMOVE_ID_PREFIX + lost.keyRef());
    click(SecurityKeyManagementPanel.BTN_CONFIRM_REMOVE_ID);

    assertEquals("Confirm with one of your security keys first.",
        text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertEquals(2, keys(fixture).size(), "the password alone removes nothing");
    assertTrue(button(SecurityKeyManagementPanel.BTN_CONFIRM_WITH_KEY_ID).isVisible());

    click(SecurityKeyManagementPanel.BTN_CONFIRM_WITH_KEY_ID);
    PendingJavaScriptInvocation call = bridgeCall();
    assertTrue(call.getInvocation().getExpression().contains("window.jcustosWebAuthn.get("));
    answerWithKey(call, kept);

    assertEquals(List.of(keptKey.credentialId()),
        keys(fixture).stream().map(WebAuthnCredentialRecord::credentialId).toList(),
        "the pending removal is carried out after the confirmation");
    assertEquals(1, audit.all(StepUpSatisfied.class).size());
    assertEquals(1, audit.all(SecurityKeyRemoved.class).size());
    assertEquals("The security key was removed.", text(SecurityKeyManagementPanel.MESSAGE_ID));
  }

  @Test
  @DisplayName("the texts come from the application's translations")
  void germanTexts_comeFromTheBundle() {
    fixture.grant("alice", KeyManagementFixture.EDITOR);
    WebAuthnCredentialRecord only = fixture.register("alice", newKey());
    signInWithKeyNow();
    UI.getCurrent().setLocale(Locale.GERMAN);
    open();

    click(SecurityKeyManagementPanel.BTN_REMOVE_ID_PREFIX + only.keyRef());
    click(SecurityKeyManagementPanel.BTN_CONFIRM_REMOVE_ID);

    assertEquals("Sicherheitsschlüssel",
        $view(H3.class).id(SecurityKeyManagementPanel.TITLE_ID).getText());
    assertEquals("Dies ist der letzte Sicherheitsschlüssel, den Ihre Rolle verlangt. Er kann hier "
        + "nicht entfernt werden; ein Administrator kann Ihre Schlüssel zurücksetzen.",
        text(SecurityKeyManagementPanel.MESSAGE_ID));
  }

  // ---------------------------------------------------------------------------------------
  // SC004: after the enrolment period

  /** Moves the enrolment period of {@code user} into the past - it ended 30 days ago. */
  private void periodEnded(String user) {
    SubjectId subject = SubjectId.of(user);
    SecurityKeyAccountState state = fixture.accounts.find(TenantId.DEFAULT, subject, RP_ID)
        .orElseThrow();
    Instant ended = Instant.now().minus(Duration.ofDays(30));
    assertTrue(fixture.accounts.update(state,
        state.withRequirement(ended.minus(Duration.ofDays(7)), ended)).isSuccess());
  }

  @Test
  @DisplayName("SC004: never enrolled, period ended - no add button, the overdue text, nothing "
      + "registered")
  void overdueWithoutKeys_offersNoRegistration() {
    fixture.grant("alice", KeyManagementFixture.OFFICE);
    periodEnded("alice");
    signInWithPasswordNow();
    open();

    assertEquals("The period to register the required security keys has ended. An "
        + "administrator can restore your access.", text(SecurityKeyManagementPanel.STATUS_ID));
    assertFalse(test(button(SecurityKeyManagementPanel.BTN_ADD_ID)).isUsable(),
        "only an enrolment link registers the first key");
    assertTrue(keys(fixture).isEmpty());
  }

  @Test
  @DisplayName("SC004: one of two keys, period ended - adding asks for a key first, the "
      + "password is not enough")
  void overdueWithOneKey_asksForAKeyProof() {
    fixture.grant("alice", KeyManagementFixture.OFFICE);
    fixture.register("alice", newKey());
    periodEnded("alice");
    signInWithPasswordNow();
    open();

    assertEquals("1 of 2 required security keys are registered, and the period to register "
        + "them has ended. Confirm with one of your keys, then register the missing ones.",
        text(SecurityKeyManagementPanel.STATUS_ID));
    assertTrue(test(button(SecurityKeyManagementPanel.BTN_ADD_ID)).isUsable());

    click(SecurityKeyManagementPanel.BTN_ADD_ID);

    assertEquals("Confirm with one of your security keys first.",
        text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertTrue(button(SecurityKeyManagementPanel.BTN_CONFIRM_WITH_KEY_ID).isVisible());
    assertEquals(1, keys(fixture).size(), "nothing was registered");
  }

  @Test
  @DisplayName("SC004: one of two keys, period ended, signed in with the key - the replacement "
      + "is registered")
  void overdueWithOneKey_keyProof_registers() {
    fixture.grant("alice", KeyManagementFixture.OFFICE);
    fixture.register("alice", newKey());
    periodEnded("alice");
    signInWithKeyNow();
    open();

    addWith(newKey(), "Replacement");

    assertEquals("The security key was registered.", text(SecurityKeyManagementPanel.MESSAGE_ID));
    assertEquals(2, keys(fixture).size());
  }
}
