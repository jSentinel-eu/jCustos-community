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
package eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.RecoveryCodesGenerated;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S8 (00.86.00, Architecture 3.2, 4.4, 7.1): the {@link RecoveryCodesPanel} on the account page
 * - shown once, a new generation retires the old one, a fresh proof first, no codes for an
 * account with a hardware requirement, translations. Browserless over a real route and the real
 * recovery-code service of {@link RecoveryCodesTestKit}. No mocks.
 */
@DisplayName("S8 - RecoveryCodesPanel")
class RecoveryCodesPanelBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");

  private RecoveryCodesTestKit kit;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    kit = new RecoveryCodesTestKit();
    RecoveryCodesTestView.service = kit.service;
    RecoveryCodesTestView.freshProofRequests.clear();
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  private void open() {
    UI.getCurrent().navigate(RecoveryCodesTestView.class);
  }

  private SessionId currentSession() {
    return VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow();
  }

  private void generate() {
    test($view(Button.class).id(RecoveryCodesPanel.BTN_GENERATE_ID)).click();
  }

  private List<String> shownCodes() {
    return $view(Div.class).id(RecoveryCodesPanel.CODES_ID).getChildren()
        .map(child -> ((Span) child).getText()).toList();
  }

  private String text(String id) {
    return $view(Span.class).id(id).getText();
  }

  private boolean visible(String id) {
    return !$view(com.vaadin.flow.component.Component.class).withId(id).all().isEmpty();
  }

  @Test
  @DisplayName("without a fresh proof no codes are created; the panel says so and calls the step-up hook")
  void freshProofFirst() {
    open();
    assertEquals("Unused recovery codes: 0", text(RecoveryCodesPanel.REMAINING_ID));

    generate();

    assertEquals("Confirm your sign-in with a second factor first, then create the codes.",
        text(RecoveryCodesPanel.MESSAGE_ID));
    assertEquals(1, RecoveryCodesTestView.freshProofRequests.size());
    assertFalse(visible(RecoveryCodesPanel.CODES_ID));
    assertEquals(0, kit.service.remaining(TenantId.DEFAULT, ALICE));
  }

  @Test
  @DisplayName("the codes are shown once: listed with the note, gone after Done; the count stays")
  void shownOnce() {
    open();
    kit.freshProof(currentSession(), ALICE);

    generate();

    List<String> codes = shownCodes();
    assertEquals(10, codes.size());
    assertTrue(codes.stream().allMatch(code -> code.matches("[0-9A-Z]{4}(-[0-9A-Z]{4}){3}")));
    assertTrue(visible(RecoveryCodesPanel.SHOWN_ONCE_ID));
    assertTrue($view(Paragraph.class).id(RecoveryCodesPanel.SHOWN_ONCE_ID).getText()
        .startsWith("Write these codes down now."));
    assertEquals("Unused recovery codes: 10", text(RecoveryCodesPanel.REMAINING_ID));
    assertEquals(1, kit.audit.all(RecoveryCodesGenerated.class).size());

    test($view(Button.class).id(RecoveryCodesPanel.BTN_DONE_ID)).click();

    assertFalse(visible(RecoveryCodesPanel.CODES_ID));
    assertFalse(visible(RecoveryCodesPanel.SHOWN_ONCE_ID));
    assertEquals("Unused recovery codes: 10", text(RecoveryCodesPanel.REMAINING_ID));
  }

  @Test
  @DisplayName("a new generation replaces the codes on the page and retires the old ones")
  void newGenerationRetiresTheOld() {
    open();
    kit.freshProof(currentSession(), ALICE);
    generate();
    List<String> first = shownCodes();

    generate();

    List<String> second = shownCodes();
    assertEquals(10, second.size());
    assertNotEquals(first, second);
    RecoveryCodeService service = kit.service;
    assertInstanceOf(RecoveryCodeError.Rejected.class, service.redeem(TenantId.DEFAULT, ALICE,
            LoginAttemptContext.now("alice", "198.51.100.7", null),
            SecretValue.ofString(first.getFirst()))
        .fold(ok -> null, error -> error));
    assertTrue(service.redeem(TenantId.DEFAULT, ALICE,
        LoginAttemptContext.now("alice", "198.51.100.7", null),
        SecretValue.ofString(second.getFirst())).isSuccess());
  }

  @Test
  @DisplayName("SC109, SC183: a throttled new generation (the fourth within the hour) says so, not that the codes are unavailable")
  void throttledGeneration() {
    RecoveryCodesTestView.service = kit.service.withAbuseDetection(
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), kit.audit));
    open();
    kit.freshProof(currentSession(), ALICE);
    for (int i = 0; i < 3; i++) {
      generate();
    }
    List<String> lastShown = shownCodes();
    assertEquals(10, lastShown.size());

    generate();

    assertEquals("Too many attempts. Please try again later.",
        text(RecoveryCodesPanel.MESSAGE_ID));
    assertEquals(3, kit.audit.all(RecoveryCodesGenerated.class).size());
    assertEquals(10, kit.service.remaining(TenantId.DEFAULT, ALICE),
        "the throttled request leaves the last generation open");
  }

  @Test
  @DisplayName("an account with a hardware requirement gets no codes; the button disappears")
  void hardwareRequirement() {
    kit.hardware.add(ALICE);
    open();
    kit.freshProof(currentSession(), ALICE);

    generate();

    assertEquals("Recovery codes are not available for this account. An administrator restores "
        + "access if your keys are lost.", text(RecoveryCodesPanel.MESSAGE_ID));
    assertFalse(visible(RecoveryCodesPanel.BTN_GENERATE_ID));
    assertFalse(visible(RecoveryCodesPanel.CODES_ID));
  }

  @Test
  @DisplayName("without a signed-in account the panel offers nothing")
  void notSignedIn() {
    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    open();

    assertEquals("Sign in to manage your recovery codes.", text(RecoveryCodesPanel.MESSAGE_ID));
    assertFalse($view(Button.class).id(RecoveryCodesPanel.BTN_GENERATE_ID).isEnabled());
    assertFalse(visible(RecoveryCodesPanel.REMAINING_ID));
  }

  @Test
  @DisplayName("German from translations_de.properties, and the open panel follows UI.setLocale")
  void translations() {
    UI.getCurrent().setLocale(Locale.GERMAN);
    open();

    assertEquals("Wiederherstellungscodes", $view(com.vaadin.flow.component.html.H3.class)
        .id(RecoveryCodesPanel.TITLE_ID).getText());
    assertEquals("Ungenutzte Wiederherstellungscodes: 0", text(RecoveryCodesPanel.REMAINING_ID));
    assertEquals("Neue Wiederherstellungscodes erzeugen",
        $view(Button.class).id(RecoveryCodesPanel.BTN_GENERATE_ID).getText());

    UI.getCurrent().setLocale(Locale.ENGLISH);
    assertEquals("Recovery codes", $view(com.vaadin.flow.component.html.H3.class)
        .id(RecoveryCodesPanel.TITLE_ID).getText());
  }

  /** The account page of the tests. */
  @Route("test/s8-recovery-codes")
  public static class RecoveryCodesTestView extends Div {
    static RecoveryCodeService service;
    static final List<RecoveryCodeError.FreshProofRequired> freshProofRequests =
        new ArrayList<>();

    public RecoveryCodesTestView() {
      add(new RecoveryCodesPanel(service) {
        @Override
        protected void onFreshProofRequired(RecoveryCodeError.FreshProofRequired required) {
          freshProofRequests.add(required);
        }
      });
    }
  }
}
