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

import com.svenruppert.functional.result.Result;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.PendingSecondFactor;
import eu.jsentinel.jcustos.authorization.SecondFactorLogin;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S8 (00.86.00): the states of {@link RecoveryCodesPanel} and {@link RecoveryCodeSecondFactor}
 * - what the constructors show before anything is attached, the message each action leaves
 * behind, the codes taken off the page on detach, and the answers to a service that fails,
 * throttles or cannot decide. Browserless over a real route and the real recovery-code service
 * of {@link RecoveryCodesTestKit}; the failing service is a JDK proxy in front of it. No mocks.
 */
@DisplayName("S8 - recovery code states")
class RecoveryCodesStatesBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");

  /** How the service in front of the kit's answers. */
  private enum Mode { REAL, THROWS, UNAVAILABLE, THROTTLED }

  private RecoveryCodesTestKit kit;
  private Mode mode = Mode.REAL;
  private RecoveryCodeService service;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    kit = new RecoveryCodesTestKit();
    mode = Mode.REAL;
    service = (RecoveryCodeService) Proxy.newProxyInstance(
        RecoveryCodeService.class.getClassLoader(), new Class<?>[] {RecoveryCodeService.class},
        (proxy, method, args) -> switch (mode) {
          case THROWS -> throw new IllegalStateException("store down");
          case UNAVAILABLE -> method.getReturnType() == Result.class
              ? Result.failure(new RecoveryCodeError.Unavailable()) : invoke(method, args);
          case THROTTLED -> method.getReturnType() == Result.class
              ? Result.failure(new RecoveryCodeError.Throttled(Duration.ofMinutes(1)))
              : invoke(method, args);
          case REAL -> invoke(method, args);
        });
    StatesTestView.service = service;
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  private Object invoke(java.lang.reflect.Method method, Object[] args) throws Throwable {
    try {
      return method.invoke(kit.service, args);
    } catch (InvocationTargetException failure) {
      throw failure.getCause();
    }
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  private RecoveryCodesPanel open() {
    UI.getCurrent().navigate(OtherTestView.class);
    UI.getCurrent().navigate(StatesTestView.class);
    return $view(RecoveryCodesPanel.class).single();
  }

  private SessionId currentSession() {
    return VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow();
  }

  private void generate() {
    test($view(Button.class).id(RecoveryCodesPanel.BTN_GENERATE_ID)).click();
  }

  @SuppressWarnings("unchecked")
  private static <T extends Component> T find(Component root, String id) {
    if (root.getId().filter(id::equals).isPresent()) {
      return (T) root;
    }
    return (T) root.getChildren().map(child -> (Component) find(child, id))
        .filter(Objects::nonNull).findFirst().orElse(null);
  }

  @Test
  @DisplayName("the panel as built: texts, styles, codes and message hidden, no count")
  void panelAsBuilt() {
    RecoveryCodesPanel panel = new RecoveryCodesPanel(kit.service);

    assertEquals("Recovery codes", RecoveryCodesStatesBrowserlessTest.<H3>find(panel,
        RecoveryCodesPanel.TITLE_ID).getText());
    Button generate = find(panel, RecoveryCodesPanel.BTN_GENERATE_ID);
    Button done = find(panel, RecoveryCodesPanel.BTN_DONE_ID);
    Div codes = find(panel, RecoveryCodesPanel.CODES_ID);
    Paragraph shownOnce = find(panel, RecoveryCodesPanel.SHOWN_ONCE_ID);
    assertEquals("Create new recovery codes", generate.getText());
    assertEquals("Done", done.getText());
    assertTrue(shownOnce.getText().startsWith("Write these codes down now."));
    assertTrue(generate.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertTrue(codes.hasClassName("recovery-codes"));
    assertFalse(codes.isVisible());
    assertFalse(shownOnce.isVisible());
    assertFalse(done.isVisible());
    assertFalse(find(panel, RecoveryCodesPanel.MESSAGE_ID).isVisible());
    assertFalse(find(panel, RecoveryCodesPanel.REMAINING_ID).isVisible());
    VerticalLayout layout = (VerticalLayout) panel.getChildren().findFirst().orElseThrow();
    assertTrue(layout.hasClassName("recovery-codes-panel"));
    assertFalse(layout.isPadding());
    assertEquals(Optional.empty(), panel.remainingCount());
  }

  @Test
  @DisplayName("refresh: a failing store is reported; signing in enables the button and shows the count")
  void refresh() {
    mode = Mode.THROWS;
    RecoveryCodesPanel panel = open();

    assertEquals("Recovery codes cannot be managed at the moment. Please try again later.",
        $view(Span.class).id(RecoveryCodesPanel.MESSAGE_ID).getText());
    assertEquals(Optional.empty(), panel.remainingCount());

    mode = Mode.REAL;
    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    panel.refresh();
    assertFalse($view(Button.class).id(RecoveryCodesPanel.BTN_GENERATE_ID).isEnabled());

    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    panel.refresh();

    assertTrue($view(Button.class).id(RecoveryCodesPanel.BTN_GENERATE_ID).isEnabled());
    assertEquals(Optional.of(0), panel.remainingCount());
    assertEquals("Unused recovery codes: 0",
        $view(Span.class).id(RecoveryCodesPanel.REMAINING_ID).getText());
    kit.issueFor(ALICE);
    panel.refresh();
    assertEquals(Optional.of(10), panel.remainingCount());
  }

  @Test
  @DisplayName("generate clears the last message; each code is a line of its own; detach takes them off")
  void generateAndDetach() {
    RecoveryCodesPanel panel = open();
    generate();
    Span message = find(panel, RecoveryCodesPanel.MESSAGE_ID);
    assertTrue(message.isVisible(), "a fresh proof is asked for first");
    kit.freshProof(currentSession(), ALICE);

    generate();

    assertFalse(message.isVisible());
    assertEquals("", message.getText());
    Div codes = $view(Div.class).id(RecoveryCodesPanel.CODES_ID);
    assertEquals(10, codes.getChildren().count());
    assertTrue(codes.getChildren().allMatch(line -> line.hasClassName(
        RecoveryCodesPanel.CODE_CLASS)));
    assertTrue($view(Button.class).id(RecoveryCodesPanel.BTN_DONE_ID).isVisible());

    test($view(Button.class).id(RecoveryCodesPanel.BTN_DONE_ID)).click();
    assertTrue($view(Component.class).withId(RecoveryCodesPanel.BTN_DONE_ID).all().isEmpty(),
        "Done hides itself");

    generate();
    Div shown = find(panel, RecoveryCodesPanel.CODES_ID);
    assertEquals(10, shown.getChildren().count());
    UI.getCurrent().navigate(OtherTestView.class);

    assertFalse(panel.isAttached());
    assertEquals(0, shown.getChildren().count(), "detaching takes the codes off the page");
    assertFalse(shown.isVisible());
  }

  @Test
  @DisplayName("generate reports a lost sign-in, a failing service and a service that cannot decide")
  void generateRefusals() {
    RecoveryCodesPanel panel = open();
    kit.freshProof(currentSession(), ALICE);
    Span message = find(panel, RecoveryCodesPanel.MESSAGE_ID);

    mode = Mode.THROWS;
    generate();
    assertEquals("Recovery codes cannot be managed at the moment. Please try again later.",
        message.getText());

    mode = Mode.REAL;
    generate();
    assertFalse(message.isVisible());
    mode = Mode.UNAVAILABLE;
    generate();
    assertTrue(message.isVisible());
    assertEquals("Recovery codes cannot be managed at the moment. Please try again later.",
        message.getText());

    mode = Mode.REAL;
    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    panel.generate();
    assertEquals("Sign in to manage your recovery codes.", message.getText());

    UI.getCurrent().setLocale(Locale.GERMAN);
    assertEquals("Melden Sie sich an, um Ihre Wiederherstellungscodes zu verwalten.",
        message.getText());
  }

  @Test
  @DisplayName("the recovery-code factor as built; it completes a live login and reports refusals")
  void secondFactor() {
    IssuedRecoveryCodes issued = kit.issueFor(ALICE);
    String first = new String(issued.codes().get(0).asChars());
    String second = new String(issued.codes().get(1).asChars());
    PendingSecondFactor pending = SecondFactorLogin.begin("alice",
        Set.of(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE), SecondFactorLogin.DEFAULT_TIMEOUT)
        .getOrThrow();
    List<AuthenticationProof> completed = new ArrayList<>();
    RecoveryCodeSecondFactor factor = new RecoveryCodeSecondFactor(service, pending,
        completed::add, (method, failure) -> failure, redemption -> { });

    TextField code = find(factor, RecoveryCodeSecondFactor.TF_CODE_ID);
    Button confirm = find(factor, RecoveryCodeSecondFactor.BTN_CONFIRM_ID);
    Span message = find(factor, RecoveryCodeSecondFactor.MESSAGE_ID);
    assertEquals("Recovery code", code.getLabel());
    assertEquals("Confirm", confirm.getText());
    assertEquals("100%", code.getWidth());
    assertEquals("off", code.getElement().getAttribute("autocomplete"));
    assertTrue(confirm.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertFalse(message.isVisible());
    VerticalLayout layout = (VerticalLayout) code.getParent().orElseThrow();
    assertTrue(layout.hasClassName("recovery-code-second-factor"));
    assertFalse(layout.isPadding());
    UI.getCurrent().add(factor);

    mode = Mode.THROWS;
    code.setValue(first);
    factor.confirm();
    assertEquals("The recovery code cannot be checked at the moment. Please try again later.",
        message.getText());
    mode = Mode.THROTTLED;
    code.setValue(first);
    factor.confirm();
    assertEquals("Too many attempts. Please try again later.", message.getText());
    mode = Mode.UNAVAILABLE;
    code.setValue(first);
    factor.confirm();
    assertEquals("The recovery code cannot be checked at the moment. Please try again later.",
        message.getText());
    UI.getCurrent().setLocale(Locale.GERMAN);
    assertEquals("Der Wiederherstellungscode kann derzeit nicht geprüft werden. Bitte versuchen "
        + "Sie es später erneut.", message.getText());
    assertEquals("Bestätigen", confirm.getText());

    mode = Mode.REAL;
    code.setValue(second);
    factor.confirm();

    assertEquals(1, completed.size(), "the live login is completed with the code");
    assertEquals(9, kit.service.remaining(pending.tenant(), ALICE));
  }

  /** The account page of these tests. */
  @Route("test/s8-recovery-code-states")
  public static class StatesTestView extends Div {
    static RecoveryCodeService service;

    public StatesTestView() {
      add(new RecoveryCodesPanel(service));
    }
  }

  /** Another page, to leave the account page. */
  @Route("test/s8-recovery-code-other")
  public static class OtherTestView extends Div {
  }
}
