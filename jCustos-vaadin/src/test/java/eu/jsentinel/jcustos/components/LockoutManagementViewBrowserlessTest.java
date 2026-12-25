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
package eu.jsentinel.jcustos.components;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.grid.GridTester;
import com.vaadin.flow.component.html.H1;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB07: what an administrator sees in the locked-accounts view - the layout, every cell of a
 * lockout row, the Unlock button and the texts in the UI's language, which follow a locale
 * change. No mocks: a real {@link InMemoryLoginAttemptPolicy}, the in-memory SPI fakes of
 * {@code jCustos-test} and Vaadin's own {@code DefaultI18NProvider} over the test bundles.
 */
@DisplayName("LockoutManagementView - rendered cells, headers, Unlock button and translated texts")
class LockoutManagementViewBrowserlessTest extends BrowserlessTest {

  private static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(
      LoginAttemptConfiguration.defaults(), Clock.fixed(T0, ZoneOffset.UTC), audit);

  @BeforeEach
  void signInAdministrator() {
    // SC013: the default scope is the signed-in administrator's tenant, here DEFAULT
    SubjectStores.subjectStore().setCurrentSubject("operator", String.class);
  }

  @AfterEach
  void resetSecurityState() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  private static void bindOperator() {
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    JCustosServiceResolver.setAuthorizationService(new FakeAuthorizationService<String>());
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    subjectStore.setCurrentSubject("operator", String.class);
    SubjectStores.setSubjectStore(subjectStore);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
  }

  private void lock(String user) {
    for (int i = 0; i < LoginAttemptConfiguration.defaults().failureThreshold(); i++) {
      LoginAttemptContext guess = new LoginAttemptContext(user, "198.51.100." + (i + 1), null, T0);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess));
      policy.recordFailure(guess);
    }
  }

  private LockoutManagementView attached(Locale locale) {
    UI.getCurrent().setLocale(locale);
    // a single-tenant application: the explicit scope that accepts the default tenant (SC013)
    LockoutManagementView view = new LockoutManagementView(policy,
        SecuredVisibility.Requirement.none(), SessionManagementScope.currentTenantAllowingDefault());
    UI.getCurrent().add(view);
    return view;
  }

  private static List<Component> children(LockoutManagementView view) {
    VerticalLayout root = assertInstanceOf(VerticalLayout.class,
        view.getChildren().findFirst().orElseThrow());
    return root.getChildren().toList();
  }

  private static String title(LockoutManagementView view) {
    return assertInstanceOf(H1.class, children(view).get(0)).getText();
  }

  private static List<String> headers(GridTester<Grid<LockoutInfo>, LockoutInfo> grid) {
    return IntStream.range(0, 8).mapToObj(grid::getHeaderCell).toList();
  }

  private static int accountRow(GridTester<Grid<LockoutInfo>, LockoutInfo> grid, String user) {
    return IntStream.range(0, grid.size())
        .filter(row -> grid.getRow(row).scope() == LockoutInfo.Scope.ACCOUNT
            && grid.getRow(row).userName().equals(user))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no account row for " + user));
  }

  @Test
  @DisplayName("English: heading, explanation, status line and grid, full size, under the view's CSS class")
  void layoutInEnglish() {
    LockoutManagementView view = attached(Locale.ENGLISH);
    VerticalLayout root = assertInstanceOf(VerticalLayout.class,
        view.getChildren().findFirst().orElseThrow());

    assertTrue(root.hasClassName("lockout-management-view"));
    assertEquals("100%", root.getWidth());
    assertEquals("100%", root.getHeight());
    List<Component> children = children(view);
    assertEquals(5, children.size(), String.valueOf(children));
    assertEquals("Locked Accounts", title(view));
    assertTrue(assertInstanceOf(Paragraph.class, children.get(1)).getText()
        .startsWith("Login lockouts in force in your tenant."));
    assertEquals("", assertInstanceOf(Span.class, children.get(2)).getText());
    assertEquals(view.grid(), children.get(3));
    assertFalse(children.get(4).isVisible(), "the notice is shown only when needed (SC013)");
    assertEquals("100%", view.grid().getWidth());
    assertEquals("100%", view.grid().getHeight());
    assertEquals(List.of("Scope", "Tenant", "User", "Address", "Failures", "Locked until",
        "Level", "Action"), headers(test(view.grid())));
  }

  @Test
  @DisplayName("every cell of a lockout row shows the lockout; Unlock is a small error button")
  void cellsShowTheLockout() {
    lock("admin");
    LockoutManagementView view = attached(Locale.ENGLISH);
    var grid = test(view.grid());
    int row = accountRow(grid, "admin");
    LockoutInfo info = grid.getRow(row);

    assertEquals("ACCOUNT", grid.getCellText(row, 0));
    assertEquals(info.tenant().value(), grid.getCellText(row, 1));
    assertEquals("admin", grid.getCellText(row, 2));
    assertEquals(info.address(), grid.getCellText(row, 3));
    assertEquals(Integer.toString(LoginAttemptConfiguration.defaults().failureThreshold()),
        grid.getCellText(row, 4));
    assertEquals(DateTimeFormatter.ISO_INSTANT.format(
            T0.plus(LoginAttemptConfiguration.defaults().initialLockout())),
        grid.getCellText(row, 5));
    assertEquals(Integer.toString(info.lockoutLevel()), grid.getCellText(row, 6));
    Button unlock = (Button) grid.getCellComponent(row, "action");
    assertEquals("Unlock", unlock.getText());
    assertTrue(unlock.getThemeNames().containsAll(List.of("error", "small")),
        String.valueOf(unlock.getThemeNames()));
  }

  @Test
  @DisplayName("clicking Unlock lifts the lockout and the status line names the counters reset")
  void clickUnlocksAndReportsTheOutcome() {
    lock("admin");
    bindOperator();
    LockoutManagementView view = attached(Locale.ENGLISH);
    var grid = test(view.grid());

    test((Button) grid.getCellComponent(accountRow(grid, "admin"), "action")).click();

    assertTrue(view.statusText().matches("Unlocked; [1-9][0-9]* counter\\(s\\) reset\\."),
        view.statusText());
    assertEquals(view.statusText(),
        assertInstanceOf(Span.class, children(view).get(2)).getText());
    assertTrue(IntStream.range(0, grid.size())
        .noneMatch(row -> grid.getRow(row).userName().equals("admin")));
  }

  @Test
  @DisplayName("German UI: heading, column headers and the Unlock caption come from the translations")
  void textsInGerman() {
    lock("admin");
    LockoutManagementView view = attached(Locale.GERMAN);
    var grid = test(view.grid());

    assertEquals("Gesperrte Konten", title(view));
    assertEquals("Sperren Ihres Mandanten nach fehlgeschlagenen Anmeldungen.",
        assertInstanceOf(Paragraph.class, children(view).get(1)).getText());
    assertEquals(List.of("Bereich", "Mandant", "Benutzer", "Adresse", "Fehlversuche",
        "Gesperrt bis", "Stufe", "Aktion"), headers(grid));
    assertEquals("Entsperren",
        ((Button) grid.getCellComponent(accountRow(grid, "admin"), "action")).getText());
  }

  @Test
  @DisplayName("the texts follow UI.setLocale after the view is shown")
  void textsFollowALocaleChange() {
    LockoutManagementView view = attached(Locale.ENGLISH);
    assertEquals("Locked Accounts", title(view));

    UI.getCurrent().setLocale(Locale.GERMAN);

    assertEquals("Gesperrte Konten", title(view));
    assertEquals("Bereich", test(view.grid()).getHeaderCell(0));
  }
}
