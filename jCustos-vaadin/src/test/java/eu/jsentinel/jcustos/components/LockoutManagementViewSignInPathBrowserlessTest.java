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
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.grid.GridTester;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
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
import java.util.List;
import java.util.Locale;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S3 (WebAuthn-6, Architecture 7.1 of 00.86.00): the locked-accounts view over the combined
 * administration of {@link SignInPathPolicies} - the column "Sign-in path", its translated
 * names, and an Unlock button that lifts the path of its row only. Real policies, the in-memory
 * SPI fakes of {@code jCustos-test} and Vaadin's {@code DefaultI18NProvider}; no mocks.
 */
@DisplayName("S3 - LockoutManagementView: sign-in path column and unlock per path")
class LockoutManagementViewSignInPathBrowserlessTest extends BrowserlessTest {

  private static final Instant T0 = Instant.parse("2026-12-13T09:00:00Z");
  private static final Clock CLOCK = Clock.fixed(T0, ZoneOffset.UTC);
  private static final int THRESHOLD = LoginAttemptConfiguration.defaults().failureThreshold();

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final SignInPathPolicies policies = SignInPathPolicies.builder(
          new InMemoryLoginAttemptPolicy(LoginAttemptConfiguration.defaults(), CLOCK, audit))
      .clock(CLOCK)
      .auditService(audit)
      .build();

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

  private void lock(String user, SignInPath path) {
    for (int i = 0; i < THRESHOLD; i++) {
      LoginAttemptContext guess = new LoginAttemptContext(user, "198.51.100." + (i + 1), null, T0);
      assertTrue(policies.admit(path, guess, TenantId.DEFAULT, SubjectId.of(user)).admitted());
      policies.recordFailure(path, guess);
    }
  }

  private SignInPathDecision signIn(String user, SignInPath path) {
    LoginAttemptContext attempt = new LoginAttemptContext(user, "192.0.2.10", null, T0);
    SignInPathDecision admitted = policies.admit(path, attempt, TenantId.DEFAULT,
        SubjectId.of(user));
    return admitted.admitted()
        ? policies.confirmSuccess(path, attempt, TenantId.DEFAULT, SubjectId.of(user))
        : admitted;
  }

  private LockoutManagementView attached(Locale locale) {
    UI.getCurrent().setLocale(locale);
    // a single-tenant application: the explicit scope that accepts the default tenant (SC013)
    LockoutManagementView view = new LockoutManagementView(policies.administration(),
        SecuredVisibility.Requirement.none(), SessionManagementScope.currentTenantAllowingDefault());
    UI.getCurrent().add(view);
    return view;
  }

  private static List<String> headers(GridTester<Grid<LockoutInfo>, LockoutInfo> grid) {
    return IntStream.range(0, 9).mapToObj(grid::getHeaderCell).toList();
  }

  private static int accountRow(GridTester<Grid<LockoutInfo>, LockoutInfo> grid, String user,
                                SignInPath path) {
    return IntStream.range(0, grid.size())
        .filter(row -> grid.getRow(row).scope() == LockoutInfo.Scope.ACCOUNT
            && grid.getRow(row).userName().equals(user)
            && grid.getRow(row).path() == path)
        .findFirst()
        .orElseThrow(() -> new AssertionError("no account row for " + user + " on " + path));
  }

  @Test
  @DisplayName("English: the path column follows the scope and names each path")
  void pathColumnInEnglish() {
    lock("alice", SignInPath.PASSWORD);
    lock("alice", SignInPath.TOTP);
    lock("alice", SignInPath.SECURITY_KEY);
    LockoutManagementView view = attached(Locale.ENGLISH);
    var grid = test(view.grid());

    assertEquals(List.of("Scope", "Sign-in path", "Tenant", "User", "Address", "Failures",
        "Locked until", "Level", "Action"), headers(grid));
    assertEquals("Password", grid.getCellText(accountRow(grid, "alice", SignInPath.PASSWORD), 1));
    assertEquals("TOTP", grid.getCellText(accountRow(grid, "alice", SignInPath.TOTP), 1));
    assertEquals("Security key",
        grid.getCellText(accountRow(grid, "alice", SignInPath.SECURITY_KEY), 1));
    assertEquals("Recovery code", view.pathName(SignInPath.RECOVERY_CODE));
    assertEquals("Enrolment link", view.pathName(SignInPath.ENROLMENT_LINK));
  }

  @Test
  @DisplayName("German: the header and the path names come from the translations")
  void pathColumnInGerman() {
    lock("alice", SignInPath.TOTP);
    LockoutManagementView view = attached(Locale.GERMAN);
    var grid = test(view.grid());

    assertEquals("Anmeldeweg", grid.getHeaderCell(1));
    assertEquals("Einmalkennwort (TOTP)",
        grid.getCellText(accountRow(grid, "alice", SignInPath.TOTP), 1));
    assertEquals(List.of("Passwort", "Sicherheitsschlüssel", "Einmalkennwort (TOTP)",
        "Wiederherstellungscode", "Einrichtungslink"),
        List.of(SignInPath.values()).stream().map(view::pathName).toList());
  }

  @Test
  @DisplayName("Unlock on the TOTP row lifts TOTP only; the password lockout stays")
  void unlockLiftsTheRowsPathOnly() {
    lock("alice", SignInPath.PASSWORD);
    lock("alice", SignInPath.TOTP);
    bindOperator();
    LockoutManagementView view = attached(Locale.ENGLISH);
    var grid = test(view.grid());

    test((Button) grid.getCellComponent(accountRow(grid, "alice", SignInPath.TOTP), "action"))
        .click();

    assertTrue(view.statusText().matches("Unlocked; [1-9][0-9]* counter\\(s\\) reset\\."),
        view.statusText());
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn("alice", SignInPath.TOTP));
    assertInstanceOf(SignInPathDecision.LockedOut.class, signIn("alice", SignInPath.PASSWORD));
    assertTrue(IntStream.range(0, grid.size())
        .noneMatch(row -> grid.getRow(row).path() == SignInPath.TOTP), "the grid was refreshed");
    accountRow(grid, "alice", SignInPath.PASSWORD);
    assertEquals(List.of("jcustos:login-lockout:totp"), audit.events().stream()
        .filter(RoleRevoked.class::isInstance).map(RoleRevoked.class::cast)
        .map(RoleRevoked::role).toList());
  }

  @Test
  @DisplayName("the plain administration of one password policy shows no path column")
  void singlePolicyHasNoPathColumn() {
    InMemoryLoginAttemptPolicy single = new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.defaults(), CLOCK, audit);
    UI.getCurrent().setLocale(Locale.ENGLISH);
    LockoutManagementView view = new LockoutManagementView(single,
        SecuredVisibility.Requirement.none(), SessionManagementScope.currentTenantAllowingDefault());
    UI.getCurrent().add(view);

    assertEquals(8, view.grid().getColumns().size());
    assertEquals("Scope", test(view.grid()).getHeaderCell(0));
    assertEquals("Tenant", test(view.grid()).getHeaderCell(1));
  }
}
