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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.UnlockError;
import eu.jsentinel.jcustos.bruteforce.UnlockOutcome;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.html.H1;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB07 (CWE-645): the "locked accounts" view lists the lockouts of a real
 * {@link InMemoryLoginAttemptPolicy} and lifts them through its {@link LoginAttemptAdministration},
 * attributed to the administrator who clicked; without the permission the handler refuses and
 * audits. No mocks: the fakes of {@code jCustos-test} are real in-memory SPI implementations.
 */
@DisplayName("LockoutManagementView (browserless) - SB07")
class LockoutManagementViewTest {

  private static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");
  private static final PermissionName ADMIN_LOCKOUTS =
      new PermissionName(LoginAttemptAdministration.PERMISSION);

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(
      LoginAttemptConfiguration.defaults(), Clock.fixed(T0, ZoneOffset.UTC), audit);

  @AfterEach
  void resetSecurityState() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  private static void bindSubject(String subject, Set<PermissionName> permissions) {
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    FakeAuthorizationService<String> authz = new FakeAuthorizationService<>();
    authz.putPermissions(subject, permissions);
    JCustosServiceResolver.setAuthorizationService(authz);
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    subjectStore.setCurrentSubject(subject, String.class);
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

  private static LockoutInfo accountRow(LockoutManagementView view, String user) {
    return view.grid().getListDataView().getItems()
        .filter(info -> info.scope() == LockoutInfo.Scope.ACCOUNT && info.userName().equals(user))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no account row for " + user));
  }

  /**
   * SC092: the one refusal of {@code target} among the audited {@code AccessDenied} events - a
   * view whose requirement the subject does not meet also audits its refused listing once.
   */
  static AccessDenied refusalOf(RecordingAuditSink audit, String target) {
    List<AccessDenied> matching = audit.all(AccessDenied.class).stream()
        .filter(denied -> denied.reason().endsWith(" target=" + target))
        .toList();
    assertEquals(1, matching.size(), "one refusal of " + target + ": " + audit.all(AccessDenied.class));
    return matching.getFirst();
  }

  /** The lockout of {@code admin} as the policy lists it, independent of the grid (SC092). */
  private LockoutInfo lockoutOfAdmin() {
    return policy.lockouts(LockoutManagementView.MAX_LISTED_LOCKOUTS).stream()
        .filter(info -> info.scope() == LockoutInfo.Scope.ACCOUNT && info.userName().equals("admin"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("admin is not locked"));
  }

  @Test
  @DisplayName("the grid lists the locked account; Unlock by an administrator with the permission lifts it and is audited under their subject id")
  void adminUnlocksTheLockedAccount() {
    lock("admin");
    lock("bob");
    bindSubject("operator", Set.of(ADMIN_LOCKOUTS));
    LockoutManagementView view = new LockoutManagementView(policy,
        SecuredVisibility.Requirement.permission(ADMIN_LOCKOUTS),
        SessionManagementScope.currentTenantAllowingDefault());
    LockoutInfo admin = accountRow(view, "admin");
    assertEquals(T0.plus(LoginAttemptConfiguration.defaults().initialLockout()), admin.lockedUntil());

    Optional<Result<UnlockOutcome, UnlockError>> result = view.unlockIfAllowed(admin);
    view.refresh();

    assertTrue(result.orElseThrow().isSuccess(), String.valueOf(result));
    assertTrue(view.grid().getListDataView().getItems()
        .noneMatch(info -> info.userName().equals("admin")), "admin is no longer listed");
    accountRow(view, "bob");
    assertEquals(LoginAttemptDecision.allowed(),
        policy.peek(new LoginAttemptContext("admin", "192.0.2.10", null, T0)));
    RoleRevoked event = audit.single(RoleRevoked.class);
    assertEquals("admin", event.subjectId());
    assertEquals("operator", event.revokedBy(), "the actor is the administrator who clicked");
    assertTrue(view.statusText().startsWith("Unlocked"), view.statusText());
  }

  @Test
  @DisplayName("SL216: the target of a refused unlock names path, tenant and scope; user name and address are scrubbed")
  void refusalTargetNamesTheLockout() {
    LockoutInfo address = new LockoutInfo(LockoutInfo.Scope.ADDRESS, TenantId.ofExternal("acme"),
        "", "198.51.100.0/24", 20, T0, 1, SignInPath.TOTP);
    LockoutInfo forged = new LockoutInfo(LockoutInfo.Scope.ACCOUNT, TenantId.DEFAULT,
        "eve\nAccessGranted admin", "", 5, T0, 1, SignInPath.PASSWORD);

    assertEquals("totp/acme/address:198.51.100.0/24", LockoutManagementView.targetOf(address));
    String target = LockoutManagementView.targetOf(forged);
    assertTrue(target.startsWith("password/default/account:eve"), target);
    assertFalse(target.contains("\n"), "a forged line break never reaches the audit: " + target);
  }

  @Test
  @DisplayName("without the permission the Unlock handler refuses, audits AccessDenied and lifts nothing")
  void unlockWithoutPermissionIsRefused() {
    lock("admin");
    bindSubject("mallory", Set.of());
    JCustosServiceResolver.setJCustosAuditService(audit);
    LockoutManagementView view = new LockoutManagementView(policy,
        SecuredVisibility.Requirement.permission(ADMIN_LOCKOUTS),
        SessionManagementScope.currentTenantAllowingDefault());

    // SC092: mallory sees no row; the row comes from the policy, as a stale grid would hold it
    assertEquals(0, view.grid().getListDataView().getItemCount());
    assertEquals(Optional.empty(), view.unlockIfAllowed(lockoutOfAdmin()));
    assertEquals("Unlock refused: missing permission.", view.statusText());
    assertEquals(SecuredVisibility.Requirement.permission(ADMIN_LOCKOUTS), view.requirement());

    AccessDenied denied = refusalOf(audit, "password/default/account:admin");
    assertEquals(LockoutManagementView.AUDIT_ROUTE, denied.route());
    // SL216 (CWE-778): the attempt names who tried and which lockout; until 00.87.00 neither
    assertEquals("mallory", denied.subjectId());
    assertEquals(LockoutManagementView.REASON_REQUIREMENT_NOT_MET
        + " target=password/default/account:admin", denied.reason());
    assertTrue(denied.reason().startsWith(LockoutManagementView.REASON_REQUIREMENT_NOT_MET));
    assertTrue(audit.all(RoleRevoked.class).isEmpty(), "nothing was unlocked");
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.peek(new LoginAttemptContext("admin", "192.0.2.10", null, T0)));
  }

  @Test
  @DisplayName("SC088: a refused unlock with a failing audit sink stays refused; the lost AccessDenied is counted")
  void refusedUnlock_failingSink_staysRefused_lossCounted() {
    lock("admin");
    bindSubject("mallory", Set.of());
    JCustosServiceResolver.setJCustosAuditService(new UnavailableAuditService());
    LockoutManagementView view = new LockoutManagementView(policy,
        SecuredVisibility.Requirement.permission(ADMIN_LOCKOUTS),
        SessionManagementScope.currentTenantAllowingDefault());
    long before = LockoutManagementView.auditPublisher().failures();

    assertEquals(Optional.empty(), view.unlockIfAllowed(lockoutOfAdmin()));

    assertEquals("Unlock refused: missing permission.", view.statusText());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.peek(new LoginAttemptContext("admin", "192.0.2.10", null, T0)), "nothing was unlocked");
    assertEquals(before + 1, LockoutManagementView.auditPublisher().failures(),
        "the lost AccessDenied is counted, not swallowed");
  }

  @Test
  @DisplayName("an unlock nobody can be held to account for is refused by the policy")
  void unattributedUnlockIsRefused() {
    lock("admin");
    // SC013: over every tenant, so that the policy's own check is the one that refuses
    LockoutManagementView view = new LockoutManagementView(policy,
        SecuredVisibility.Requirement.none(), SessionManagementScope.allTenants());

    Result<UnlockOutcome, UnlockError> result =
        view.unlockIfAllowed(accountRow(view, "admin")).orElseThrow();

    UnlockError error = result.fold(ok -> null, e -> e);
    assertInstanceOf(UnlockError.MissingActor.class, error);
    assertEquals("Unlock failed: " + error.message(), view.statusText());
    assertTrue(view.requirement().isEmpty());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.peek(new LoginAttemptContext("admin", "192.0.2.10", null, T0)));
  }

  @Test
  @DisplayName("grid exposes 8 columns; constructor rejects null arguments")
  void layoutAndNulls() {
    LockoutManagementView view = new LockoutManagementView(policy);
    assertEquals(8, view.grid().getColumns().size());
    // outside any UI the constructor already sets the English texts
    VerticalLayout root = (VerticalLayout) view.getChildren().findFirst().orElseThrow();
    assertEquals("Locked Accounts", ((H1) root.getComponentAt(0)).getText());
    assertEquals("Scope", view.grid().getColumns().getFirst().getHeaderText());
    assertEquals("Action", view.grid().getColumns().getLast().getHeaderText());
    assertThrows(NullPointerException.class, () -> new LockoutManagementView(null));
    assertThrows(NullPointerException.class, () -> new LockoutManagementView(policy, null));
  }

  /** An audit service whose store is unavailable (SC088). */
  private static final class UnavailableAuditService
      implements eu.jsentinel.jcustos.audit.JCustosAuditService {
    @Override public void publish(eu.jsentinel.jcustos.audit.AuditEvent event) {
      throw new IllegalStateException("audit store unavailable");
    }

    @Override public java.util.List<eu.jsentinel.jcustos.audit.AuditEvent> query(
        eu.jsentinel.jcustos.audit.AuditQuery query) {
      return java.util.List.of();
    }
  }
}
