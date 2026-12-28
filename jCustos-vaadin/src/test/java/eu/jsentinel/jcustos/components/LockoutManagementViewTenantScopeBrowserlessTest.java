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
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Span;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.UnlockError;
import eu.jsentinel.jcustos.bruteforce.UnlockOutcome;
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
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC013 (CWE-639, CWE-668): a lockout-management view lists and lifts the lockouts of the
 * administrator's tenant only, unless it is built for every tenant.
 *
 * <p>Browserless with a real {@link InMemoryLoginAttemptPolicy} (counters per tenant since
 * SC008), a real {@link SubjectIdResolver} that maps {@code acme-*} accounts to {@code acme} and
 * {@code beta-*} accounts to {@code beta}, the Vaadin subject store of the session and a
 * {@link RecordingAuditSink}; no mocks. Until 00.86.00 the {@code acme} administrator saw the
 * lockout of {@code bob@beta} and lifted it with one click.
 */
@DisplayName("SC013 - LockoutManagementView is limited to the administrator's tenant")
class LockoutManagementViewTenantScopeBrowserlessTest extends BrowserlessTest {

  private static final TenantId ACME = TenantId.ofExternal("acme");
  private static final TenantId BETA = TenantId.ofExternal("beta");
  private static final Instant T0 = Instant.parse("2026-12-22T08:00:00Z");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private InMemoryLoginAttemptPolicy policy;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    UI.getCurrent().setLocale(Locale.ENGLISH);
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    // SC092: the one-argument constructor lists and lifts for a holder of admin:lockouts only
    FakeAuthorizationService<String> authz = new FakeAuthorizationService<>();
    for (String administrator : List.of("acme-admin", "broken-admin", "operator")) {
      authz.putPermissions(administrator,
          Set.of(new PermissionName(LoginAttemptAdministration.PERMISSION)));
    }
    JCustosServiceResolver.setAuthorizationService(authz);
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override public TenantId tenantFor(String subject) {
        if (subject.startsWith("acme-")) {
          return ACME;
        }
        if (subject.startsWith("beta-")) {
          return BETA;
        }
        if (subject.startsWith("broken-")) {
          throw new IllegalStateException("directory unavailable");
        }
        return TenantId.DEFAULT;
      }
    });
    policy = new InMemoryLoginAttemptPolicy(LoginAttemptConfiguration.defaults(),
        Clock.fixed(T0, ZoneOffset.UTC), audit);
    lock(BETA, "bob");
    lock(ACME, "carol");
    signIn("acme-admin");
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  private void lock(TenantId tenant, String user) {
    for (int i = 0; i < LoginAttemptConfiguration.defaults().failureThreshold(); i++) {
      LoginAttemptContext guess =
          new LoginAttemptContext(user, "198.51.100." + (i + 1), null, T0, tenant);
      policy.beforeAttempt(guess);
      policy.recordFailure(guess);
    }
  }

  private static void signIn(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  private LockoutManagementView view(LoginAttemptAdministration administration,
                                     SessionManagementScope scope) {
    LockoutManagementView view =
        new LockoutManagementView(administration, SecuredVisibility.Requirement.none(), scope);
    UI.getCurrent().add(view);
    return view;
  }

  private static Set<String> rows(LockoutManagementView view) {
    return view.grid().getListDataView().getItems()
        .map(info -> info.tenant().value() + "/" + info.userName())
        .collect(Collectors.toSet());
  }

  private static Span notice(LockoutManagementView view) {
    List<Component> children = view.getContent().getChildren().toList();
    return (Span) children.get(children.size() - 1);
  }

  private LockoutInfo betaRow() {
    return policy.lockoutOf(BETA, "bob").orElseThrow();
  }

  @Test
  @DisplayName("the acme administrator sees acme only and cannot lift the lockout of bob@beta")
  void foreignLockoutIsRefused() {
    LockoutManagementView view = new LockoutManagementView(policy);
    UI.getCurrent().add(view);

    assertSame(SessionManagementScope.currentTenant(), view.scope(), "the default scope");
    assertEquals(Set.of("acme/carol"), rows(view), "until 00.86.00 bob@beta was listed");
    assertFalse(notice(view).isVisible());

    Optional<Result<UnlockOutcome, UnlockError>> result = view.unlockIfAllowed(betaRow());

    assertTrue(result.isEmpty(), "the tenant check refuses before the policy is asked");
    assertEquals("Unlock refused: the lockout does not belong to your tenant.", view.statusText());
    AccessDenied denied = audit.single(AccessDenied.class);
    // SL216: the reason names the lockout the attempt aimed at
    assertEquals(LockoutManagementView.REASON_TENANT_MISMATCH
        + " target=" + LockoutManagementView.targetOf(betaRow()), denied.reason());
    assertTrue(denied.reason().endsWith("/account:bob"), denied.reason());
    assertEquals("acme-admin", denied.subjectId());
    assertTrue(audit.all(RoleRevoked.class).isEmpty());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, policy.peek(
        new LoginAttemptContext("bob", "192.0.2.10", null, T0, BETA)), "bob@beta stays locked");
  }

  @Test
  @DisplayName("the Unlock button of the own row lifts the acme lockout")
  void ownLockoutIsLifted() {
    LockoutManagementView view = view(policy, SessionManagementScope.currentTenant());
    var grid = test(view.grid());

    test((Button) grid.getCellComponent(0, "action")).click();

    assertTrue(policy.lockoutOf(ACME, "carol").isEmpty());
    assertEquals("acme-admin", audit.single(RoleRevoked.class).revokedBy());
    assertFalse(policy.lockoutOf(BETA, "bob").isEmpty());
    assertEquals(Set.of(), rows(view));
  }

  @Test
  @DisplayName("an unresolvable tenant shows an empty grid and a notice, and refuses every unlock")
  void unresolvableTenantFailsClosed() {
    signIn("broken-admin");
    LockoutManagementView view = view(policy, SessionManagementScope.currentTenant());

    assertEquals(Set.of(), rows(view));
    assertTrue(notice(view).isVisible());
    assertTrue(view.unlockIfAllowed(policy.lockoutOf(ACME, "carol").orElseThrow()).isEmpty());
    assertFalse(policy.lockoutOf(ACME, "carol").isEmpty());
  }

  @Test
  @DisplayName("an administrator of the default tenant is refused under currentTenant() (SB69)")
  void defaultTenantFailsClosed() {
    lock(TenantId.DEFAULT, "dave");
    signIn("operator");
    LockoutManagementView view = view(policy, SessionManagementScope.currentTenant());

    assertEquals(Set.of(), rows(view), "the default tenant counts as unknown");
    assertTrue(notice(view).isVisible());
    LockoutInfo dave = policy.lockoutOf(TenantId.DEFAULT, "dave").orElseThrow();
    assertTrue(view.unlockIfAllowed(dave).isEmpty());
    AccessDenied denied = audit.single(AccessDenied.class);
    assertTrue(denied.reason().startsWith(LockoutManagementView.REASON_TENANT_MISMATCH),
        denied.reason());
    assertEquals("operator", denied.subjectId());
    assertTrue(audit.all(RoleRevoked.class).isEmpty());
    assertFalse(policy.lockoutOf(TenantId.DEFAULT, "dave").isEmpty(), "dave stays locked");

    LockoutManagementView own =
        view(policy, SessionManagementScope.of(() -> Optional.of(TenantId.DEFAULT)));
    assertEquals(Set.of(), rows(own), "an own lookup naming the default tenant is refused too");
  }

  @Test
  @DisplayName("currentTenantAllowingDefault() is the explicit single-tenant scope")
  void singleTenantScopeAcceptsTheDefaultTenant() {
    lock(TenantId.DEFAULT, "dave");
    signIn("operator");
    SessionManagementScope single = SessionManagementScope.currentTenantAllowingDefault();
    assertTrue(single.allowsDefaultTenant());
    assertFalse(SessionManagementScope.currentTenant().allowsDefaultTenant());
    assertFalse(single.isAllTenants());
    LockoutManagementView view = view(policy, single);

    assertEquals(Set.of("default/dave"), rows(view));
    assertFalse(notice(view).isVisible());
    LockoutInfo dave = policy.lockoutOf(TenantId.DEFAULT, "dave").orElseThrow();
    assertTrue(view.unlockIfAllowed(dave).orElseThrow().isSuccess());
    assertTrue(policy.lockoutOf(TenantId.DEFAULT, "dave").isEmpty());
    assertFalse(view.unlockIfAllowed(betaRow()).isPresent(), "another tenant stays refused");
    assertFalse(policy.lockoutOf(BETA, "bob").isEmpty());
  }

  @Test
  @DisplayName("allTenants() lists and lifts in every tenant")
  void allTenantsKeepsTheOperatorCase() {
    LockoutManagementView view = view(policy, SessionManagementScope.allTenants());

    assertEquals(Set.of("acme/carol", "beta/bob"), rows(view));
    assertTrue(view.unlockIfAllowed(betaRow()).orElseThrow().isSuccess());
    assertTrue(policy.lockoutOf(BETA, "bob").isEmpty());
  }

  @Test
  @DisplayName("an administration with one counter for all tenants is shown in the single-tenant scope only")
  void tenantBlindAdministration() {
    LoginAttemptAdministration blind = new TenantBlind(policy);
    LockoutManagementView acme = view(blind, SessionManagementScope.currentTenant());
    assertEquals(Set.of(), rows(acme));
    assertTrue(notice(acme).isVisible());
    assertTrue(acme.unlockIfAllowed(policy.lockoutOf(ACME, "carol").orElseThrow()).isEmpty());

    lock(TenantId.DEFAULT, "dave");
    signIn("operator");
    LockoutManagementView unmapped = view(blind, SessionManagementScope.currentTenant());
    assertEquals(Set.of(), rows(unmapped), "an unmapped administrator reaches nothing");
    assertTrue(notice(unmapped).isVisible());
    LockoutManagementView single =
        view(blind, SessionManagementScope.currentTenantAllowingDefault());
    assertTrue(rows(single).contains("default/dave"), String.valueOf(rows(single)));
    assertFalse(rows(single).contains("beta/bob"), String.valueOf(rows(single)));
  }

  @Test
  @DisplayName("an own lookup is honoured; the constructor refuses a null scope")
  void ownLookup() {
    LockoutManagementView view = view(policy, SessionManagementScope.of(() -> Optional.of(BETA)));
    assertEquals(Set.of("beta/bob"), rows(view));
    assertThrows(NullPointerException.class, () -> new LockoutManagementView(policy,
        SecuredVisibility.Requirement.none(), null));
  }

  /** An administration as an application wrote it before 00.87.00; real delegation. */
  private record TenantBlind(LoginAttemptAdministration delegate)
      implements LoginAttemptAdministration {
    @Override
    public Optional<LockoutInfo> lockoutOf(TenantId tenant, String userName) {
      return delegate.lockoutOf(tenant, userName);
    }

    @Override
    public List<LockoutInfo> lockouts(int limit) {
      return delegate.lockouts(limit);
    }

    @Override
    public Result<UnlockOutcome, UnlockError> unlock(TenantId tenant, String userName,
                                                     String actor) {
      return delegate.unlock(tenant, userName, actor);
    }

    @Override
    public Result<UnlockOutcome, UnlockError> unlockAddress(TenantId tenant, String address,
                                                            String actor) {
      return delegate.unlockAddress(tenant, address, actor);
    }
  }
}
