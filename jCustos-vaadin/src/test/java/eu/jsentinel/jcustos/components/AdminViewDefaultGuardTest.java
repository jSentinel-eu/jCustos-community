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

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.impl.JCustosAnnotationScanner;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC092 (CWE-862, CWE-1188): the two administration views guard their listing and their action
 * by default, as their sister views {@code TotpAdministrationView} and
 * {@code SecurityKeyAdministrationView} do. A subclass whose route lacks a security annotation,
 * with deny-by-default switched off, shows nothing and changes nothing for a visitor without the
 * permission - until 00.86.00 such a subclass listed every lockout and session to anyone and let
 * any signed-in user lift a lockout and any visitor revoke a session.
 *
 * <p>No mocks: a real {@link InMemoryLoginAttemptPolicy} with a locked account, a real
 * {@link InMemorySessionStore}, and the in-memory fakes of {@code jCustos-test}.</p>
 */
@DisplayName("SC092 - the administration views guard listing and action by default")
class AdminViewDefaultGuardTest {

  private static final Instant T0 = Instant.parse("2026-12-28T09:00:00Z");
  private static final TenantId ACME = TenantId.ofExternal("acme");
  private static final PermissionName ADMIN_LOCKOUTS =
      new PermissionName(LoginAttemptAdministration.PERMISSION);
  private static final PermissionName ADMIN_SESSIONS =
      new PermissionName(SessionManagementView.PERMISSION);
  private static final String LISTING = " target=" + LockoutManagementView.LISTING_TARGET;

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(
      LoginAttemptConfiguration.defaults(), Clock.fixed(T0, ZoneOffset.UTC), audit);
  private final InMemorySessionStore store = new InMemorySessionStore();
  private final List<SessionRecord> revoked = new ArrayList<>();
  private final FakeAuthorizationService<String> authorization = new FakeAuthorizationService<>();
  private SessionRecord alicesSession;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    // deny-by-default stays off: the route of the subclass is reachable without an annotation
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    authorization.putPermissions("operator", Set.of(ADMIN_LOCKOUTS, ADMIN_SESSIONS));
    authorization.putPermissions("mallory", Set.of());
    JCustosServiceResolver.setAuthorizationService(authorization);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override public TenantId tenantFor(String subject) {
        return ACME;
      }
    });
    for (int i = 0; i < LoginAttemptConfiguration.defaults().failureThreshold(); i++) {
      LoginAttemptContext guess =
          new LoginAttemptContext("admin", "198.51.100." + (i + 1), null, T0, ACME);
      policy.beforeAttempt(guess);
      policy.recordFailure(guess);
    }
    alicesSession = new SessionRecord(new SessionId("sid-alice"), SubjectId.of("alice"), ACME,
        T0, T0, JCustosVersion.INITIAL, SessionStatus.ACTIVE);
    store.save(alicesSession);
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  private static void signIn(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  private LockoutInfo lockoutOfAdmin() {
    return policy.lockoutOf(ACME, "admin").orElseThrow(() -> new AssertionError("admin is locked"));
  }

  private boolean adminLocked() {
    return policy.peek(new LoginAttemptContext("admin", "192.0.2.10", null, T0, ACME))
        instanceof LoginAttemptDecision.LockedOut;
  }

  private List<AccessDenied> denials(String route) {
    return audit.all(AccessDenied.class).stream().filter(d -> d.route().equals(route)).toList();
  }

  private PlainSessions plainSessions() {
    return new PlainSessions(store, record -> {
      revoked.add(record);
      store.delete(record.sessionId());
    });
  }

  /**
   * The refusals of one view: its listing once, then the action; each attributed to
   * {@code subject} ({@code null} for nobody).
   */
  private void assertRefusedListingAndAction(String route, String reason, String actionTarget,
                                             String subject) {
    List<AccessDenied> denied = denials(route);
    assertEquals(2, denied.size(), String.valueOf(denied));
    assertEquals(reason + LISTING, denied.get(0).reason(), "the refused listing, audited once");
    assertEquals(reason + " target=" + actionTarget, denied.get(1).reason());
    denied.forEach(event -> assertEquals(subject, event.subjectId()));
  }

  @Test
  @DisplayName("anonymous: the default requirement holds; empty grids, no unlock, no revoke, each refusal audited without a subject")
  void anonymousSeesAndChangesNothing() {
    PlainLockouts lockouts = new PlainLockouts(policy);
    PlainSessions sessions = plainSessions();

    assertEquals(LockoutManagementView.DEFAULT_REQUIREMENT, lockouts.requirement(),
        "until 00.86.00 Requirement.none()");
    assertEquals(SessionManagementView.DEFAULT_REQUIREMENT, sessions.requirement(),
        "until 00.86.00 Requirement.none()");
    assertEquals(0, lockouts.grid().getListDataView().getItemCount(), "until 00.86.00 one row");
    assertEquals(0, sessions.grid().getListDataView().getItemCount(), "until 00.86.00 one row");

    assertEquals(Optional.empty(), lockouts.unlockIfAllowed(lockoutOfAdmin()));
    assertTrue(adminLocked(), "the lockout stays");
    assertFalse(sessions.revokeIfAllowed(alicesSession), "until 00.86.00 the callback ran");
    assertTrue(revoked.isEmpty());
    assertTrue(store.findById(alicesSession.sessionId()).isPresent(), "the record stays");

    assertRefusedListingAndAction(LockoutManagementView.AUDIT_ROUTE,
        LockoutManagementView.REASON_REQUIREMENT_NOT_MET,
        LockoutManagementView.targetOf(lockoutOfAdmin()), null);
    assertRefusedListingAndAction(SessionManagementView.AUDIT_ROUTE,
        SessionManagementView.REASON_REQUIREMENT_NOT_MET, SessionRef.of("sid-alice"), null);
  }

  @Test
  @DisplayName("mallory without the permissions: empty grids, the lockout stays, the session stays; refusals carry mallory")
  void signedInWithoutThePermissionSeesAndChangesNothing() {
    signIn("mallory");
    PlainLockouts lockouts = new PlainLockouts(policy);
    PlainSessions sessions = plainSessions();

    assertEquals(0, lockouts.grid().getListDataView().getItemCount(), "until 00.86.00 one row");
    assertEquals(0, sessions.grid().getListDataView().getItemCount(), "until 00.86.00 one row");
    assertEquals(Optional.empty(), lockouts.unlockIfAllowed(lockoutOfAdmin()),
        "until 00.86.00 mallory lifted the lockout");
    assertTrue(adminLocked(), "the lockout stays");
    assertFalse(sessions.revokeIfAllowed(alicesSession));
    assertTrue(revoked.isEmpty());

    assertRefusedListingAndAction(LockoutManagementView.AUDIT_ROUTE,
        LockoutManagementView.REASON_REQUIREMENT_NOT_MET,
        LockoutManagementView.targetOf(lockoutOfAdmin()), "mallory");
    assertRefusedListingAndAction(SessionManagementView.AUDIT_ROUTE,
        SessionManagementView.REASON_REQUIREMENT_NOT_MET, SessionRef.of("sid-alice"), "mallory");
  }

  @Test
  @DisplayName("the operator with admin:lockouts and admin:sessions sees the rows, lifts the lockout and revokes the session; nothing is refused")
  void operatorWithThePermissionsIsServed() {
    signIn("operator");
    PlainLockouts lockouts = new PlainLockouts(policy);
    PlainSessions sessions = plainSessions();

    assertEquals(List.of("admin"), lockouts.grid().getListDataView().getItems()
        .map(LockoutInfo::userName).toList());
    assertEquals(List.of("sid-alice"), sessions.grid().getListDataView().getItems()
        .map(r -> r.sessionId().value()).toList());
    assertTrue(lockouts.unlockIfAllowed(lockoutOfAdmin()).orElseThrow().isSuccess());
    assertFalse(adminLocked(), "the lockout is lifted");
    assertTrue(sessions.revokeIfAllowed(alicesSession));
    assertEquals(List.of(alicesSession), revoked);
    assertTrue(audit.all(AccessDenied.class).isEmpty(), String.valueOf(audit.all(AccessDenied.class)));
  }

  @Test
  @DisplayName("an explicit requirement guards the listing as well, also after refresh(); the refused listing is audited once")
  void explicitRequirementGuardsTheListing() {
    signIn("mallory");
    LockoutManagementView lockouts = new LockoutManagementView(policy,
        SecuredVisibility.Requirement.permission(ADMIN_LOCKOUTS));
    SessionManagementView sessions = new SessionManagementView(store, revoked::add,
        SecuredVisibility.Requirement.permission(ADMIN_SESSIONS));

    lockouts.refresh();
    sessions.refresh();

    assertEquals(0, lockouts.grid().getListDataView().getItemCount(),
        "until 00.86.00 the requirement guarded the unlock only");
    assertEquals(0, sessions.grid().getListDataView().getItemCount(),
        "until 00.86.00 the requirement guarded the revoke only");
    assertEquals(1, denials(LockoutManagementView.AUDIT_ROUTE).size());
    assertEquals(1, denials(SessionManagementView.AUDIT_ROUTE).size());
  }

  @Test
  @DisplayName("an explicit Requirement.none() switches the view's own check off, as documented")
  void explicitOptOutStillLists() {
    signIn("mallory");
    LockoutManagementView lockouts = new LockoutManagementView(policy,
        SecuredVisibility.Requirement.none());
    SessionManagementView sessions = new SessionManagementView(store, revoked::add,
        SecuredVisibility.Requirement.none());

    assertEquals(1, lockouts.grid().getListDataView().getItemCount());
    assertEquals(1, sessions.grid().getListDataView().getItemCount());
    assertTrue(audit.all(AccessDenied.class).isEmpty());
  }

  @Test
  @DisplayName("a lookup of the subject's rights that fails refuses the listing (fail closed)")
  void failingRightsLookupRefusesTheListing() {
    signIn("operator");
    // a directory that is down, as a JDK dynamic proxy: every lookup of rights throws
    @SuppressWarnings("unchecked")
    AuthorizationService<String> unavailable = (AuthorizationService<String>) Proxy.newProxyInstance(
        AuthorizationService.class.getClassLoader(), new Class<?>[] {AuthorizationService.class},
        (proxy, method, args) -> {
          if (method.getDeclaringClass() == Object.class) {
            return switch (method.getName()) {
              case "hashCode" -> System.identityHashCode(proxy);
              case "equals" -> proxy == args[0];
              default -> "UnavailableAuthorizationService";
            };
          }
          throw new IllegalStateException("directory unavailable");
        });
    JCustosServiceResolver.setAuthorizationService(unavailable);

    assertEquals(0, new PlainLockouts(policy).grid().getListDataView().getItemCount());
    assertEquals(0, plainSessions().grid().getListDataView().getItemCount());
  }

  @Test
  @DisplayName("SC092-D2: a subclass without an annotation inherits the permission of the view for the navigation")
  void unannotatedSubclassInheritsThePermission() {
    JCustosAnnotationScanner scanner = new JCustosAnnotationScanner();

    RequiresPermission lockout = assertInstanceOf(RequiresPermission.class,
        scanner.scan(PlainLockouts.class).orElseThrow().annotation());
    RequiresPermission session = assertInstanceOf(RequiresPermission.class,
        scanner.scan(PlainSessions.class).orElseThrow().annotation());

    assertEquals(List.of(LoginAttemptAdministration.PERMISSION), List.of(lockout.value()));
    assertEquals(List.of(SessionManagementView.PERMISSION), List.of(session.value()));
    assertNull(OwnRuleSessions.class.getDeclaredAnnotation(RequiresPermission.class));
    assertInstanceOf(eu.jsentinel.jcustos.authorization.annotations.RequiresRole.class,
        scanner.scan(OwnRuleSessions.class).orElseThrow().annotation(),
        "a subclass with a restriction of its own keeps it");
  }

  /** What an application writes when it forgets the route's security annotation. */
  static final class PlainLockouts extends LockoutManagementView {
    PlainLockouts(LoginAttemptAdministration administration) {
      super(administration);
    }
  }

  /** What an application writes when it forgets the route's security annotation. */
  static final class PlainSessions extends SessionManagementView {
    PlainSessions(SessionStore store, Consumer<SessionRecord> revoke) {
      super(store, revoke);
    }
  }

  /** A subclass with a rule of its own. */
  @eu.jsentinel.jcustos.authorization.annotations.RequiresRole("ops")
  static final class OwnRuleSessions extends SessionManagementView {
    OwnRuleSessions(SessionStore store, Consumer<SessionRecord> revoke) {
      super(store, revoke, SecuredVisibility.Requirement.none());
    }
  }
}
