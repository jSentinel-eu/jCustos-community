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
import com.vaadin.flow.component.html.Paragraph;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC019 (CWE-639, CWE-668): a session-management view lists and revokes the sessions of the
 * administrator's tenant only, unless it is built for every tenant.
 *
 * <p>Browserless with a real {@link InMemorySessionStore}, a real {@link SubjectIdResolver} that
 * maps {@code acme-*} accounts to {@code acme} and every other account to {@code beta}, the
 * Vaadin subject store of the session and a {@link RecordingAuditSink}; no mocks. Until 00.86.00
 * the {@code acme} administrator saw and revoked the {@code beta} session.
 */
@DisplayName("SC019 - SessionManagementView is limited to the administrator's tenant")
class SessionManagementViewTenantScopeTest extends BrowserlessTest {

  private static final TenantId ACME = new TenantId("acme");
  private static final TenantId BETA = new TenantId("beta");
  private static final Instant T0 = Instant.parse("2026-12-22T08:00:00Z");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private InMemorySessionStore store;
  private SessionRecord acmeAdmin;
  private SessionRecord acmeUser;
  private SessionRecord betaCeo;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    UI.getCurrent().setLocale(Locale.ENGLISH);
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override public TenantId tenantFor(String subject) {
        return subject.startsWith("acme-") ? ACME : BETA;
      }
    });
    store = new InMemorySessionStore();
    acmeAdmin = record("sid-acme-1", "acme-admin", ACME);
    acmeUser = record("sid-acme-2", "acme-user", ACME);
    betaCeo = record("sid-beta-1", "beta-ceo", BETA);
    store.save(acmeAdmin);
    store.save(acmeUser);
    store.save(betaCeo);
    signIn("acme-admin");
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  private static SessionRecord record(String sid, String subject, TenantId tenant) {
    return new SessionRecord(new SessionId(sid), SubjectId.of(subject), tenant, T0, T0,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE);
  }

  private static void signIn(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  private static Set<String> rows(SessionManagementView view) {
    return view.grid().getListDataView().getItems().map(r -> r.sessionId().value())
        .collect(Collectors.toSet());
  }

  private static Paragraph notice(SessionManagementView view) {
    List<Component> children = view.getContent().getChildren().toList();
    return (Paragraph) children.get(children.size() - 1);
  }

  private SessionManagementView view(List<SessionRecord> revoked, SessionManagementScope scope) {
    SessionManagementView view = new SessionManagementView(store, record -> {
      revoked.add(record);
      store.save(record.withStatus(SessionStatus.REVOKED));
    }, SecuredVisibility.Requirement.none(), scope);
    UI.getCurrent().add(view);
    return view;
  }

  @Test
  @DisplayName("the grid of the acme administrator holds the two acme sessions and no beta row")
  void gridShowsOnlyTheOwnTenant() {
    SessionManagementView view = view(new ArrayList<>(), SessionManagementScope.currentTenant());

    assertEquals(Set.of("sid-acme-1", "sid-acme-2"), rows(view));
    assertFalse(notice(view).isVisible());
  }

  @Test
  @DisplayName("the default constructors are limited to the administrator's tenant as well")
  void defaultConstructorsAreTenantScoped() {
    // SC092: the two-argument constructor requires admin:sessions
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    FakeAuthorizationService<String> authz = new FakeAuthorizationService<>();
    authz.putPermissions("acme-admin", Set.of(new PermissionName(SessionManagementView.PERMISSION)));
    JCustosServiceResolver.setAuthorizationService(authz);
    SessionManagementView twoArgs = new SessionManagementView(store, r -> { });
    SessionManagementView threeArgs = new SessionManagementView(store, r -> { },
        SecuredVisibility.Requirement.none());

    assertSame(SessionManagementScope.currentTenant(), twoArgs.scope());
    assertEquals(Set.of("sid-acme-1", "sid-acme-2"), rows(twoArgs));
    assertEquals(Set.of("sid-acme-1", "sid-acme-2"), rows(threeArgs));
  }

  @Test
  @DisplayName("revoking the beta record is refused: store untouched, callback not run, AccessDenied with tenant-mismatch")
  void revokeOfAnotherTenantIsRefused() {
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = view(revoked, SessionManagementScope.currentTenant());

    assertFalse(view.revokeIfAllowed(betaCeo));

    assertTrue(revoked.isEmpty());
    assertEquals(SessionStatus.ACTIVE, store.findById(betaCeo.sessionId()).orElseThrow().status());
    AccessDenied denied = audit.single(AccessDenied.class);
    assertEquals(SessionManagementView.AUDIT_ROUTE, denied.route());
    // SL216: the reason starts with the constant and carries the reference of the target
    assertEquals(SessionManagementView.REASON_TENANT_MISMATCH
        + " target=" + SessionRef.of(betaCeo.sessionId().value()), denied.reason());
    assertEquals("acme-admin", denied.subjectId(), "the refusal names the acting administrator");
  }

  @Test
  @DisplayName("revoking an acme record runs the callback and marks it REVOKED")
  void revokeOfTheOwnTenantRuns() {
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = view(revoked, SessionManagementScope.currentTenant());

    assertTrue(view.revokeIfAllowed(acmeUser));

    assertEquals(List.of(acmeUser), revoked);
    assertEquals(SessionStatus.REVOKED, store.findById(acmeUser.sessionId()).orElseThrow().status());
  }

  @Test
  @DisplayName("the stored record decides: a grid row whose stored record moved to beta is refused")
  void storedRecordDecides() {
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = view(revoked, SessionManagementScope.currentTenant());
    SessionRecord gridCopy = view.grid().getListDataView().getItems()
        .filter(r -> r.sessionId().equals(acmeUser.sessionId())).findFirst().orElseThrow();
    store.save(record("sid-acme-2", "acme-user", BETA));

    assertFalse(view.revokeIfAllowed(gridCopy));
    assertTrue(revoked.isEmpty());
    assertEquals(SessionStatus.ACTIVE, store.findById(acmeUser.sessionId()).orElseThrow().status());
  }

  @Test
  @DisplayName("a record no longer in the store is refused")
  void missingRecordIsRefused() {
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = view(revoked, SessionManagementScope.currentTenant());
    store.delete(acmeUser.sessionId());

    assertFalse(view.revokeIfAllowed(acmeUser));
    assertTrue(revoked.isEmpty());
  }

  @Test
  @DisplayName("allTenants lists all three sessions and revokes the beta one")
  void allTenantsIsExplicit() {
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = view(revoked, SessionManagementScope.allTenants());

    assertEquals(Set.of("sid-acme-1", "sid-acme-2", "sid-beta-1"), rows(view));
    assertTrue(view.revokeIfAllowed(betaCeo));
    assertEquals(SessionStatus.REVOKED, store.findById(betaCeo.sessionId()).orElseThrow().status());
  }

  @Test
  @DisplayName("no resolvable tenant: an empty grid, a notice, every revoke refused")
  void unresolvableTenantFailsClosed() {
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override public TenantId tenantFor(String subject) {
        return null;
      }
    });
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = view(revoked, SessionManagementScope.currentTenant());

    assertTrue(rows(view).isEmpty());
    assertTrue(notice(view).isVisible());
    assertEquals("Your tenant could not be determined, so no sessions are listed.",
        notice(view).getText());
    assertFalse(view.revokeIfAllowed(acmeUser));
    assertTrue(revoked.isEmpty());
    assertTrue(audit.single(AccessDenied.class).reason()
        .startsWith(SessionManagementView.REASON_TENANT_MISMATCH));
  }

  @Test
  @DisplayName("of(lookup): the application's lookup names the tenant; a throwing lookup fails closed")
  void customLookup() {
    SessionManagementView beta = view(new ArrayList<>(), SessionManagementScope.of(() -> Optional.of(BETA)));
    assertEquals(Set.of("sid-beta-1"), rows(beta));

    SessionManagementView failing = view(new ArrayList<>(), SessionManagementScope.of(() -> {
      throw new IllegalStateException("tenant directory unreachable");
    }));
    assertTrue(rows(failing).isEmpty());
    assertThrows(NullPointerException.class, () -> SessionManagementScope.of(null));
  }

  @Test
  @DisplayName("the grid lists at most MAX_LISTED_SESSIONS records and says so")
  void gridIsCapped() {
    for (int i = 0; i < SessionManagementView.MAX_LISTED_SESSIONS; i++) {
      // RF08: one subject per session, the store holds at most 64 records per account
      store.save(record("sid-acme-extra-" + i, "acme-user-" + i, ACME));
    }
    SessionManagementView view = view(new ArrayList<>(), SessionManagementScope.currentTenant());

    assertEquals(SessionManagementView.MAX_LISTED_SESSIONS,
        view.grid().getListDataView().getItemCount());
    assertTrue(notice(view).isVisible());
    assertEquals("Only 500 sessions are listed: the active ones first, the newest first.",
        notice(view).getText());
  }

  @Test
  @DisplayName("past the cap a recent ACTIVE session is still listed first and can be revoked")
  void gridKeepsTheNewestActiveSessionsPastTheCap() {
    // the store lists in insertion order, the oldest first; a sweeping store keeps terminal
    // records for 30 days, so they pile up ahead of the newest live sessions
    int terminal = SessionManagementView.MAX_LISTED_SESSIONS + 100;
    for (int i = 0; i < terminal; i++) {
      SessionStatus status = i % 2 == 0 ? SessionStatus.REVOKED : SessionStatus.EXPIRED;
      Instant created = T0.minusSeconds(86_400L).plusSeconds(i);
      store.save(new SessionRecord(new SessionId("sid-acme-old-" + i), SubjectId.of("acme-user"),
          ACME, created, created, JCustosVersion.INITIAL, status));
    }
    SessionRecord incident = new SessionRecord(new SessionId("sid-acme-incident"),
        SubjectId.of("acme-intruder"), ACME, T0.plusSeconds(60), T0.plusSeconds(60),
        JCustosVersion.INITIAL, SessionStatus.ACTIVE);
    store.save(incident);
    assertTrue(store.findByTenant(ACME).indexOf(incident) >= SessionManagementView.MAX_LISTED_SESSIONS,
        "precondition: the store lists the new session past the cap");
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = view(revoked, SessionManagementScope.currentTenant());

    List<SessionRecord> listed = view.grid().getListDataView().getItems().toList();
    assertEquals(SessionManagementView.MAX_LISTED_SESSIONS, listed.size());
    assertTrue(notice(view).isVisible());
    assertEquals(List.of("sid-acme-incident", "sid-acme-1", "sid-acme-2"),
        listed.subList(0, 3).stream().map(r -> r.sessionId().value()).toList(),
        "ACTIVE first, the newest first; the session id breaks the tie");
    assertEquals(SessionStatus.EXPIRED, listed.get(3).status(),
        "EXPIRED follows ACTIVE: the session behind it may still be live");
    assertEquals("sid-acme-old-" + (terminal - 1), listed.get(3).sessionId().value());

    var grid = test(view.grid());
    test((Button) grid.getCellComponent(0, "action")).click();

    assertEquals(List.of(incident), revoked);
    assertEquals(SessionStatus.REVOKED,
        store.findById(incident.sessionId()).orElseThrow().status());
  }

  @Test
  @DisplayName("a sweeping store answers findByTenant with the swept records")
  void sweepingStoreIsTenantScoped() {
    SweepingSessionStore sweeping = new SweepingSessionStore(store,
        new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults("/login"),
            Clock.fixed(T0, ZoneOffset.UTC), audit));

    assertEquals(Set.of("sid-acme-1", "sid-acme-2"), sweeping.findByTenant(ACME).stream()
        .map(r -> r.sessionId().value()).collect(Collectors.toSet()));
  }

  @Test
  @DisplayName("the scope survives Java serialisation; allTenants stays the shared instance")
  void scopeIsSerialisable() throws Exception {
    assertSame(SessionManagementScope.allTenants(), roundTrip(SessionManagementScope.allTenants()));
    SessionManagementScope current = roundTrip(SessionManagementScope.currentTenant());
    assertFalse(current.isAllTenants());
    assertEquals(Optional.of(ACME), current.tenant());
  }

  private static SessionManagementScope roundTrip(SessionManagementScope scope) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(scope);
    }
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      return (SessionManagementScope) in.readObject();
    }
  }
}
