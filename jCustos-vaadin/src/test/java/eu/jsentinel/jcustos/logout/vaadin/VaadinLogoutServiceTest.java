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
package eu.jsentinel.jcustos.logout.vaadin;

import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.logout.InMemorySubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectSessionRegistry;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("VaadinLogoutService — (SubjectId, LogoutScope) API")
class VaadinLogoutServiceTest {

  private final SubjectId alice = SubjectId.of("alice");

  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
    VaadinSessionRevocation.useSessionStore(null);
  }

  @Test
  @DisplayName("CurrentSession drops subject, redirects, then invalidates http + closes vaadin")
  void currentSession_fullFlow() {
    RecordingSubjectStore store = new RecordingSubjectStore();
    RecordingGateway gateway = new RecordingGateway();

    new VaadinLogoutService<>(store, String.class, gateway,
        "/login", true, true)
        .logout(alice, LogoutScope.CurrentSession);

    assertEquals(String.class, store.deletedFor);
    assertEquals("/login", gateway.redirectTarget);
    assertEquals(1, gateway.closedVaadin);
    assertEquals(1, gateway.invalidatedHttp);
    assertEquals(0, gateway.closedOtherUis, "closing the session takes every UI with it (SB63)");
    // redirect must happen before invalidation, so the response carries it
    assertTrue(gateway.redirectAt < gateway.invalidatedHttpAt);
    assertTrue(gateway.redirectAt < gateway.closedVaadinAt);
  }

  @Test
  @DisplayName("CurrentSession with both invalidate flags false: only redirect + subject drop")
  void currentSession_clearSubjectOnly() {
    RecordingSubjectStore store = new RecordingSubjectStore();
    RecordingGateway gateway = new RecordingGateway();

    new VaadinLogoutService<>(store, String.class, gateway,
        "/login", false, false)
        .logout(alice, LogoutScope.CurrentSession);

    assertEquals(String.class, store.deletedFor);
    assertEquals("/login", gateway.redirectTarget);
    assertEquals(0, gateway.closedVaadin);
    assertEquals(0, gateway.invalidatedHttp);
    // SB63 (CWE-613): the session lives on, its other tabs must not
    assertEquals(1, gateway.closedOtherUis);
    assertEquals("/login", gateway.otherUisTarget);
  }

  @Test
  @DisplayName("CurrentSession with only invalidateHttpSession: redirect + http invalidate, no vaadin close")
  void currentSession_invalidateHttpOnly() {
    RecordingSubjectStore store = new RecordingSubjectStore();
    RecordingGateway gateway = new RecordingGateway();

    new VaadinLogoutService<>(store, String.class, gateway,
        "/login", false, true)
        .logout(alice, LogoutScope.CurrentSession);

    assertEquals(1, gateway.invalidatedHttp);
    assertEquals(0, gateway.closedVaadin);
    assertEquals(1, gateway.closedOtherUis, "the Vaadin session is kept open, so its other UIs are closed (SB63)");
    // closed while the session can still be read
    assertTrue(gateway.closedOtherUisAt < gateway.invalidatedHttpAt);
  }

  @Test
  @DisplayName("AllSessionsOfSubject enumerates the registry but skips Vaadin redirect / invalidate")
  void allSessions_doesNotInvalidateCurrentVaadinSession() {
    SubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(alice, "tok-1");
    registry.register(alice, "tok-2");
    RecordingSubjectStore store = new RecordingSubjectStore();
    RecordingGateway gateway = new RecordingGateway();
    RecordingListener listener = new RecordingListener();

    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        store, String.class, gateway,
        "/login", true, true, registry);
    service.addListener(listener);

    service.logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals(null, store.deletedFor,
        "AllSessionsOfSubject does not touch the current-thread SubjectStore");
    assertEquals(null, gateway.redirectTarget,
        "AllSessionsOfSubject does not redirect the current request");
    assertEquals(0, gateway.closedVaadin);
    assertEquals(0, gateway.invalidatedHttp);
    assertTrue(registry.sessionsOf(alice).isEmpty(),
        "registry must have been cleared");
    assertEquals(2, listener.invocations.size(),
        "listeners fire once per session id");
  }

  @Test
  @DisplayName("SC059 failClosed(): a throwing listener reaches the caller after the whole teardown of all sessions")
  void failClosed_allSessions_throwsAfterTheTeardown() {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    SubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(alice, "tok-1");
    registry.register(alice, "tok-2");
    RecordingListener recording = new RecordingListener();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new RecordingSubjectStore(), String.class, new RecordingGateway(),
        "/login", true, true, registry).failClosed();
    service.addListener((subject, sessionId, scope) -> {
      if ("tok-1".equals(sessionId)) {
        throw new IllegalStateException("token store timeout");
      }
    });
    service.addListener(recording);

    assertTrue(service.failsClosed());
    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> service.logout(alice, LogoutScope.AllSessionsOfSubject));

    assertTrue(failure.getMessage().startsWith(
        eu.jsentinel.jcustos.logout.SubjectClearingLogoutService.LISTENER_FAILED), failure.getMessage());
    assertEquals(2, recording.invocations.size(), "every listener ran for every session");
    assertTrue(registry.sessionsOf(alice).isEmpty());
    assertEquals(1, audit.all(LogoutPerformed.class).size(),
        "tok-2 is audited once, by the core, although the core threw: " + audit.events());
  }

  @Test
  @DisplayName("SC059 failClosed(): a throwing listener on the current session's logout reaches the caller; the session is taken down")
  void failClosed_currentSession_throwsAfterTheTeardown() {
    RecordingSubjectStore store = new RecordingSubjectStore();
    RecordingGateway gateway = new RecordingGateway();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(store, String.class, gateway,
        "/login", true, true).failClosed();
    service.addListener((subject, sessionId, scope) -> {
      throw new IllegalStateException("token store timeout");
    });

    assertThrows(IllegalStateException.class,
        () -> service.logout(alice, LogoutScope.CurrentSession));

    assertEquals(String.class, store.deletedFor);
    assertEquals("/login", gateway.redirectTarget);
    assertEquals(1, gateway.closedVaadin);
    assertEquals(1, gateway.invalidatedHttp);
  }

  @Test
  @DisplayName("SC059 default: the same listener failure does not reach the caller")
  void default_listenerFailure_doesNotThrow() {
    VaadinLogoutService<String> service = new VaadinLogoutService<>(new RecordingSubjectStore(),
        String.class, new RecordingGateway(), "/login", true, true);
    service.addListener((subject, sessionId, scope) -> {
      throw new IllegalStateException("token store timeout");
    });

    assertTrue(!service.failsClosed());
    assertDoesNotThrow(() -> service.logout(alice, LogoutScope.CurrentSession));
  }

  @Test
  @DisplayName("SL055: logoutAllSessions(admin, beta) clears the application registry for beta only")
  void allSessions_tenantScopedRegistry() {
    TenantId acme = TenantId.of("acme");
    TenantId beta = TenantId.of("beta");
    SubjectId admin = SubjectId.of("admin");
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(acme, admin, "acme-1");
    registry.register(beta, admin, "beta-1");
    RecordingListener listener = new RecordingListener();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new RecordingSubjectStore(), String.class, new RecordingGateway(),
        "/login", true, true, registry);
    service.addListener(listener);

    service.logoutAllSessions(admin, beta);

    assertEquals(List.of("acme-1"), List.copyOf(registry.sessionsOf(acme, admin)),
        "acme's admin keeps the session");
    assertTrue(registry.sessionsOf(beta, admin).isEmpty());
    assertEquals(1, listener.invocations.size());

    service.logout(acme, admin, LogoutScope.AllSessionsOfSubject);
    assertTrue(registry.sessionsOf(acme, admin).isEmpty(), "the tenant overload ends acme's");
  }

  @Test
  @DisplayName("SL055: a registry without tenants refuses beta; the store records of beta are revoked all the same")
  void allSessions_tenantlessRegistryRefusesButStoreIsRevoked() {
    TenantId beta = TenantId.of("beta");
    SubjectId admin = SubjectId.of("admin");
    InMemorySessionStore sessions = new InMemorySessionStore();
    Instant now = Instant.parse("2026-12-01T10:00:00Z");
    sessions.save(new SessionRecord(SessionId.of(SessionRef.of("beta-live")), admin, beta, now,
        now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    VaadinSessionRevocation.useSessionStore(sessions);
    SubjectSessionRegistry tenantless = new SubjectSessionRegistry() {
      @Override public void register(SubjectId subjectId, String sessionId) { }
      @Override public void unregister(SubjectId subjectId, String sessionId) { }
      @Override public java.util.Collection<String> sessionsOf(SubjectId subjectId) {
        return List.of();
      }
      @Override public java.util.Collection<String> clearAll(SubjectId subjectId) {
        throw new AssertionError("the tenant-less clearAll must not be used for beta");
      }
    };
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new RecordingSubjectStore(), String.class, new RecordingGateway(),
        "/login", true, true, tenantless);

    assertThrows(UnsupportedOperationException.class,
        () -> service.logoutAllSessions(admin, beta));
    assertEquals(SessionStatus.REVOKED, sessions.findById(SessionId.of(SessionRef.of("beta-live")))
        .orElseThrow().status(), "the refusal of the registry must not skip the store");
  }

  @Test
  @DisplayName("CurrentSession notifies SessionPolicy.onLogout")
  void currentSession_notifiesSessionPolicy() {
    RecordingSessionPolicy<String> policy = new RecordingSessionPolicy<>();
    JCustosServiceResolver.setSessionPolicy(policy);

    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class,
        new RecordingGateway(), "/login", true, true)
        .logout(alice, LogoutScope.CurrentSession);

    assertEquals(1, policy.onLogoutCalls);
  }

  @Test
  @DisplayName("JS-SEC-084, JS-SEC-117: SessionPolicy.onLogout receives the reference of the wrapped HTTP session id")
  void currentSession_passesWrappedSessionIdToPolicy() {
    RecordingSessionPolicy<String> policy = new RecordingSessionPolicy<>();
    JCustosServiceResolver.setSessionPolicy(policy);
    RecordingGateway gateway = new RecordingGateway();
    gateway.sessionId = "wrapped-42";

    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, gateway, "/login", true, true)
        .logout(alice, LogoutScope.CurrentSession);

    assertEquals(SessionRef.of("wrapped-42"), policy.lastContext.sessionId(),
        "the logout audit must correlate with the login through the session reference, "
            + "never carry the session id");
  }

  @Test
  @DisplayName("JS-SEC-084: the convenience constructor redirects to the resolver's login route, not a hard-coded /login")
  void convenienceConstructor_redirectsToResolverLoginRoute() {
    JCustosServiceResolver.setLoginRouteName("signin");
    RecordingGateway gateway = new RecordingGateway();

    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, gateway)
        .logout(alice, LogoutScope.CurrentSession);

    // SL221: without a current request the route is relative, resolved against the base href;
    // with one it lies below the context path (VaadinLogoutServiceContextPathTest)
    assertEquals("signin", gateway.redirectTarget);
    assertEquals(1, gateway.closedVaadin);
    assertEquals(1, gateway.invalidatedHttp);
  }

  @Test
  @DisplayName("AllSessionsOfSubject does NOT notify SessionPolicy.onLogout (current-thread concern)")
  void allSessions_doesNotNotifySessionPolicy() {
    RecordingSessionPolicy<String> policy = new RecordingSessionPolicy<>();
    JCustosServiceResolver.setSessionPolicy(policy);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);

    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class,
        new RecordingGateway(), "/login", true, true)
        .logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals(0, policy.onLogoutCalls);
  }

  @Test
  @DisplayName("SB26: AllSessionsOfSubject without resolver, store and listener throws and audits nothing")
  void allSessions_neitherResolverNorStore_throws() {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    RecordingGateway gateway = new RecordingGateway();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new SubjectBoundStore("alice"), String.class, gateway);

    assertThrows(IllegalStateException.class,
        () -> service.logout(alice, LogoutScope.AllSessionsOfSubject));

    assertTrue(audit.events().isEmpty(), "a logout that did not happen must not be audited");
    assertEquals(null, gateway.redirectTarget);
  }

  @Test
  @DisplayName("SB26: AllSessionsOfSubject from the subject's own session redirects it to the login route")
  void allSessions_callerIsTheSubject_isRedirected() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    RecordingGateway gateway = new RecordingGateway();

    new VaadinLogoutService<>(new SubjectBoundStore("alice"), String.class, gateway, "/signin", true, true)
        .logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals("/signin", gateway.redirectTarget);
  }

  @Test
  @DisplayName("SB26: an administrator logging another subject out everywhere is not redirected")
  void allSessions_callerIsAnotherSubject_isNotRedirected() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    RecordingGateway gateway = new RecordingGateway();

    new VaadinLogoutService<>(new SubjectBoundStore("admin"), String.class, gateway, "/signin", true, true)
        .logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals(null, gateway.redirectTarget);
  }

  @Test
  @DisplayName("SB26: with a session store but no resolver, the caller is found through its record")
  void allSessions_storeOnly_callerFoundThroughItsRecord() {
    InMemorySessionStore sessions = new InMemorySessionStore();
    VaadinSessionRevocation.useSessionStore(sessions);
    RecordingGateway gateway = new RecordingGateway();
    gateway.sessionId = "http-session-7";
    Instant now = Instant.now();
    sessions.save(new SessionRecord(SessionId.of(SessionRef.of(gateway.currentSessionId())), alice,
        TenantId.DEFAULT, now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, gateway, "/signin", true, true)
        .logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals("/signin", gateway.redirectTarget);
    assertEquals(SessionStatus.REVOKED, sessions.findAll().getFirst().status());
  }

  @Test
  @DisplayName("SB26: useTenant selects the tenant whose records are revoked")
  void allSessions_useTenant_revokesOnlyThatTenant() {
    InMemorySessionStore sessions = new InMemorySessionStore();
    VaadinSessionRevocation.useSessionStore(sessions);
    TenantId acme = TenantId.of("acme");
    Instant now = Instant.now();
    sessions.save(new SessionRecord(SessionId.of("s-acme"), alice, acme, now, now,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    sessions.save(new SessionRecord(SessionId.of("s-default"), alice, TenantId.DEFAULT, now, now,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, new RecordingGateway())
        .useTenant(acme)
        .logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals(SessionStatus.REVOKED, sessions.findById(SessionId.of("s-acme")).orElseThrow().status());
    assertEquals(SessionStatus.ACTIVE, sessions.findById(SessionId.of("s-default")).orElseThrow().status());
  }

  @Test
  @DisplayName("SB26: a StoreBackedSubjectSessionRegistry over the registered store still passes every session to the listeners, audited once")
  void allSessions_storeBackedApplicationRegistry_listenersGetEverySession() {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemorySessionStore sessions = new InMemorySessionStore();
    VaadinSessionRevocation.useSessionStore(sessions);
    StoreBackedSubjectSessionRegistry registry = new StoreBackedSubjectSessionRegistry(sessions);
    registry.register(alice, "tok-1");
    registry.register(alice, "tok-2");
    RecordingListener listener = new RecordingListener();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new RecordingSubjectStore(), String.class, new RecordingGateway(), "/login", true, true, registry);
    service.addListener(listener);

    service.logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals(List.of(), listener.invocations.stream().filter(i -> i.contains("/null/")).toList(),
        "a listener that ends sessions one by one must not get a single null instead");
    assertEquals(Set.of("alice/tok-1/AllSessionsOfSubject", "alice/tok-2/AllSessionsOfSubject"),
        Set.copyOf(listener.invocations), "one listener call per session id");
    for (String id : List.of("tok-1", "tok-2")) {
      assertEquals(SessionStatus.REVOKED, sessions.findById(SessionId.of(id)).orElseThrow().status());
    }
    List<String> loggedOut = audit.events().stream()
        .filter(LogoutPerformed.class::isInstance).map(LogoutPerformed.class::cast)
        .map(LogoutPerformed::sessionId).toList();
    assertEquals(2, loggedOut.size(), "one LogoutPerformed per session, not two: " + loggedOut);
    assertEquals(Set.of(SessionRef.of("tok-1"), SessionRef.of("tok-2")), Set.copyOf(loggedOut));
  }

  @Test
  @DisplayName("SB26: a supplied registry alone is enough - no IllegalStateException, the registry is cleared")
  void allSessions_applicationRegistryOnly_doesNotThrow() {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemorySessionStore sessions = new InMemorySessionStore();
    StoreBackedSubjectSessionRegistry registry = new StoreBackedSubjectSessionRegistry(sessions);
    registry.register(alice, "tok-1");
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new RecordingSubjectStore(), String.class, new RecordingGateway(), "/login", true, true, registry);

    assertDoesNotThrow(() -> service.logout(alice, LogoutScope.AllSessionsOfSubject));

    assertEquals(SessionStatus.REVOKED, sessions.findById(SessionId.of("tok-1")).orElseThrow().status());
    assertEquals(List.of(SessionRef.of("tok-1")), audit.events().stream()
        .filter(LogoutPerformed.class::isInstance).map(LogoutPerformed.class::cast)
        .map(LogoutPerformed::sessionId).toList());
  }

  @Test
  @DisplayName("SC088: a failing audit sink never undoes the revocation; the lost LogoutPerformed is counted")
  void allSessions_failingSink_revocationStands_lossCounted() {
    JCustosServiceResolver.setJCustosAuditService(new UnavailableAuditService());
    // the session store alone: the record is revoked and audited here, not by the core service
    InMemorySessionStore sessions = new InMemorySessionStore();
    VaadinSessionRevocation.useSessionStore(sessions);
    Instant now = Instant.now();
    sessions.save(new SessionRecord(SessionId.of("s-1"), alice, TenantId.DEFAULT, now, now,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    VaadinLogoutService<String> service =
        new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, new RecordingGateway());
    long before = VaadinLogoutService.auditPublisher().failures();

    assertDoesNotThrow(() -> service.logout(alice, LogoutScope.AllSessionsOfSubject));

    assertEquals(SessionStatus.REVOKED, sessions.findById(SessionId.of("s-1")).orElseThrow().status(),
        "the revocation stands although its audit event is lost");
    assertEquals(before + 1, VaadinLogoutService.auditPublisher().failures(),
        "the lost LogoutPerformed is counted, not swallowed");
  }

  @Test
  @DisplayName("SB26: a store without a record of the subject ends nothing - no exception, nothing audited, no redirect")
  void allSessions_storeWithoutRecord_endsNothingAndAuditsNothing() {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemorySessionStore sessions = new InMemorySessionStore();
    VaadinSessionRevocation.useSessionStore(sessions);
    Instant now = Instant.now();
    sessions.save(new SessionRecord(SessionId.of("s-other-tenant"), alice, TenantId.of("acme"), now, now,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    RecordingGateway gateway = new RecordingGateway();
    gateway.sessionId = "s-other-tenant";

    assertDoesNotThrow(() -> new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, gateway)
        .logout(alice, LogoutScope.AllSessionsOfSubject));

    assertTrue(audit.events().isEmpty(), "nothing ended, nothing audited: " + audit.events());
    assertEquals(null, gateway.redirectTarget);
    assertEquals(SessionStatus.ACTIVE,
        sessions.findById(SessionId.of("s-other-tenant")).orElseThrow().status(),
        "a record of another tenant is not touched");
    assertEquals("logout/all-sessions-nothing-ended", VaadinLogoutService.ALL_SESSIONS_NOTHING_ENDED);
  }

  @Test
  @DisplayName("addListener / removeListener delegate to the core service")
  void listenerDelegation() {
    RecordingListener listener = new RecordingListener();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new RecordingSubjectStore(), String.class,
        new RecordingGateway(), "/login", false, false);
    service.addListener(listener);

    service.logout(alice, LogoutScope.CurrentSession);
    assertEquals(1, listener.invocations.size());

    service.removeListener(listener);
    service.logout(alice, LogoutScope.CurrentSession);
    assertEquals(1, listener.invocations.size(),
        "after removeListener no further notifications");
  }

  @Test
  @DisplayName("CurrentSession clears the bound TokenCredentialStore so it cannot re-authenticate (R026)")
  void currentSession_clearsBoundTokenCredential() {
    InMemoryTokenCredentialStore tokenStore = new InMemoryTokenCredentialStore();
    tokenStore.bind(token());
    JCustosServiceResolver.setTokenCredentialStore(tokenStore);
    assertTrue(tokenStore.current().isPresent(), "precondition: a credential is bound");

    // Even with both invalidate flags false (session kept), the token must go.
    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class,
        new RecordingGateway(), "/login", false, false)
        .logout(alice, LogoutScope.CurrentSession);

    assertTrue(tokenStore.current().isEmpty(),
        "logout must clear the bound token credential, not only the subject");
  }

  @Test
  @DisplayName("AllSessionsOfSubject does NOT clear the current-thread TokenCredentialStore")
  void allSessions_doesNotClearTokenCredential() {
    InMemoryTokenCredentialStore tokenStore = new InMemoryTokenCredentialStore();
    tokenStore.bind(token());
    JCustosServiceResolver.setTokenCredentialStore(tokenStore);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);

    new VaadinLogoutService<>(new RecordingSubjectStore(), String.class,
        new RecordingGateway(), "/login", true, true)
        .logout(alice, LogoutScope.AllSessionsOfSubject);

    assertTrue(tokenStore.current().isPresent(),
        "AllSessionsOfSubject is not a current-thread concern and must not touch it");
  }

  private static BearerToken token() {
    return new BearerToken("tok-abc", Optional.empty(), Optional.empty(), Optional.empty());
  }

  // ── Fixtures ──────────────────────────────────────────────────

  // ── SC099: every step of the CurrentSession teardown runs ──

  /** One ordered log of store, listener, gateway, audit and policy calls (SC099). */
  private final List<String> order = new ArrayList<>();

  private void recordOrderOfAuditAndPolicy() {
    JCustosServiceResolver.setJCustosAuditService(new eu.jsentinel.jcustos.audit.JCustosAuditService() {
      @Override public void publish(eu.jsentinel.jcustos.audit.AuditEvent event) {
        order.add("audit:" + event.getClass().getSimpleName());
      }

      @Override public List<eu.jsentinel.jcustos.audit.AuditEvent> query(
          eu.jsentinel.jcustos.audit.AuditQuery query) {
        return List.of();
      }
    });
    JCustosServiceResolver.setSessionPolicy(new RecordingSessionPolicy<String>() {
      @Override
      public void onLogout(eu.jsentinel.jcustos.session.SessionContext<String> context) {
        super.onLogout(context);
        order.add("policy:onLogout");
      }
    });
  }

  /** A gateway that throws in the step named, and records every call. */
  private class FailingGateway implements VaadinLogoutGateway {
    private final String failing;
    int closedVaadin;
    int invalidatedHttp;
    int closedOtherUis;

    FailingGateway(String failing) {
      this.failing = failing;
    }

    private void call(String step) {
      order.add("gateway:" + step);
      if (step.equals(failing)) {
        throw new IllegalStateException("synthetic " + step + " failure /secret-target");
      }
    }

    @Override public void redirectTo(String routePath) {
      call("redirect");
    }

    @Override public void closeVaadinSession() {
      closedVaadin++;
      call("closeVaadin");
    }

    @Override public void invalidateHttpSession() {
      invalidatedHttp++;
      call("invalidateHttp");
    }

    @Override public void closeOtherUis(String routePath) {
      closedOtherUis++;
      call("closeOtherUis");
    }
  }

  @Test
  @DisplayName("SC099: a subject store that throws no longer skips the listeners, the audit or the teardown")
  void currentSession_storeFails_teardownStillRuns() {
    recordOrderOfAuditAndPolicy();
    int[] deletes = new int[1];
    SubjectStore failingStore = new SubjectStore() {
      @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
        return Optional.empty();
      }

      @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      }

      @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
        deletes[0]++;
        order.add("store:delete");
        throw new IllegalStateException("synthetic store failure");
      }
    };
    RecordingGateway gateway = new RecordingGateway();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(failingStore, String.class,
        gateway, "/login", true, true);
    service.addListener((subjectId, sessionId, scope) -> order.add("listener"));

    IllegalStateException thrown = assertThrows(IllegalStateException.class,
        () -> service.logout(alice, LogoutScope.CurrentSession));

    assertEquals("synthetic store failure", thrown.getMessage(), "the first failure reaches the caller");
    assertEquals("/login", gateway.redirectTarget);
    assertEquals(1, gateway.closedVaadin);
    assertEquals(1, gateway.invalidatedHttp);
    assertTrue(gateway.redirectAt < gateway.closedVaadinAt, "redirect first");
    assertTrue(gateway.closedVaadinAt < gateway.invalidatedHttpAt,
        "the Vaadin session is closed before the HTTP session is invalidated");
    assertEquals(1, order.stream().filter("listener"::equals).count(), "the listener ran once: " + order);
    assertTrue(order.contains("audit:LogoutPerformed"), "LogoutPerformed is audited: " + order);
    assertEquals(2, deletes[0], "the store is asked once more after the core failed");
    assertTrue(order.indexOf("audit:LogoutPerformed") < order.indexOf("policy:onLogout"),
        "SessionInvalidated is audited after the teardown, not before it: " + order);
  }

  @Test
  @DisplayName("SC099: a redirect that throws no longer keeps the sessions open")
  void currentSession_redirectFails_teardownStillRuns() {
    FailingGateway closing = new FailingGateway("redirect");
    assertThrows(IllegalStateException.class,
        () -> new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, closing,
            "/login", true, true).logout(alice, LogoutScope.CurrentSession));
    assertEquals(1, closing.closedVaadin);
    assertEquals(1, closing.invalidatedHttp);

    FailingGateway keeping = new FailingGateway("redirect");
    assertThrows(IllegalStateException.class,
        () -> new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, keeping,
            "/login", false, true).logout(alice, LogoutScope.CurrentSession));
    assertEquals(1, keeping.closedOtherUis, "the other tabs are closed although the redirect failed");
    assertEquals(1, keeping.invalidatedHttp);
  }

  @Test
  @DisplayName("SC099: an invalidation that throws can no longer keep the Vaadin session open")
  void currentSession_invalidateFails_vaadinSessionStillClosed() {
    recordOrderOfAuditAndPolicy();
    FailingGateway gateway = new FailingGateway("invalidateHttp");

    assertThrows(IllegalStateException.class,
        () -> new VaadinLogoutService<>(new RecordingSubjectStore(), String.class, gateway,
            "/login", true, true).logout(alice, LogoutScope.CurrentSession));

    assertEquals(1, gateway.closedVaadin);
    assertTrue(order.indexOf("gateway:closeVaadin") < order.indexOf("gateway:invalidateHttp"), "" + order);
    assertEquals("policy:onLogout", order.getLast(), "the policy is told last: " + order);
  }

  @Test
  @DisplayName("SC099: several failing steps - the first is thrown, the others are suppressed")
  void currentSession_severalFailures_firstThrownOthersSuppressed() {
    VaadinLogoutService<String> service = new VaadinLogoutService<>(new RecordingSubjectStore(),
        String.class, new FailingGateway("closeVaadin") {
          @Override public void redirectTo(String routePath) {
            throw new UnsupportedOperationException("redirect");
          }
        }, "/login", true, true);

    UnsupportedOperationException thrown = assertThrows(UnsupportedOperationException.class,
        () -> service.logout(alice, LogoutScope.CurrentSession));

    assertEquals(1, thrown.getSuppressed().length);
    assertTrue(thrown.getSuppressed()[0] instanceof IllegalStateException);
  }

  static final class RecordingSubjectStore implements SubjectStore {
    Class<?> deletedFor;

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.empty();
    }

    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
    }

    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
      deletedFor = subjectType;
    }
  }

  /** A subject store with a subject bound to the calling thread. */
  static final class SubjectBoundStore implements SubjectStore {
    private final String subject;

    SubjectBoundStore(String subject) {
      this.subject = subject;
    }

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.of(subjectType.cast(subject));
    }

    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
    }

    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
    }
  }

  static final class RecordingGateway implements VaadinLogoutGateway {
    String redirectTarget;
    int closedVaadin;
    int invalidatedHttp;
    long redirectAt;
    long closedVaadinAt;
    long invalidatedHttpAt;
    private long counter;

    @Override public void redirectTo(String routePath) {
      redirectTarget = routePath;
      redirectAt = ++counter;
    }

    @Override public void closeVaadinSession() {
      closedVaadin++;
      closedVaadinAt = ++counter;
    }

    @Override public void invalidateHttpSession() {
      invalidatedHttp++;
      invalidatedHttpAt = ++counter;
    }

    int closedOtherUis;
    String otherUisTarget;
    long closedOtherUisAt;

    @Override public void closeOtherUis(String routePath) {
      closedOtherUis++;
      otherUisTarget = routePath;
      closedOtherUisAt = ++counter;
    }

    String sessionId;

    @Override public String currentSessionId() {
      return sessionId;
    }
  }

  static final class RecordingListener implements LogoutListener {
    final List<String> invocations = new ArrayList<>();

    @Override public void onLogout(SubjectId subjectId, String sessionId, LogoutScope scope) {
      invocations.add(subjectId.value() + "/" + sessionId + "/" + scope);
    }
  }

  static class RecordingSessionPolicy<U>
      implements eu.jsentinel.jcustos.session.SessionPolicy<U> {
    int onLogoutCalls;
    eu.jsentinel.jcustos.session.SessionContext<U> lastContext;

    @Override
    public eu.jsentinel.jcustos.session.SessionDecision beforeNavigation(
        eu.jsentinel.jcustos.session.SessionContext<U> context) {
      return eu.jsentinel.jcustos.session.SessionDecision.Continue.INSTANCE;
    }

    @Override
    public void onLogout(eu.jsentinel.jcustos.session.SessionContext<U> context) {
      onLogoutCalls++;
      lastContext = context;
    }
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
