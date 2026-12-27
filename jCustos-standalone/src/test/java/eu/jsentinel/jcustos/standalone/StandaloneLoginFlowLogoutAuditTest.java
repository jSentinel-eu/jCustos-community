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
package eu.jsentinel.jcustos.standalone;

import eu.jsentinel.jcustos.audit.LogoutIncomplete;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL178 (CWE-778): {@link StandaloneLoginFlow#logout()} hands the logout to the registered
 * {@link LogoutService}, so its listeners run and the logout is audited; without a service the
 * flow audits it itself. Until 00.87.00 the flow bypassed the service. Real subject store, real
 * {@link SubjectClearingLogoutService}, a recording audit sink and a real token store; no mocks.
 */
@DisplayName("SL178 - StandaloneLoginFlow.logout() reaches the LogoutService and is audited")
class StandaloneLoginFlowLogoutAuditTest {

  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");
  private static final String USER = "alice";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final ThreadLocalSubjectStore subjects = new ThreadLocalSubjectStore();
  private final TokenCredentialStore tokens = new InMemoryTokenCredentialStore();
  private final List<String> listenerCalls = new CopyOnWriteArrayList<>();
  private StandaloneLoginFlow<String, String> flow;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(subjects);
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    // the audited subject id is the one of the registered resolver, as for every producer
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    flow = new StandaloneLoginFlow<>(new NameIsPassword(), Clock.fixed(T0, ZoneOffset.UTC));
  }

  @AfterEach
  void tearDown() {
    subjects.deleteCurrentSubject(String.class);
    tokens.clear();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("with a SubjectClearingLogoutService: one LogoutPerformed, the listener once, store and token slot empty")
  void registeredService_isCalledAndAudits() {
    SubjectClearingLogoutService<String> service =
        new SubjectClearingLogoutService<>(subjects, String.class);
    service.addListener((subjectId, sessionId, scope) ->
        listenerCalls.add(subjectId.value() + "|" + scope));
    JCustosServiceResolver.setLogoutService(service);

    loginAndBindToken();
    flow.logout();

    LogoutPerformed logout = audit.single(LogoutPerformed.class);
    assertEquals(USER, logout.subjectId());
    assertEquals(LogoutScope.CurrentSession, logout.scope());
    assertEquals(List.of(USER + "|" + LogoutScope.CurrentSession), listenerCalls);
    assertTrue(subjects.currentSubject(String.class).isEmpty());
    assertTrue(tokens.current().isEmpty());
  }

  @Test
  @DisplayName("without a LogoutService: the flow publishes exactly one LogoutPerformed itself")
  void noService_flowAudits() {
    assertTrue(JCustosServiceResolver.findLogoutService().isEmpty());

    loginAndBindToken();
    flow.logout();

    LogoutPerformed logout = audit.single(LogoutPerformed.class);
    assertEquals(USER, logout.subjectId());
    assertEquals(LogoutScope.CurrentSession, logout.scope());
    assertEquals(T0, logout.timestamp(), "the flow's clock stamps the event");
    assertNull(logout.sessionId());
    assertTrue(subjects.currentSubject(String.class).isEmpty());
    assertTrue(tokens.current().isEmpty());
  }

  @Test
  @DisplayName("logout without a login, and a second logout, neither call the service nor audit")
  void noBoundSubject_nothingIsCalledOrAudited() {
    SubjectClearingLogoutService<String> service =
        new SubjectClearingLogoutService<>(subjects, String.class);
    service.addListener((subjectId, sessionId, scope) -> listenerCalls.add(subjectId.value()));
    JCustosServiceResolver.setLogoutService(service);

    flow.logout();
    assertTrue(audit.all(LogoutPerformed.class).isEmpty(), audit.events().toString());
    assertTrue(listenerCalls.isEmpty());

    loginAndBindToken();
    flow.logout();
    flow.logout();
    assertEquals(1, audit.all(LogoutPerformed.class).size(), audit.events().toString());
    assertEquals(1, listenerCalls.size(), listenerCalls.toString());
  }

  @Test
  @DisplayName("a LogoutService that throws does not keep the local session alive")
  void throwingService_localStateIsClearedAnyway() {
    ThrowingLogoutService throwing = new ThrowingLogoutService();
    JCustosServiceResolver.setLogoutService(throwing);

    loginAndBindToken();
    flow.logout();

    assertEquals(1, throwing.calls, "the service is asked once");
    assertTrue(subjects.currentSubject(String.class).isEmpty(),
        "the subject binding is removed although the service threw");
    assertTrue(tokens.current().isEmpty(), "the token slot is cleared although the service threw");
    LogoutIncomplete incomplete = audit.single(LogoutIncomplete.class);
    assertEquals(USER, incomplete.subjectId());
    assertEquals(LogoutScope.CurrentSession, incomplete.scope());
    assertEquals(1, incomplete.failedListeners(), "the failed service counts as one");
    assertEquals(T0, incomplete.timestamp());
    assertTrue(audit.all(LogoutPerformed.class).isEmpty(),
        "the flow does not claim a complete logout: " + audit.events());
  }

  @Test
  @DisplayName("a SubjectStore whose lookup throws still has its binding and the token slot cleared")
  void throwingSubjectLookup_localStateIsClearedAnyway() {
    LookupFailingSubjectStore failing = new LookupFailingSubjectStore();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(failing);
    SubjectClearingLogoutService<String> service =
        new SubjectClearingLogoutService<>(failing, String.class);
    service.addListener((subjectId, sessionId, scope) -> listenerCalls.add(subjectId.value()));
    JCustosServiceResolver.setLogoutService(service);

    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class, flow.login(USER, USER));
    flow.bindToken(new BearerToken("synthetic-token-value"));
    failing.failLookups = true;

    flow.logout();

    assertTrue(failing.deleted, "deleteCurrentSubject runs although the lookup threw");
    assertTrue(tokens.current().isEmpty(), "the token slot is cleared although the lookup threw");
    failing.failLookups = false;
    assertTrue(failing.currentSubject(String.class).isEmpty());
    assertTrue(listenerCalls.isEmpty(), "without a readable subject the service is not called");
    assertTrue(audit.all(LogoutPerformed.class).isEmpty(), audit.events().toString());
    failing.deleteCurrentSubject(String.class);
  }

  private void loginAndBindToken() {
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class, flow.login(USER, USER));
    flow.bindToken(new BearerToken("synthetic-token-value"));
    assertFalse(tokens.current().isEmpty());
  }

  /** A real authentication service: the password equals the user name. */
  private static final class NameIsPassword implements AuthenticationService<String, String> {
    @Override public boolean checkCredentials(String credentials) { return USER.equals(credentials); }
    @Override public String loadSubject(String credentials) { return credentials; }
    @Override public Class<String> subjectType() { return String.class; }
  }

  /**
   * A real subject store whose lookup can be made to fail (no mock); the binding itself lives in
   * a {@link ThreadLocalSubjectStore}.
   */
  private static final class LookupFailingSubjectStore
      implements eu.jsentinel.jcustos.authorization.api.SubjectStore {
    private final ThreadLocalSubjectStore delegate = new ThreadLocalSubjectStore();
    volatile boolean failLookups;
    volatile boolean deleted;

    @Override
    public <T> java.util.Optional<T> currentSubject(Class<T> subjectType) {
      if (failLookups) {
        throw new IllegalStateException("synthetic failure of the subject lookup");
      }
      return delegate.currentSubject(subjectType);
    }

    @Override
    public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      delegate.setCurrentSubject(subject, subjectType);
    }

    @Override
    public <T> void deleteCurrentSubject(Class<T> subjectType) {
      deleted = true;
      delegate.deleteCurrentSubject(subjectType);
    }
  }

  /** A real, faulty service implementation (no mock). */
  private static final class ThrowingLogoutService implements LogoutService {
    int calls;

    @Override
    public void logout(SubjectId subjectId, LogoutScope scope) {
      calls++;
      throw new IllegalStateException("synthetic failure of the logout service");
    }

    @Override
    public void addListener(LogoutListener listener) {
      // no listeners
    }

    @Override
    public void removeListener(LogoutListener listener) {
      // no listeners
    }
  }
}
