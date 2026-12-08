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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.rest.RestTokenCredentialFilter;
import eu.jsentinel.jcustos.credential.propagation.rest.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB61 (CWE-488, CWE-226): a subject resolver that binds the validated token into the REST
 * credential slot - the pattern of the REST setup guide - must not leave it on the worker
 * thread when the filter refuses the request, because then no handler and no
 * {@link RestTokenCredentialFilter} runs to clear it. The filters, the store and the
 * resolver are real; the resolver is the hand-written one an application would have.
 * {@link RestJCustosVersionFilter} and {@link RestSessionRevocation#allow} ask the resolver for
 * the subject on a revoked session and are covered the same way, as is the public
 * {@link RestCredentialSlotScope} for code of its own that asks a resolver.
 */
@DisplayName("RestAuthorizationFilter / RestAuthenticationFilter - the credential slot does not outlive the call (SB61)")
class RestCredentialSlotScopeTest {

  private static final String TOKEN_OF_USER_A = "synthetic-token-of-user-A";

  private final TokenCredentialStore store = new ThreadLocalTokenCredentialStore();

  @BeforeEach
  @AfterEach
  void reset() {
    store.clear();
    RestSessionRevocation.reset();
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new RecordingAuditSink());
  }

  @Test
  @DisplayName("403 after the resolver bound the token: the slot is empty afterwards")
  void forbidden_leavesNoCredentialBehind() throws NoSuchMethodException {
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();

    new RestAuthorizationFilter(bindingResolver(Set.of(new PermissionName("document:read"))))
        .authorizeAndHandle(requestOfUserA(), response,
            (request, restResponse) -> restResponse.status(HttpStatus.OK.code()), secured());

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertTrue(store.current().isEmpty(), "user A's token stayed on the worker thread");
  }

  @Test
  @DisplayName("deny-by-default after the resolver bound the token: the slot is empty afterwards")
  void denyByDefault_leavesNoCredentialBehind() throws NoSuchMethodException {
    JCustosServiceResolver.setDenyByDefault(true);
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();

    new RestAuthorizationFilter(bindingResolver(Set.of()))
        .authorizeAndHandle(requestOfUserA(), response,
            (request, restResponse) -> restResponse.status(HttpStatus.OK.code()),
            RestAuthorizationFilterTest.HandlerFixture.class.getDeclaredMethod("open"));

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("granted: the handler sees the resolver's credential, the slot is empty afterwards")
  void granted_handlerSeesTheCredential_slotEmptyAfterwards() throws NoSuchMethodException {
    AtomicReference<Optional<TokenCredential>> inHandler = new AtomicReference<>();

    new RestAuthorizationFilter(bindingResolver(Set.of(new PermissionName("document:delete"))))
        .authorizeAndHandle(requestOfUserA(), new RestAuthorizationFilterTest.RecordingResponse(),
            (request, restResponse) -> inHandler.set(store.current()), secured());

    assertEquals(TOKEN_OF_USER_A, inHandler.get().orElseThrow().value());
    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("a handler that throws: the slot is empty afterwards")
  void throwingHandler_leavesNoCredentialBehind() throws NoSuchMethodException {
    RestAuthorizationFilter filter =
        new RestAuthorizationFilter(bindingResolver(Set.of(new PermissionName("document:delete"))));

    assertThrows(IllegalStateException.class, () -> filter.authorizeAndHandle(
        requestOfUserA(), new RestAuthorizationFilterTest.RecordingResponse(),
        (request, restResponse) -> {
          throw new IllegalStateException("handler failed");
        }, secured()));

    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("a credential an enclosing RestTokenCredentialFilter bound is kept for the rest of its scope")
  void enclosingCredentialFilter_keepsItsCredential() throws NoSuchMethodException {
    RestTokenCredentialFilter credentialFilter = new RestTokenCredentialFilter(store);
    RestAuthorizationFilter filter =
        new RestAuthorizationFilter(bindingResolver(Set.of(new PermissionName("document:read"))));
    AtomicReference<Optional<TokenCredential>> afterAuthorization = new AtomicReference<>();
    AtomicReference<Optional<TokenCredential>> boundByOuterFilter = new AtomicReference<>();
    Method secured = secured();

    credentialFilter.runWithCredential(requestOfUserA(), () -> {
      boundByOuterFilter.set(store.current());
      filter.authorizeAndHandle(requestOfUserA(),
          new RestAuthorizationFilterTest.RecordingResponse(),
          (request, restResponse) -> restResponse.status(HttpStatus.OK.code()), secured);
      afterAuthorization.set(store.current());
    });

    assertSame(boundByOuterFilter.get().orElseThrow(), afterAuthorization.get().orElseThrow(),
        "the authorisation filter restores the slot, it does not empty an enclosing scope");
    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("RestAuthenticationFilter: an expired session after the resolver bound the token leaves the slot empty")
  void authenticationFilter_refusal_leavesNoCredentialBehind() {
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    JCustosServiceResolver.setSessionPolicy(new RestAuthenticationFilterTest.IdleTimeoutPolicy<>());
    Instant loggedInAt = Instant.parse("2026-05-08T10:00:00Z");
    RestSubjectResolver binding = bindingResolver(Set.of());
    RestSubjectResolver resolver = new RestSubjectResolver() {
      @Override
      public Optional<JCustosSubject> resolveSubject(RestRequest request) {
        return binding.resolveSubject(request);
      }

      @Override
      public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
        return Optional.of(new SessionMetadata("user-a", loggedInAt, loggedInAt));
      }
    };

    new RestAuthenticationFilter(resolver).requireAuthenticated(requestOfUserA(), response,
        (request, restResponse) -> restResponse.status(HttpStatus.OK.code()));

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    assertTrue(store.current().isEmpty(), "user A's token stayed on the worker thread");
  }

  @Test
  @DisplayName("RestSessionRevocation.allow: a revoked session after the resolver bound the token leaves the slot empty")
  void sessionRevocationAllow_revoked_leavesNoCredentialBehind() {
    revokeSessionOfUserA();
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();

    boolean allowed = RestSessionRevocation.allow(
        bindingResolver(Set.of()), requestOfUserA(), response);

    assertFalse(allowed);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    assertTrue(store.current().isEmpty(), "user A's token stayed on the worker thread");
  }

  @Test
  @DisplayName("RestJCustosVersionFilter.allow: a revoked session after the resolver bound the token leaves the slot empty")
  void versionFilterAllow_revoked_leavesNoCredentialBehind() {
    revokeSessionOfUserA();
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    RestJCustosVersionFilter filter = new RestJCustosVersionFilter(bindingResolver(Set.of()),
        new JCustosVersionEnforcer(new InMemoryJCustosVersionStore(), new RecordingAuditSink()));

    boolean allowed = filter.allow(requestOfUserA(), response);

    assertFalse(allowed);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    assertTrue(store.current().isEmpty(), "user A's token stayed on the worker thread");
  }

  @Test
  @DisplayName("version filter refuses user A, then an anonymous request: its handler sees no credential")
  void versionFilterRefusal_nextRequestOnTheThread_seesNoCredential() throws NoSuchMethodException {
    revokeSessionOfUserA();
    RestSubjectResolver resolver = bindingResolver(Set.of());
    RestJCustosVersionFilter versionFilter = new RestJCustosVersionFilter(resolver,
        new JCustosVersionEnforcer(new InMemoryJCustosVersionStore(), new RecordingAuditSink()));
    RestAuthorizationFilter authorizationFilter = new RestAuthorizationFilter(resolver);
    AtomicReference<Optional<TokenCredential>> inHandler = new AtomicReference<>();

    assertFalse(versionFilter.allow(requestOfUserA(), new RestAuthorizationFilterTest.RecordingResponse()));
    RestRequest anonymous = new RestAuthorizationFilterTest.SimpleRestRequest(
        "GET", "/api/public", Map.of(), Map.of());
    assertTrue(versionFilter.allow(anonymous, new RestAuthorizationFilterTest.RecordingResponse()));
    authorizationFilter.authorizeAndHandle(anonymous,
        new RestAuthorizationFilterTest.RecordingResponse(),
        (request, restResponse) -> inHandler.set(store.current()),
        RestAuthorizationFilterTest.HandlerFixture.class.getDeclaredMethod("open"));

    assertTrue(inHandler.get().isEmpty(), "the anonymous caller's handler saw user A's token");
  }

  @Test
  @DisplayName("RestCredentialSlotScope.call: returns the result and restores the entry state, also after a failure")
  void scopeCall_returnsResult_andRestoresEntryState() {
    BearerToken enclosing = new BearerToken("synthetic-token-of-the-enclosing-scope");
    store.bind(enclosing);

    String result = RestCredentialSlotScope.call(() -> {
      store.bind(new BearerToken(TOKEN_OF_USER_A));
      return "resolved";
    });
    assertEquals("resolved", result);
    assertSame(enclosing, store.current().orElseThrow());

    store.clear();
    assertThrows(IllegalStateException.class, () -> RestCredentialSlotScope.call(() -> {
      store.bind(new BearerToken(TOKEN_OF_USER_A));
      throw new IllegalStateException("resolver failed");
    }));
    assertTrue(store.current().isEmpty());
  }

  private static void revokeSessionOfUserA() {
    InMemorySessionStore sessions = new InMemorySessionStore();
    Instant login = Instant.now().minusSeconds(60);
    sessions.save(new SessionRecord(sessionOfUserA(), new SubjectId("user-a"), TenantId.DEFAULT,
        login, login, JCustosVersion.INITIAL, SessionStatus.REVOKED));
    RestSessionRevocation.useSessionStore(sessions);
  }

  private static SessionId sessionOfUserA() {
    return SessionId.of(SessionRef.of(TOKEN_OF_USER_A));
  }

  /** What the REST setup guide shows: validate the bearer, bind it, return the subject. */
  private RestSubjectResolver bindingResolver(Set<PermissionName> permissions) {
    BearerTokenExtractor extractor = new BearerTokenExtractor();
    return new RestSubjectResolver() {
      @Override
      public Optional<JCustosSubject> resolveSubject(RestRequest request) {
        return extractor.extract(request).map(raw -> {
          store.bind(new BearerToken(raw));
          return new JCustosSubject("user-a", "User A", Set.of(), permissions);
        });
      }

      @Override
      public Optional<SessionId> resolveSessionId(RestRequest request) {
        return extractor.extract(request).map(raw -> SessionId.of(SessionRef.of(raw)));
      }
    };
  }

  private static RestRequest requestOfUserA() {
    return new RestAuthorizationFilterTest.SimpleRestRequest("GET", "/api/admin/report",
        Map.of("Authorization", "Bearer " + TOKEN_OF_USER_A), Map.of());
  }

  private static Method secured() throws NoSuchMethodException {
    return RestAuthorizationFilterTest.HandlerFixture.class.getDeclaredMethod("delete");
  }
}
