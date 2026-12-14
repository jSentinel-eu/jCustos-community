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
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.InMemorySubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static eu.jsentinel.jcustos.rest.TotpRestFixture.assertProblem;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.json;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.verifyBody;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF02 (exit review of 00.86.00, CWE-770): the assurance of a REST session ends with the
 * session. Until then nothing on REST removed it, so a bounded assurance store that had seen its
 * bound of second-factor sign-ins refused every further one with {@code 503} until a restart.
 *
 * <p>Real wiring of {@link TotpRestFixture} - TOTP sign-ins through the endpoints over a JDK
 * HTTP server on the loopback interface - over an assurance store bounded to two sessions, with
 * the {@link RestAuthenticationAssurance} installed as the application does. The application's
 * logout endpoint is a {@link RestHandler} of its own on a second loopback server, and an
 * endpoint of the application that only needs a signed-in subject sits behind a
 * {@link RestAuthenticationFilter} on a third one (the TOTP endpoints of the fixture go through
 * {@link RestAuthorizationFilter}). No mocks.</p>
 */
@DisplayName("RF02 - the assurance of a REST session ends with the session")
class RestAssuranceLifetimeHttpTest {

  /** The bound of the assurance store: the enrolment session and one signed-in session. */
  private static final int BOUND = 2;
  private static final Duration LIFETIME = Duration.ofHours(12);

  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore(BOUND, LIFETIME);
  private TotpRestFixture fixture;
  private RestAuthenticationAssurance assurance;
  private TotpLoopbackServer logoutServer;
  private TotpLoopbackServer authenticatedServer;

  private void start() throws IOException {
    start(true);
  }

  /** @param installLookup whether the application registers the lookup with {@code install()} */
  private void start(boolean installLookup) throws IOException {
    fixture = new TotpRestFixture(store, (f, builder) -> builder);
    assurance = new RestAuthenticationAssurance(store, fixture.sessions, TenantId.DEFAULT);
    if (installLookup) {
      assurance.install();
    }
    // an endpoint of the application that needs a signed-in subject, no permission
    RestAuthenticationFilter authenticated = new RestAuthenticationFilter(fixture.sessions);
    authenticatedServer = new TotpLoopbackServer((request, response) ->
        authenticated.requireAuthenticated(request, response,
            (r, w) -> w.status(HttpStatus.NO_CONTENT.code())));
    // the application's logout endpoint: the assurance first, while the resolver still knows
    // the token, then the token and the session record
    logoutServer = new TotpLoopbackServer((request, response) -> {
      assurance.endSessionOf(request);
      fixture.sessions.resolveSessionId(request).ifPresent(fixture.sessionStore::delete);
      new BearerTokenExtractor().extract(request).ifPresent(fixture.sessions::forget);
      response.status(HttpStatus.NO_CONTENT.code());
    });
  }

  @AfterEach
  void stop() {
    if (assurance != null) {
      assurance.uninstall();
    }
    if (logoutServer != null) {
      logoutServer.close();
    }
    if (authenticatedServer != null) {
      authenticatedServer.close();
    }
    if (fixture != null) {
      fixture.close();
    }
  }

  /** A TOTP sign-in after the password through the endpoint. */
  private HttpResponse<String> signIn(TotpRestFixture.App app) {
    fixture.nextStep();
    return fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(fixture.interimFor("alice"), app.code()), null);
  }

  private String signedIn(TotpRestFixture.App app) {
    HttpResponse<String> response = signIn(app);
    assertEquals(HttpStatus.OK.code(), response.statusCode(), response.body());
    return (String) json(response).get("accessToken");
  }

  private int logout(String accessToken) {
    try {
      return fixture.client.send(HttpRequest.newBuilder(logoutServer.uri("/logout"))
              .header("Authorization", "Bearer " + accessToken)
              .POST(HttpRequest.BodyPublishers.noBody()).build(),
          HttpResponse.BodyHandlers.ofString()).statusCode();
    } catch (IOException | InterruptedException failure) {
      throw new AssertionError("the logout request failed", failure);
    }
  }

  /** A request to the endpoint behind {@link RestAuthenticationFilter}. */
  private int authenticatedRequest(String accessToken) {
    try {
      return fixture.client.send(HttpRequest.newBuilder(authenticatedServer.uri("/profile"))
              .header("Authorization", "Bearer " + accessToken)
              .GET().build(),
          HttpResponse.BodyHandlers.ofString()).statusCode();
    } catch (IOException | InterruptedException failure) {
      throw new AssertionError("the authenticated request failed", failure);
    }
  }

  /** Moves the session record's creation back past the absolute lifetime of the default policy. */
  private void expire(SessionId session) {
    SessionRecord record = fixture.sessionStore.findById(session).orElseThrow();
    fixture.sessionStore.save(new SessionRecord(record.sessionId(), record.subjectId(),
        record.tenant(), record.createdAt().minus(LIFETIME.plusHours(1)),
        record.lastActivityAt(), record.securityVersionAtLogin(), record.status()));
  }

  @Test
  @DisplayName("a store bounded to N takes N+1 sign-ins over time as sessions end and age out")
  void boundedStoreKeepsSigningIn() throws IOException {
    start();
    TotpRestFixture.App app = fixture.enrol("alice");
    assertEquals(1, store.size(), "the enrolment session");

    // 1: the store is full after this sign-in
    String first = signedIn(app);
    assertEquals(BOUND, store.size());

    // the session ends through the application's logout - the next sign-in has room
    assertEquals(HttpStatus.NO_CONTENT.code(), logout(first));
    assertEquals(BOUND - 1, store.size());
    String second = signedIn(app);
    assertEquals(BOUND, store.size());

    // an administrator revokes the second session; its next request is refused and takes the
    // assurance along
    SessionId secondSession = fixture.sessions.sessionIdOf(second).orElseThrow();
    fixture.sessionStore.save(fixture.sessionStore.findById(secondSession).orElseThrow()
        .withStatus(SessionStatus.REVOKED));
    HttpResponse<String> refused =
        fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH, null, second);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), refused.statusCode(), refused.body());
    assertTrue(fixture.assuranceOf(secondSession).isEmpty());
    assertEquals(BOUND - 1, store.size());

    // 3: full again, and nobody logs out
    String third = signedIn(app);
    assertEquals(BOUND, store.size());

    // the sessions are abandoned; past the session lifetime the next sign-in (N+1) still works
    fixture.clock.advance(LIFETIME.plusMinutes(1));
    String fourth = signedIn(app);
    SessionId fourthSession = fixture.sessions.sessionIdOf(fourth).orElseThrow();
    assertTrue(fixture.assuranceOf(fourthSession).isPresent());
    assertTrue(fixture.assuranceOf(fixture.sessions.sessionIdOf(third).orElseThrow()).isEmpty(),
        "the abandoned session aged out");
    assertEquals(1, store.size());
  }

  @Test
  @DisplayName("a REST logout removes the session's assurance: the store is back to its size")
  void logoutRemovesTheAssurance() throws IOException {
    start();
    TotpRestFixture.App app = fixture.enrol("alice");
    int before = store.size();
    String token = signedIn(app);
    SessionId session = fixture.sessions.sessionIdOf(token).orElseThrow();
    assertTrue(fixture.assuranceOf(session).isPresent());
    assertEquals(before + 1, store.size());

    assertEquals(HttpStatus.NO_CONTENT.code(), logout(token));

    assertEquals(before, store.size());
    assertTrue(fixture.assuranceOf(session).isEmpty());
  }

  @Test
  @DisplayName("RestAuthorizationFilter refuses an expired session and removes its assurance")
  void expiredSessionRemovesTheAssurance() throws IOException {
    start();
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = signedIn(app);
    SessionId session = fixture.sessions.sessionIdOf(token).orElseThrow();
    // the record's absolute lifetime of the secure default policy has passed: the record says
    // it was created long ago
    expire(session);

    HttpResponse<String> refused =
        fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), refused.statusCode(), refused.body());
    assertTrue(fixture.assuranceOf(session).isEmpty());
  }

  @Test
  @DisplayName("RestAuthenticationFilter refuses an expired session and removes its assurance")
  void authenticationFilterRemovesTheAssuranceOfAnExpiredSession() throws IOException {
    start();
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = signedIn(app);
    SessionId session = fixture.sessions.sessionIdOf(token).orElseThrow();
    assertEquals(HttpStatus.NO_CONTENT.code(), authenticatedRequest(token),
        "the live session passes the filter");
    assertTrue(fixture.assuranceOf(session).isPresent());
    int before = store.size();

    expire(session);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), authenticatedRequest(token));
    assertTrue(fixture.assuranceOf(session).isEmpty(), "the lifetime branch of "
        + "RestAuthenticationFilter removed the assurance");
    assertEquals(before - 1, store.size());
  }

  @Test
  @DisplayName("RestAuthenticationFilter without an installed lookup refuses as before and leaves the store alone")
  void authenticationFilterWithoutLookupLeavesTheStore() throws IOException {
    start(false);
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = signedIn(app);
    SessionId session = fixture.sessions.sessionIdOf(token).orElseThrow();
    int before = store.size();

    expire(session);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), authenticatedRequest(token),
        "the expired session is refused whether or not the lookup is installed");
    assertTrue(fixture.assuranceOf(session).isPresent(), "without the lookup nothing changes");
    assertEquals(before, store.size());
  }

  @Test
  @DisplayName("the logout listener removes the one session a logout names, and no other")
  void logoutListenerRemovesTheNamedSession() throws IOException {
    start();
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = signedIn(app);
    SessionId session = fixture.sessions.sessionIdOf(token).orElseThrow();
    assertEquals(BOUND, store.size(), "the enrolment and the signed-in session");

    // a LogoutService that knows the current session tells it by its id
    assurance.logoutListener().onLogout(SubjectId.of("alice"), session.value(),
        LogoutScope.CurrentSession);

    assertTrue(fixture.assuranceOf(session).isEmpty());
    assertEquals(BOUND - 1, store.size(), "the enrolment session of alice is untouched: a "
        + "CurrentSession logout does not remove all assurances of the subject");
    // a CurrentSession logout without a session id (the core service) removes nothing
    assurance.logoutListener().onLogout(SubjectId.of("alice"), null, LogoutScope.CurrentSession);
    assertEquals(BOUND - 1, store.size());
  }

  @Test
  @DisplayName("a logout of all sessions of the subject removes all its assurances")
  void logoutOfAllSessionsRemovesThem() throws IOException {
    start();
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = signedIn(app);
    SessionId session = fixture.sessions.sessionIdOf(token).orElseThrow();
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(SubjectId.of("alice"), session.value());
    SubjectClearingLogoutService<JCustosSubject> logout = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), JCustosSubject.class, registry, fixture.audit);
    logout.addListener(assurance.logoutListener());

    logout.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject);

    assertEquals(0, store.size(), "the signed-in and the enrolment session of alice");
  }

  @Test
  @DisplayName("a store full of live sessions still refuses the next sign-in (fail closed)")
  void fullOfLiveSessionsStillRefuses() throws IOException {
    start();
    TotpRestFixture.App app = fixture.enrol("alice");
    signedIn(app);
    assertEquals(BOUND, store.size());

    HttpResponse<String> refused = signIn(app);

    assertProblem(refused, HttpStatus.SERVICE_UNAVAILABLE, TotpVerificationError.UNAVAILABLE);
    assertEquals(BOUND, store.size());
    assertFalse(fixture.appSessions.abandoned.isEmpty(), "the session of the refused sign-in "
        + "was taken back");
  }
}
