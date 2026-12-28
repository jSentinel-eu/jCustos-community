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
import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC079 (CWE-613) and SC083 (CWE-613, CWE-770): the security-version drift of a REST session.
 *
 * <p>SC079: until 00.86.00 only {@link RestJCustosVersionFilter} compared the snapshot of a
 * session with the registered {@code JCustosVersionStore}; a request chain that called only
 * {@link RestAuthorizationFilter} or {@link RestAuthenticationFilter} served the session after a
 * role was withdrawn, although the bootstrap listed the store as wired. Both filters now refuse a
 * drifted session themselves (decision SC079-D1).
 *
 * <p>SC083: a session refused as stale has ended, and since 00.87.00 its assurance leaves the
 * bounded store of the installed {@link RestAuthenticationAssurance} with it, as RF02 does for a
 * revoked or expired session.
 *
 * <p>Real filters behind JDK HTTP servers on the loopback interface, a real
 * {@link InMemoryJCustosVersionStore} registered with {@link JCustosServiceResolver}, a real
 * {@link InMemoryAuthenticationAssuranceStore}, a resolver that reads the bearer token, and the
 * {@code RecordingAuditSink} of {@code jCustos-test}. No mocks.
 */
@DisplayName("SC079, SC083 - the REST filters refuse a drifted session and drop its assurance")
class RestVersionDriftHttpTest {

  private static final SubjectId BOB = new SubjectId("bob");
  private static final JCustosVersionKey BOB_KEY = new JCustosVersionKey(TenantId.DEFAULT, BOB);
  private static final String TOKEN = "opaque-token-of-bob";
  private static final String ADMIN_PATH = "/api/admin/report";
  private static final String AUTHORIZATION = "Authorization";

  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore(2, Duration.ofHours(12));
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final RestSubjectResolver resolver = new TokenResolver();
  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private RestAuthenticationAssurance assurance;
  private TotpLoopbackServer authorizationOnly;
  private TotpLoopbackServer authenticationOnly;
  private TotpLoopbackServer versionFilterFirst;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setJCustosVersionStore(versions);
    assurance = new RestAuthenticationAssurance(assurances, resolver, TenantId.DEFAULT);
    assurance.install();

    Method report;
    try {
      report = AdminHandlers.class.getMethod("report", RestRequest.class, RestResponse.class);
    } catch (NoSuchMethodException missing) {
      throw new AssertionError(missing);
    }
    RestAuthorizationFilter authorization = new RestAuthorizationFilter(resolver);
    RestHandler handler = (request, response) -> new AdminHandlers(handled).report(request, response);
    // a router of its own that calls only the authorisation filter - the shape of SC079
    authorizationOnly = new TotpLoopbackServer((request, response) ->
        authorization.authorizeAndHandle(request, response, handler, report, AdminHandlers.class));
    // an endpoint that needs any signed-in subject, behind the authentication filter only
    RestAuthenticationFilter authentication = new RestAuthenticationFilter(resolver);
    authenticationOnly = new TotpLoopbackServer((request, response) ->
        authentication.requireAuthenticated(request, response, handler));
    // the documented chain: the version filter in front of the authorisation filter
    RestJCustosVersionFilter versionFilter = new RestJCustosVersionFilter(resolver,
        new JCustosVersionEnforcer(versions, audit));
    versionFilterFirst = new TotpLoopbackServer((request, response) -> {
      if (versionFilter.allow(request, response)) {
        authorization.authorizeAndHandle(request, response, handler, report, AdminHandlers.class);
      }
    });
  }

  @AfterEach
  void stop() {
    assurance.uninstall();
    authorizationOnly.close();
    authenticationOnly.close();
    versionFilterFirst.close();
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  // ── SC079: the drift reaches every request chain ──

  @Test
  @DisplayName("SC079 a chain of RestAuthorizationFilter only refuses a drifted session: 401 SessionStale, handler not run, one SessionStale")
  void authorizationFilterOnly_refusesDriftedSession() {
    versions.increment(BOB_KEY);

    HttpResponse<String> response = get(authorizationOnly);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode(),
        "until 00.86.00 the ADMIN handler ran for the drifted session");
    assertEquals(RestJCustosVersionFilter.SESSION_STALE_CHALLENGE,
        response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(null));
    assertEquals(0, handled.get(), "the handler must not run");
    SessionStale stale = audit.single(SessionStale.class);
    assertEquals(BOB.value(), stale.subjectId());
    assertEquals(ADMIN_PATH, stale.route());
  }

  @Test
  @DisplayName("SC079 a chain of RestAuthenticationFilter only refuses a drifted session as well")
  void authenticationFilterOnly_refusesDriftedSession() {
    versions.increment(BOB_KEY);

    HttpResponse<String> response = get(authenticationOnly);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertEquals(RestJCustosVersionFilter.SESSION_STALE_CHALLENGE,
        response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(null));
    assertEquals(0, handled.get());
    assertEquals(1, audit.all(SessionStale.class).size());
  }

  @Test
  @DisplayName("SC079 with RestJCustosVersionFilter in front: still one SessionStale per refused request, no double audit")
  void versionFilterInFront_auditsOnce() {
    versions.increment(BOB_KEY);

    HttpResponse<String> response = get(versionFilterFirst);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertEquals(0, handled.get());
    assertEquals(1, audit.all(SessionStale.class).size(), "events: " + audit.events());
  }

  @Test
  @DisplayName("SC079 a current session passes every chain and leaves no SessionStale")
  void currentSession_passesEveryChain() {
    for (TotpLoopbackServer server : new TotpLoopbackServer[]{
        authorizationOnly, authenticationOnly, versionFilterFirst}) {
      assertEquals(HttpStatus.NO_CONTENT.code(), get(server).statusCode());
    }
    assertEquals(3, handled.get());
    assertTrue(audit.all(SessionStale.class).isEmpty(), "events: " + audit.events());
  }

  @Test
  @DisplayName("SC079 without a registered version store nothing is checked")
  void noRegisteredStore_isNotChecked() {
    versions.increment(BOB_KEY);
    JCustosServiceResolver.setJCustosVersionStore(null);

    assertEquals(HttpStatus.NO_CONTENT.code(), get(authorizationOnly).statusCode());
    assertEquals(HttpStatus.NO_CONTENT.code(), get(authenticationOnly).statusCode());
    assertTrue(audit.all(SessionStale.class).isEmpty());
  }

  // ── SC083: the drifted session's assurance leaves the store ──

  @Test
  @DisplayName("SC083 RestJCustosVersionFilter removes the assurance of the session it refuses as stale")
  void versionFilter_removesTheAssurance() {
    SessionId key = recordProof();
    versions.increment(BOB_KEY);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), get(versionFilterFirst).statusCode());

    assertTrue(assurances.find(key).isEmpty(),
        "until 00.86.00 the proofs of the drifted session stayed in the bounded store");
  }

  @Test
  @DisplayName("SC083 the two filters remove it as well when they refuse the drift themselves")
  void filters_removeTheAssurance() {
    for (TotpLoopbackServer server : new TotpLoopbackServer[]{authorizationOnly, authenticationOnly}) {
      SessionId key = recordProof();
      versions.increment(BOB_KEY);

      assertEquals(HttpStatus.UNAUTHORIZED.code(), get(server).statusCode());
      assertTrue(assurances.find(key).isEmpty());
    }
  }

  @Test
  @DisplayName("SC083 a current session keeps its assurance")
  void currentSession_keepsTheAssurance() {
    SessionId key = recordProof();

    assertEquals(HttpStatus.NO_CONTENT.code(), get(versionFilterFirst).statusCode());

    assertTrue(assurances.find(key).isPresent());
  }

  @Test
  @DisplayName("SC083 without the installed lookup the drift is refused and the store is left alone")
  void withoutInstalledLookup_leavesTheStore() {
    assurance.uninstall();
    SessionId key = recordProof();
    versions.increment(BOB_KEY);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), get(versionFilterFirst).statusCode());

    assertTrue(assurances.find(key).isPresent());
  }

  // ── helpers ──

  private SessionId recordProof() {
    SessionId key = RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN));
    Instant now = Instant.now();
    assurances.recordProof(key, TenantId.DEFAULT, BOB,
        AuthenticationProof.deviceBoundKey(now, true), now);
    assertTrue(assurances.find(key).isPresent(), "precondition: the session's assurance");
    return key;
  }

  private HttpResponse<String> get(TotpLoopbackServer server) {
    try {
      return client.send(HttpRequest.newBuilder(server.uri(ADMIN_PATH))
              .header(AUTHORIZATION, "Bearer " + TOKEN)
              .GET().build(),
          HttpResponse.BodyHandlers.ofString());
    } catch (IOException | InterruptedException failure) {
      throw new AssertionError("the request failed", failure);
    }
  }

  /** Reads bob's session from the bearer token; the snapshot of his login is the initial version. */
  private static final class TokenResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return token(request).map(token -> new JCustosSubject(
          BOB.value(), "Bob", Set.of(new RoleName("ADMIN")), Set.of()));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return token(request).map(SessionId::of);
    }

    @Override
    public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
      return token(request).map(token -> new RestJCustosVersionContext(
          BOB, TenantId.DEFAULT, JCustosVersion.INITIAL, token));
    }

    private static Optional<String> token(RestRequest request) {
      return new BearerTokenExtractor().extract(request);
    }
  }

  /** The ADMIN endpoint. */
  public static final class AdminHandlers {
    private final AtomicInteger handled;

    AdminHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @RequiresRole("ADMIN")
    public void report(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.NO_CONTENT.code());
    }
  }
}
