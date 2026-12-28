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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.StoreFailurePolicy;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC084 (CWE-636, CWE-613): a {@link SessionStore} that throws used to switch the revocation
 * check off even in the strict mode {@code requireRecord(true)}, whose promise is that a
 * session id without a known record is refused on every node. Since 00.87.00
 * {@link RestSessionRevocation#onStoreFailure(StoreFailurePolicy)} decides, and the strict
 * mode implies {@link StoreFailurePolicy#REFUSE} (decision SC084-D1).
 *
 * <p>A real {@link InMemorySessionStore} behind a JDK dynamic proxy whose {@code findById}
 * throws while a flag is set; the real filters, the real {@link RestRefusalAudit} and a
 * recording audit sink; one case over a JDK {@link HttpServer} on loopback.
 */
@DisplayName("REST session revocation - a failing session store (SC084)")
class RestSessionRevocationStoreFailureTest {

  private static final String ACTIVE_TOKEN = "synthetic-token-active-0001";
  private static final String REVOKED_TOKEN = "synthetic-token-revoked-0002";
  private static final String UNKNOWN_TOKEN = "synthetic-token-unknown-0003";
  private static final String ROUTE = "/api/documents/42";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySessionStore records = new InMemorySessionStore();
  private final AtomicBoolean storeDown = new AtomicBoolean();
  private final SessionStore store = failing(records, storeDown);
  private final List<String> mappedReasons = new ArrayList<>();

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    RestSessionRevocation.reset();
    RestRefusalAudit.flushAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    // a recording mapper in front of the default one: the reason the refusal is rendered with
    HttpStatusDecisionMapper rendering = new HttpStatusDecisionMapper();
    RestDecisionContext.publish((decision, response) -> {
      if (decision instanceof AuthorizationDecision.Unauthenticated unauthenticated) {
        mappedReasons.add(unauthenticated.reason());
      }
      return rendering.apply(decision, response);
    });
    RestSessionRevocation.useSessionStore(store);
    records.save(record(ACTIVE_TOKEN, SessionStatus.ACTIVE, Duration.ofMinutes(1)));
    records.save(record(REVOKED_TOKEN, SessionStatus.REVOKED, Duration.ofMinutes(1)));
  }

  @AfterEach
  void tearDown() {
    RestRefusalAudit.flushAll();
    RestSessionRevocation.reset();
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  // ── the policy ──

  @Test
  @DisplayName("the policy: PROCEED by default, REFUSE implied by requireRecord(true), an explicit policy wins, reset forgets it")
  void policyResolution() {
    assertEquals(StoreFailurePolicy.PROCEED, RestSessionRevocation.storeFailurePolicy());
    RestSessionRevocation.requireRecord(true);
    assertEquals(StoreFailurePolicy.REFUSE, RestSessionRevocation.storeFailurePolicy());
    RestSessionRevocation.onStoreFailure(StoreFailurePolicy.PROCEED);
    assertEquals(StoreFailurePolicy.PROCEED, RestSessionRevocation.storeFailurePolicy(),
        "an explicit policy takes precedence over the mode");
    RestSessionRevocation.onStoreFailure(null);
    assertEquals(StoreFailurePolicy.REFUSE, RestSessionRevocation.storeFailurePolicy());
    RestSessionRevocation.requireRecord(false);
    RestSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    assertEquals(StoreFailurePolicy.REFUSE, RestSessionRevocation.storeFailurePolicy());
    RestSessionRevocation.reset();
    assertEquals(StoreFailurePolicy.PROCEED, RestSessionRevocation.storeFailurePolicy());
  }

  // ── acceptance 1: the store answers ──

  @Test
  @DisplayName("requireRecord(true), store answering: ACTIVE is served, REVOKED and an unknown id are refused")
  void strictMode_storeAnswering_unchanged() {
    RestSessionRevocation.requireRecord(true);

    assertTrue(RestSessionRevocation.allow(resolver(), request(ACTIVE_TOKEN), new Captured()));
    Captured revoked = new Captured();
    assertFalse(RestSessionRevocation.allow(resolver(), request(REVOKED_TOKEN), revoked));
    assertEquals(HttpStatus.UNAUTHORIZED.code(), revoked.status);
    Captured unknown = new Captured();
    assertFalse(RestSessionRevocation.allow(resolver(), request(UNKNOWN_TOKEN), unknown));
    assertEquals(HttpStatus.UNAUTHORIZED.code(), unknown.status);
    assertEquals(List.of(RestSessionRevocation.DECISION_REASON,
        RestSessionRevocation.DECISION_REASON), mappedReasons);
  }

  // ── acceptance 2: the finding ──

  @Test
  @DisplayName("requireRecord(true), store down, no explicit policy: ACTIVE, REVOKED and unknown ids are refused with 401, the handler does not run")
  void strictMode_storeDown_refusesEveryRequest() {
    RestSessionRevocation.requireRecord(true);
    storeDown.set(true);

    for (String token : List.of(ACTIVE_TOKEN, REVOKED_TOKEN, UNKNOWN_TOKEN)) {
      Outcome outcome = throughAuthentication(token, resolver());
      assertFalse(outcome.handlerRan, "the handler must not run while the store is down: " + token);
      assertEquals(HttpStatus.UNAUTHORIZED.code(), outcome.response.status, token);
      assertEquals(HttpStatusDecisionMapper.BEARER_CHALLENGE,
          outcome.response.headers.get(RestHeaders.WWW_AUTHENTICATE));
    }
    assertEquals(List.of(RestSessionRevocation.DECISION_REASON_STORE_UNAVAILABLE,
        RestSessionRevocation.DECISION_REASON_STORE_UNAVAILABLE,
        RestSessionRevocation.DECISION_REASON_STORE_UNAVAILABLE), mappedReasons);
    for (SessionInvalidated event : audit.all(SessionInvalidated.class)) {
      assertEquals(RestSessionRevocation.REASON_STORE_UNAVAILABLE, event.reason());
      assertEquals("alice", event.subjectId());
    }
  }

  @Test
  @DisplayName("REFUSE: three requests of one session within the interval give one SessionInvalidated(StoreUnavailable) at once, the rest counted")
  void refuse_auditIsBundledPerSession() {
    RestSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    storeDown.set(true);

    for (int i = 0; i < 3; i++) {
      assertFalse(RestSessionRevocation.allow(resolver(), request(REVOKED_TOKEN), new Captured()));
    }

    SessionInvalidated first = audit.single(SessionInvalidated.class);
    assertEquals(RestSessionRevocation.REASON_STORE_UNAVAILABLE, first.reason());
    assertEquals(SessionRef.of(REVOKED_TOKEN), first.sessionId());
    assertFalse(first.toString().contains(REVOKED_TOKEN), "the token must not reach the audit event");
    RestRefusalAudit.flushAll();
    assertEquals(3, audit.all(SessionInvalidated.class).stream()
        .mapToInt(SessionInvalidated::refusalCount).sum(), "every refusal is counted: " + audit.events());
  }

  @Test
  @DisplayName("REFUSE through the authorisation and the version filter as well; the handler never runs")
  void refuse_otherFilters() throws NoSuchMethodException {
    RestSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    storeDown.set(true);

    Outcome authorized = new Outcome();
    new RestAuthorizationFilter(resolver()).authorizeAndHandle(request(ACTIVE_TOKEN),
        authorized.response, (rq, rs) -> authorized.handlerRan = true,
        RestSessionRevocationTest.Handlers.class.getDeclaredMethod("delete"),
        RestSessionRevocationTest.Handlers.class);
    assertFalse(authorized.handlerRan);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), authorized.response.status);

    Captured versioned = new Captured();
    assertFalse(new RestJCustosVersionFilter(resolver(),
        new eu.jsentinel.jcustos.session.JCustosVersionEnforcer(
            new eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore(), audit))
        .allow(request(ACTIVE_TOKEN), versioned));
    assertEquals(HttpStatus.UNAUTHORIZED.code(), versioned.status);
    assertEquals(List.of(RestSessionRevocation.DECISION_REASON_STORE_UNAVAILABLE,
        RestSessionRevocation.DECISION_REASON_STORE_UNAVAILABLE), mappedReasons);
  }

  @Test
  @DisplayName("REFUSE keeps the session's assurance: the session is not known to have ended")
  void refuse_keepsTheAssurance() {
    InMemoryAuthenticationAssuranceStore proofs = new InMemoryAuthenticationAssuranceStore();
    RestAuthenticationAssurance lookup =
        new RestAuthenticationAssurance(proofs, resolver(), TenantId.DEFAULT);
    lookup.install();
    try {
      SessionId key = RestAuthenticationAssurance.sessionKey(sessionIdOf(ACTIVE_TOKEN));
      Instant now = Instant.now();
      proofs.recordProof(key, TenantId.DEFAULT, SubjectId.of("alice"),
          AuthenticationProof.deviceBoundKey(now, true), now);
      RestSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
      storeDown.set(true);

      assertFalse(RestSessionRevocation.allow(resolver(), request(ACTIVE_TOKEN), new Captured()));

      assertTrue(proofs.find(key).isPresent(), "the proofs must survive a store outage");
      storeDown.set(false);
      assertTrue(RestSessionRevocation.allow(resolver(), request(ACTIVE_TOKEN), new Captured()),
          "once the store answers, the intact session works again");
    } finally {
      lookup.uninstall();
    }
  }

  // ── acceptance 3 and 4: proceeding ──

  @Test
  @DisplayName("PROCEED, store down: the request is served, the failure counted by the warning, no audit event")
  void proceed_servesAndWarns() {
    RestSessionRevocation.requireRecord(true);
    RestSessionRevocation.onStoreFailure(StoreFailurePolicy.PROCEED);
    storeDown.set(true);
    long before = warningOccurrences();

    assertTrue(throughAuthentication(REVOKED_TOKEN, resolver()).handlerRan);

    assertEquals(1L, warningOccurrences() - before, "the failure is seen by the warning");
    assertTrue(audit.all(SessionInvalidated.class).isEmpty(), audit.events().toString());
    assertTrue(mappedReasons.isEmpty());
  }

  @Test
  @DisplayName("default mode (JS-SEC-131), store down: unchanged, the request is served")
  void defaultMode_storeDown_proceeds() {
    storeDown.set(true);

    assertTrue(throughAuthentication(REVOKED_TOKEN, resolver()).handlerRan);
    assertTrue(RestSessionRevocation.allow(resolver(), request(UNKNOWN_TOKEN), new Captured()));
    assertTrue(audit.all(SessionInvalidated.class).isEmpty());
  }

  // ── acceptance 5: the SB60 lifetime fallback goes with the record ──

  @Test
  @DisplayName("resolver without SessionMetadata, record past the absolute lifetime: PROCEED serves it while the store is down, REFUSE answers 401")
  void withoutMetadata_lifetimeFallbackNeedsTheRecord() {
    JCustosServiceResolver.setSessionPolicy(new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(2), true, "/login"),
        Clock.systemUTC(), null));
    records.save(record(ACTIVE_TOKEN, SessionStatus.ACTIVE, Duration.ofHours(3)));
    RestSubjectResolver withoutMetadata = new TokenResolver(false);
    assertFalse(throughAuthentication(ACTIVE_TOKEN, withoutMetadata).handlerRan,
        "control: with the record the absolute lifetime ends the session (SB60)");

    storeDown.set(true);
    RestSessionRevocation.onStoreFailure(StoreFailurePolicy.PROCEED);
    assertTrue(throughAuthentication(ACTIVE_TOKEN, withoutMetadata).handlerRan,
        "documented: with PROCEED the record is missing, and with it the lifetime check");

    RestSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    Outcome refused = throughAuthentication(ACTIVE_TOKEN, withoutMetadata);
    assertFalse(refused.handlerRan);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), refused.response.status);
  }

  // ── over HTTP ──

  @Test
  @DisplayName("over HTTP: requireRecord(true) with the store down answers 401 for a revoked session's token and runs no handler")
  void overHttp_strictMode_storeDown_isRefused() throws IOException, InterruptedException {
    RestSessionRevocation.requireRecord(true);
    AtomicInteger handled = new AtomicInteger();
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api", exchange -> route(exchange, handled));
    server.start();
    try {
      URI uri = URI.create("http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
          + server.getAddress().getPort() + ROUTE);
      HttpClient client = HttpClient.newHttpClient();
      HttpRequest request = HttpRequest.newBuilder(uri)
          .header("Authorization", "Bearer " + REVOKED_TOKEN).GET().build();

      assertEquals(HttpStatus.UNAUTHORIZED.code(),
          client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode(),
          "control: the revoked session is refused while the store answers");
      storeDown.set(true);
      assertEquals(HttpStatus.UNAUTHORIZED.code(),
          client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode(),
          "a store outage must not serve the revoked session again");
      assertEquals(0, handled.get(), "no handler ran");
    } finally {
      server.stop(0);
    }
  }

  // ── helpers ──

  private void route(HttpExchange exchange, AtomicInteger handled) throws IOException {
    try (exchange) {
      Map<String, String> headers = new java.util.LinkedHashMap<>();
      String authorization = exchange.getRequestHeaders().getFirst("Authorization");
      if (authorization != null) {
        headers.put("Authorization", authorization);
      }
      Captured response = new Captured();
      try {
        new RestAuthenticationFilter(resolver()).requireAuthenticated(
            new RestAuthorizationFilterTest.SimpleRestRequest(exchange.getRequestMethod(),
                exchange.getRequestURI().getPath(), headers, Map.of()),
            response, (rq, rs) -> handled.incrementAndGet());
      } catch (RuntimeException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private Outcome throughAuthentication(String token, RestSubjectResolver resolver) {
    Outcome outcome = new Outcome();
    new RestAuthenticationFilter(resolver).requireAuthenticated(
        request(token), outcome.response, (rq, rs) -> outcome.handlerRan = true);
    return outcome;
  }

  private static long warningOccurrences() {
    return RestSessionRevocation.STORE_FAILURES.warnedCount()
        + RestSessionRevocation.STORE_FAILURES.suppressedCount();
  }

  private static RestSubjectResolver resolver() {
    return new TokenResolver(true);
  }

  private static SessionId sessionIdOf(String token) {
    return SessionId.of(SessionRef.of(token));
  }

  private static RestRequest request(String token) {
    return new RestAuthorizationFilterTest.SimpleRestRequest(
        "DELETE", ROUTE, Map.of("Authorization", "Bearer " + token), Map.of());
  }

  private static SessionRecord record(String token, SessionStatus status, Duration age) {
    Instant login = Instant.now().minus(age);
    return new SessionRecord(sessionIdOf(token), new SubjectId("alice"), TenantId.DEFAULT,
        login, login, JCustosVersion.INITIAL, status);
  }

  /** A real store whose {@code findById} throws while {@code down} is set - a JDK proxy, no mock. */
  private static SessionStore failing(SessionStore delegate, AtomicBoolean down) {
    return (SessionStore) Proxy.newProxyInstance(SessionStore.class.getClassLoader(),
        new Class<?>[] {SessionStore.class}, (proxy, method, args) -> {
          if (method.getName().equals("findById") && down.get()) {
            throw new IllegalStateException("synthetic store outage");
          }
          try {
            return method.invoke(delegate, args);
          } catch (java.lang.reflect.InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }

  /** Every bearer token authenticates alice; the session record lives under the token's reference. */
  private static final class TokenResolver implements RestSubjectResolver {
    private final boolean reportsMetadata;
    private final BearerTokenExtractor extractor = new BearerTokenExtractor();

    TokenResolver(boolean reportsMetadata) {
      this.reportsMetadata = reportsMetadata;
    }

    @Override public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return extractor.extract(request).map(token -> new JCustosSubject("alice", "Alice", Set.of(),
          Set.of(new eu.jsentinel.jcustos.authorization.api.permissions.PermissionName("document:delete"))));
    }

    @Override public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      if (!reportsMetadata) {
        return Optional.empty();
      }
      Instant now = Instant.now();
      return Optional.of(new SessionMetadata("alice", now.minusSeconds(60), now));
    }

    @Override public Optional<SessionId> resolveSessionId(RestRequest request) {
      return extractor.extract(request).map(token -> sessionIdOf(token));
    }
  }

  private static final class Outcome {
    final Captured response = new Captured();
    boolean handlerRan;
  }

  private static final class Captured implements RestResponse {
    int status = HttpStatus.OK.code();
    final Map<String, String> headers = new java.util.LinkedHashMap<>();

    @Override public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override public void body(String body) {
      // the status and the challenge are what this test looks at
    }

    @Override public void header(String name, String value) {
      headers.put(name, value);
    }
  }
}
