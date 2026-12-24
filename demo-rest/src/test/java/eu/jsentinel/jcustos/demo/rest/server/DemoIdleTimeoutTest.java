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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.server.DemoSessionMetadataTest.MutableClock;
import eu.jsentinel.jcustos.demo.rest.server.DemoSessionMetadataTest.SimpleRestRequest;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.rest.RestAuthenticationFilter;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSessionRevocation;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB33 (CWE-613): the request the idle timeout refuses must not refresh the session. Until
 * 00.84.30 {@link DemoSubjectResolver#resolveSessionMetadata} recorded activity before the
 * filter evaluated the policy, so the refused request moved {@code lastActivityAt} to "now"
 * and the next request with the same bearer token was served again.
 * <p>
 * SB39 (CWE-613): only a request the filter accepted records activity. Until 00.84.30 the
 * resolver recorded it while the filter asked for the session metadata - before the
 * authorisation decision - so a request refused with {@code 403} extended the session too.
 * <p>
 * The first two tests drive the real server over loopback; the others drive the real
 * {@link RestAuthenticationFilter} over the real resolver and token store with a clock shared
 * by the store and the policy, recording activity in the handler as {@link DemoHttpRouter}
 * does.
 */
@DisplayName("Demo REST server — an idle-expired session stays expired (SB33, SB39)")
class DemoIdleTimeoutTest {

  private static final Instant T0 = Instant.parse("2026-05-10T10:00:00Z");
  private static final Duration SHORT_IDLE = Duration.ofSeconds(1);

  private DemoRestServer server;

  @AfterEach
  void reset() {
    if (server != null) {
      server.stop();
    }
    JCustosServiceResolver.setSessionPolicy(null);
    RestSessionRevocation.reset();
  }

  @Test
  @DisplayName("over HTTP: after the idle gap every request with the token is refused, and the record is gone")
  void expiredStaysExpiredOverHttp() throws IOException, InterruptedException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    // The demo's policy class, with a one-second idle timeout instead of 30 minutes.
    JCustosServiceResolver.setSessionPolicy(new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(SHORT_IDLE, Duration.ofHours(12), true, "/login"),
        Clock.systemUTC(), null));
    CliOperationClient client = new CliOperationClient("http://localhost:" + server.port());
    String token = login(client, "admin", "admin");
    SessionId sessionId = SessionId.of(DemoTokenStore.sessionReference(token));
    assertEquals(OK.code(), client.me(token).statusCode(), "a fresh session must work");

    Thread.sleep(SHORT_IDLE.plusMillis(400).toMillis());

    assertEquals(UNAUTHORIZED.code(), client.me(token).statusCode(),
        "the first request after the idle gap must be refused");
    assertEquals(UNAUTHORIZED.code(), client.me(token).statusCode(),
        "the retry must be refused as well - the refusal must not have refreshed the session");
    assertEquals(UNAUTHORIZED.code(),
        client.call("GET", "/api/admin/users", token, null).statusCode(),
        "a permission-protected route must refuse the expired token too");
    assertTrue(server.sessionStore().findById(sessionId).isEmpty(),
        "the expired session's record must be deleted, not left ACTIVE");

    String next = login(client, "admin", "admin");
    assertEquals(OK.code(), client.me(next).statusCode(), "a new login must work");
  }

  @Test
  @DisplayName("SB39 over HTTP: a request refused with 403 records no activity; an accepted one does")
  void forbiddenRequestDoesNotExtendTheSession() throws IOException, InterruptedException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    CliOperationClient client = new CliOperationClient("http://localhost:" + server.port());
    DemoSubjectResolver resolver = (DemoSubjectResolver) server.subjectResolver();
    String token = login(client, "editor", "editor");
    SimpleRestRequest bearer = new SimpleRestRequest(
        "GET", "/api/me", Map.of("Authorization", "Bearer " + token), Map.of());
    Instant atLogin = resolver.resolveSessionMetadata(bearer).orElseThrow().lastActivityAt();

    assertEquals(FORBIDDEN.code(), client.call("GET", "/api/admin/status", token, null).statusCode(),
        "the editor may not read the admin status");
    assertEquals(atLogin, resolver.resolveSessionMetadata(bearer).orElseThrow().lastActivityAt(),
        "the 403 must not have recorded activity");

    // Half an hour after the login - and after the 403 - the session has expired.
    JCustosServiceResolver.setSessionPolicy(new TimeoutSessionPolicy<>(
        TimeoutSessionPolicy.Config.defaults(),
        Clock.offset(Clock.systemUTC(), Duration.ofMinutes(31)), null));
    assertEquals(UNAUTHORIZED.code(), client.me(token).statusCode());
    assertEquals(UNAUTHORIZED.code(), client.me(token).statusCode(), "the retry must stay refused");
    JCustosServiceResolver.setSessionPolicy(null);

    String next = login(client, "editor", "editor");
    SimpleRestRequest nextBearer = new SimpleRestRequest(
        "GET", "/api/me", Map.of("Authorization", "Bearer " + next), Map.of());
    Instant nextLogin = resolver.resolveSessionMetadata(nextBearer).orElseThrow().lastActivityAt();
    assertEquals(OK.code(), client.call("GET", "/api/documents", next, null).statusCode());
    assertTrue(resolver.resolveSessionMetadata(nextBearer).orElseThrow().lastActivityAt()
        .isAfter(nextLogin), "an accepted request must record activity");
  }

  @Test
  @DisplayName("through the filter: the retry after an idle refusal is refused again")
  void retryAfterIdleRefusalIsRefused() {
    MutableClock clock = new MutableClock(T0);
    DemoSessionMetadataTest.registerPolicy(clock);
    InMemorySessionStore sessionStore = new InMemorySessionStore();
    DemoTokenStore tokens = new DemoTokenStore(clock, sessionStore);
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    RestAuthenticationFilter filter = new RestAuthenticationFilter(resolver);
    String token = tokens.issue(DemoSessionMetadataTest.aUser());

    assertEquals(OK.code(), call(filter, resolver, token));
    clock.advance(Duration.ofMinutes(31));

    assertEquals(UNAUTHORIZED.code(), call(filter, resolver, token), "idle gap past the timeout");
    assertEquals(UNAUTHORIZED.code(), call(filter, resolver, token), "the retry must stay refused");
    assertTrue(tokens.resolve(token).isEmpty(), "the expired token must be revoked");
    assertTrue(sessionStore.findById(SessionId.of(DemoTokenStore.sessionReference(token))).isEmpty());
  }

  @Test
  @DisplayName("through the filter: requests below the idle timeout keep the session alive far beyond it")
  void activeSessionStaysAlive() {
    MutableClock clock = new MutableClock(T0);
    DemoSessionMetadataTest.registerPolicy(clock);
    DemoTokenStore tokens = new DemoTokenStore(clock);
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    RestAuthenticationFilter filter = new RestAuthenticationFilter(resolver);
    String token = tokens.issue(DemoSessionMetadataTest.aUser());

    for (int i = 1; i <= 12; i++) {
      clock.advance(Duration.ofMinutes(25));
      assertEquals(OK.code(), call(filter, resolver, token),
          "request " + i + " after " + (25 * i) + " minutes must be served");
    }
  }

  @Test
  @DisplayName("through the filter: regular activity ends at the absolute lifetime, and the token is revoked")
  void absoluteLifetimeRefusesAndRevokes() {
    MutableClock clock = new MutableClock(T0);
    DemoSessionMetadataTest.registerPolicy(clock);
    DemoTokenStore tokens = new DemoTokenStore(clock);
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    RestAuthenticationFilter filter = new RestAuthenticationFilter(resolver);
    String token = tokens.issue(DemoSessionMetadataTest.aUser());

    for (int i = 1; i <= 36; i++) {
      clock.advance(Duration.ofMinutes(20));
      assertEquals(OK.code(), call(filter, resolver, token), "within the 12 h lifetime at step " + i);
    }
    clock.advance(Duration.ofMinutes(20));

    assertEquals(UNAUTHORIZED.code(), call(filter, resolver, token), "past the absolute lifetime");
    assertEquals(UNAUTHORIZED.code(), call(filter, resolver, token));
    assertTrue(tokens.resolve(token).isEmpty(), "the token past its lifetime must be revoked");
  }

  /** One request through the filter; an accepted one records its activity, as the router does. */
  private static int call(RestAuthenticationFilter filter, DemoSubjectResolver resolver, String token) {
    StatusResponse response = new StatusResponse();
    filter.requireAuthenticated(
        new SimpleRestRequest("GET", "/api/me", Map.of("Authorization", "Bearer " + token), Map.of()),
        response,
        (request, r) -> {
          resolver.recordActivity(request);
          r.status(OK.code());
        });
    return response.status;
  }

  private static String login(CliOperationClient client, String username, String password)
      throws IOException, InterruptedException {
    HttpResponse<String> response = client.login(username, password);
    assertEquals(OK.code(), response.statusCode(), "login(" + username + ") must succeed");
    return String.valueOf(DemoJson.decodeObject(response.body()).get("token"));
  }

  /** Keeps the status the filter or the handler wrote. */
  private static final class StatusResponse implements RestResponse {
    private int status;
    final Map<String, String> headers = new LinkedHashMap<>();


    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      // not inspected
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }
}
