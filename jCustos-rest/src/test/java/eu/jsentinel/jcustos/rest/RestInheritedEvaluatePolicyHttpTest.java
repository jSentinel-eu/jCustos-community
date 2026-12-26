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
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionDecision;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB28 (CWE-684, CWE-613, CWE-636): a custom {@link SessionPolicy} that implements only the
 * abstract {@code beforeNavigation} inherits an {@code evaluate} that answers {@code Active}
 * for every session; the filters ask only {@code evaluate}, so a 30-day-old session passes.
 * The filters cannot repair the policy, but since 00.84.30 each says so in the log, once per
 * policy class. A real JDK {@link HttpServer} on loopback routes every request through the
 * real filters; the subject resolver reports the metadata of a 30-day-old session.
 */
@DisplayName("REST filters over HTTP - a SessionPolicy that inherits evaluate is reported once (SB28)")
class RestInheritedEvaluatePolicyHttpTest {

  private static final int REQUESTS = 5;
  private static final Pattern WARNING = Pattern.compile(
      "SessionPolicy " + Pattern.quote(BeforeNavigationOnlyPolicy.class.getName())
          + " does not override evaluate\\(SessionMetadata\\), the only lifetime check of (\\w+)");

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(audit);
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("RestAuthenticationFilter warns exactly once over several requests, naming the policy")
  void authenticationFilter_warnsOnce() throws Exception {
    JCustosServiceResolver.setSessionPolicy(new BeforeNavigationOnlyPolicy());

    String log = capturingStdErr(() -> sendAll("/authenticated"));

    assertEquals(1, warningsFrom(log, "RestAuthenticationFilter"), log);
    assertEquals(REQUESTS, handled.get(),
        "the inherited evaluate keeps the stale session Active - the warning is the remedy here");
  }

  @Test
  @DisplayName("RestAuthorizationFilter warns exactly once over several requests, naming the policy")
  void authorizationFilter_warnsOnce() throws Exception {
    JCustosServiceResolver.setSessionPolicy(new BeforeNavigationOnlyPolicy());

    String log = capturingStdErr(() -> sendAll("/authorized"));

    assertEquals(1, warningsFrom(log, "RestAuthorizationFilter"), log);
    assertEquals(REQUESTS, handled.get());
  }

  @Test
  @DisplayName("control: TimeoutSessionPolicy ends the stale session with 401, one SessionExpired per request, no warning")
  void timeoutPolicy_enforcesWithoutWarning() throws Exception {
    JCustosServiceResolver.setSessionPolicy(TimeoutSessionPolicy.secureDefault("/login"));

    String log = capturingStdErr(() -> {
      HttpResponse<String> authenticated = send("/authenticated");
      HttpResponse<String> authorized = send("/authorized");
      assertEquals(HttpStatus.UNAUTHORIZED.code(), authenticated.statusCode());
      assertEquals(HttpStatus.UNAUTHORIZED.code(), authorized.statusCode());
    });

    assertFalse(log.contains("does not override evaluate"), log);
    assertEquals(0, handled.get(), "an expired session reaches no handler");
    // SL206: the refusals of one expired session are bundled per subject; the flush publishes
    // the held-back one, and the counts add up to the refused requests
    RestRefusalAudit.flushAll();
    assertEquals(2, audit.all(SessionExpired.class).stream()
            .mapToInt(SessionExpired::refusalCount).sum(),
        "every refused request is counted in a SessionExpired, none from beforeNavigation: "
            + audit.events());
  }

  // ── the application side ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String path = exchange.getRequestURI().getPath();
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), path, Map.of(), Map.of());
      RestHandler handler = (req, res) -> {
        handled.incrementAndGet();
        res.status(HttpStatus.OK.code());
      };
      try {
        if (path.endsWith("/authenticated")) {
          new RestAuthenticationFilter(new StaleSessionResolver())
              .requireAuthenticated(request, response, handler);
        } else {
          Method method = Handlers.class.getDeclaredMethod("read");
          new RestAuthorizationFilter(new StaleSessionResolver())
              .authorizeAndHandle(request, response, handler, method, Handlers.class);
        }
      } catch (RuntimeException | NoSuchMethodException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private void sendAll(String path) {
    for (int i = 0; i < REQUESTS; i++) {
      assertEquals(HttpStatus.OK.code(), send(path).statusCode());
    }
  }

  private HttpResponse<String> send(String path) {
    try {
      return client.send(HttpRequest.newBuilder(URI.create(base + path)).GET().build(),
          HttpResponse.BodyHandlers.ofString());
    } catch (IOException failure) {
      throw new IllegalStateException(failure);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  private static int warningsFrom(String log, String site) {
    Matcher matcher = WARNING.matcher(log);
    int count = 0;
    while (matcher.find()) {
      assertEquals(site, matcher.group(1), "the warning names the filter: " + log);
      count++;
    }
    assertTrue(log.contains("TimeoutSessionPolicy"), "the warning names the remedy: " + log);
    return count;
  }

  /** Runs {@code action} and returns what slf4j-simple wrote to {@code System.err} meanwhile. */
  private static String capturingStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  // ── fixtures ──

  private static final class Captured implements RestResponse {
    private final Map<String, String> headers = new LinkedHashMap<>();
    private int status = HttpStatus.OK.code();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String value) {
      // the status is what this test looks at
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }

  /** Reports a subject with the permission and a session created 30 days ago, idle for 29. */
  private static final class StaleSessionResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.of(new JCustosSubject("u1", "alice", Set.of(),
          Set.of(new PermissionName("report:read"))));
    }

    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      Instant now = Instant.now();
      return Optional.of(new SessionMetadata("u1",
          now.minus(Duration.ofDays(30)), now.minus(Duration.ofDays(29))));
    }
  }

  /** Written after the class contract of SessionPolicy: the timeout lives in beforeNavigation. */
  static final class BeforeNavigationOnlyPolicy implements SessionPolicy<Object> {
    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      return new SessionDecision.Invalidate("idle", "/login");
    }
  }

  static final class Handlers {
    @RequiresPermission("report:read")
    void read() {
    }
  }
}
