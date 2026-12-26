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

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL018 (CWE-778), end to end: a login endpoint on a JDK {@link HttpServer} on loopback runs
 * {@link StandaloneLoginFlow} over the real {@link InMemoryLoginAttemptPolicy}. After the lockout
 * every further request is answered with 429, and the audit holds the refusals as one bundled
 * {@code login:lockout} event per second - from the policy, with no second event from the flow.
 * Synthetic data only.
 */
@DisplayName("SL018 - StandaloneLoginFlow over loopback: refusals during a lockout are audited once a second")
class StandaloneLoginRefusalAuditTest {

  private static final String PASSWORD = "Correct-Horse-Battery-1";
  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final LoginAttemptConfiguration CONFIG = new LoginAttemptConfiguration(
      3, Duration.ofMinutes(5), Duration.ofMinutes(1), Duration.ofMinutes(10));

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private InMemoryLoginAttemptPolicy policy;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    // a fixed clock: every request of the test falls into one second of the throttle
    policy = new InMemoryLoginAttemptPolicy(CONFIG, Clock.fixed(T0, ZoneOffset.UTC), audit);
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new MapSubjectStore());
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("50 requests after the lockout: 429 each, one bundled event within the second, none from the flow")
  void refusalsAfterTheLockoutAreBundled() throws Exception {
    StandaloneLoginFlow<Credentials, String> flow =
        new StandaloneLoginFlow<>(new OnePasswordAuthentication(), Clock.fixed(T0, ZoneOffset.UTC));
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/login", exchange -> {
      String password;
      try (InputStream body = exchange.getRequestBody()) {
        password = new String(body.readAllBytes(), StandardCharsets.UTF_8);
      }
      StandaloneLoginFlow.LoginResult<String> result = flow.login(
          new Credentials("alice", password), "alice",
          exchange.getRemoteAddress().getAddress().getHostAddress());
      HttpStatus status = switch (result) {
        case StandaloneLoginFlow.LoginResult.Success<String> success -> HttpStatus.NO_CONTENT;
        case StandaloneLoginFlow.LoginResult.LockedOut<String> locked -> HttpStatus.TOO_MANY_REQUESTS;
        default -> HttpStatus.UNAUTHORIZED;
      };
      exchange.sendResponseHeaders(status.code(), -1);
      exchange.close();
    });
    server.start();
    try (HttpClient client = HttpClient.newHttpClient()) {
      URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/login");
      for (int i = 0; i < CONFIG.failureThreshold(); i++) {
        assertEquals(HttpStatus.UNAUTHORIZED.code(), post(client, uri, "guess-" + i));
      }
      for (int i = 0; i < 50; i++) {
        assertEquals(HttpStatus.TOO_MANY_REQUESTS.code(), post(client, uri, PASSWORD),
            "request " + i + " after the lockout");
      }
    } finally {
      server.stop(0);
    }

    List<RateLimitExceeded> lockoutEvents = lockoutEvents();
    assertEquals(1, lockoutEvents.size(), "one event within the second: " + lockoutEvents);
    assertEquals("alice", lockoutEvents.get(0).subjectId());
    assertEquals(CONFIG.failureThreshold(), audit.all(LoginFailed.class).size(),
        "a refusal is no failed login: the flow publishes nothing for it");

    policy.flushRefusalAudit();
    assertEquals(50, lockoutEvents().stream().mapToLong(RateLimitExceeded::eventsInWindow).sum(),
        "every refusal is counted once");
  }

  private List<RateLimitExceeded> lockoutEvents() {
    return audit.all(RateLimitExceeded.class).stream()
        .filter(event -> event.scope().equals(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT))
        .toList();
  }

  private static int post(HttpClient client, URI uri, String password) throws Exception {
    return client.send(HttpRequest.newBuilder(uri)
            .POST(HttpRequest.BodyPublishers.ofString(password)).build(),
        HttpResponse.BodyHandlers.discarding()).statusCode();
  }

  /** User name and password; never logged. */
  private record Credentials(String username, String password) {
  }

  /** Accepts {@link #PASSWORD} for every user name. */
  private static final class OnePasswordAuthentication
      implements AuthenticationService<Credentials, String> {

    @Override
    public boolean checkCredentials(Credentials credentials) {
      return PASSWORD.equals(credentials.password());
    }

    @Override
    public String loadSubject(Credentials credentials) {
      return credentials.username();
    }

    @Override
    public Class<String> subjectType() {
      return String.class;
    }
  }

  private static final class MapSubjectStore implements SubjectStore {
    private final Map<Class<?>, Object> subjects = new ConcurrentHashMap<>();

    @Override
    public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(subjects.get(subjectType)));
    }

    @Override
    public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      subjects.put(subjectType, subject);
    }

    @Override
    public <T> void deleteCurrentSubject(Class<T> subjectType) {
      subjects.remove(subjectType);
    }
  }
}
