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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordPolicy;
import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.rest.domain.DemoDocumentStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRole;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.IntSupplier;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.SERVICE_UNAVAILABLE;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB02 (CWE-367, CWE-307): the demo login admits an attempt through
 * {@code AbuseDetectionService.admit} and reports every admitted attempt back through
 * {@code complete} or {@code abandon}. With the brute-force policy switched off
 * ({@link NoopLoginAttemptPolicy}) the abuse detection is the only per-user throttle, so a burst
 * of wrong passwords gets at most its block threshold of 15 verdicts; a deferral by the
 * credential-check gate leaves no reservation behind. Real server on loopback, real
 * {@link java.net.http.HttpClient}, real stores and services; no mocks.
 */
@DisplayName("Demo REST login - abuse detection admits atomically and gives deferred attempts back")
class DemoLoginAbuseAdmissionTest {

  private static final int THREADS = 50;
  /** Block threshold of {@code AbuseLimitsPolicy.defaults()} for LOGIN / USERNAME. */
  private static final int LOGIN_BLOCK_AT = 15;
  private static final String CLIENT = "203.0.113.60";

  @BeforeEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("50 parallel wrong logins over loopback: at most 15 answered 401, the others 429")
  void loopbackBurstStaysWithinTheBlockThreshold() throws Exception {
    DemoRestServer server = DemoRestServer.start(0, BootstrapConfiguration.disabled(),
        NoopLoginAttemptPolicy.INSTANCE, new InMemoryLoginAttemptPolicy(), true);
    try {
      HttpClient http = HttpClient.newHttpClient();
      URI login = URI.create("http://localhost:" + server.port() + DemoEndpoints.LOGIN);
      String json = DemoJson.encode(Map.of("username", "viewer", "password", "wrong"));
      List<Integer> statuses = burst(() -> {
        HttpRequest request = HttpRequest.newBuilder(login)
            .header("Content-Type", MediaType.APPLICATION_JSON.mime())
            .POST(HttpRequest.BodyPublishers.ofString(json))
            .build();
        try {
          return http.send(request, HttpResponse.BodyHandlers.ofString()).statusCode();
        } catch (Exception failed) {
          throw new IllegalStateException(failed);
        }
      });
      long unauthorized = statuses.stream().filter(s -> s == UNAUTHORIZED.code()).count();
      long throttled = statuses.stream().filter(s -> s == TOO_MANY_REQUESTS.code()).count();
      assertTrue(unauthorized <= LOGIN_BLOCK_AT, "401 answers: " + unauthorized);
      assertEquals(THREADS, unauthorized + throttled, "every other attempt is 429: " + statuses);
    } finally {
      server.stop();
    }
  }

  @Test
  @DisplayName("50 concurrent wrong logins on the handler: at most 15 password verdicts")
  void concurrentHandlerBurstStaysWithinTheBlockThreshold() throws Exception {
    DemoUserStore users = new DemoUserStore(PasswordHashingServices.defaults());
    users.create("burst-user", "correct horse", "Burst User", DemoRole.ROLE_VIEWER);
    DemoHandlers handlers = handlers(users, NoopLoginAttemptPolicy.INSTANCE,
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(),
            JCustosServiceResolver.securityAuditService()));

    List<Integer> statuses = burst(() -> login(handlers, "burst-user", "wrong").status());

    long unauthorized = statuses.stream().filter(s -> s == UNAUTHORIZED.code()).count();
    assertTrue(unauthorized <= LOGIN_BLOCK_AT, "401 answers: " + unauthorized);
    assertTrue(statuses.stream().allMatch(s -> s == UNAUTHORIZED.code()
            || s == TOO_MANY_REQUESTS.code() || s == SERVICE_UNAVAILABLE.code()),
        "only verdicts, throttles and shed checks: " + statuses);
  }

  @Test
  @DisplayName("a login the credential-check gate defers leaves no reservation in the abuse detection")
  void deferredLoginGivesItsAdmissionBack() {
    DemoUserStore users = new DemoUserStore(PasswordHashingServices.defaults());
    users.create("gate-user", "correct horse", "Gate User", DemoRole.ROLE_VIEWER);
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(LoginAttemptLimits.defaults()
        .withMaxConcurrentCredentialChecks(1)
        .withGateWait(Duration.ZERO)
        .withGateRetryAfter(Duration.ofSeconds(1)), Clock.systemUTC(), null);
    // One login attempt in flight per user at a time: a reservation left behind blocks the next.
    AbuseLimitsPolicy oneAtATime = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(15), 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
    DemoHandlers handlers = handlers(users, policy, new InMemoryAbuseDetectionService(
        oneAtATime, JCustosServiceResolver.securityAuditService()));

    CredentialCheckGate.Admission.Entered busy = assertInstanceOf(
        CredentialCheckGate.Admission.Entered.class, policy.credentialCheckGate().enter());
    DemoHttpResponse deferred = login(handlers, "gate-user", "correct horse");
    busy.close();
    assertEquals(TOO_MANY_REQUESTS.code(), deferred.status());

    assertEquals(OK.code(), login(handlers, "gate-user", "correct horse").status(),
        "the deferred attempt gave its place back");
  }

  private static List<Integer> burst(IntSupplier attempt) throws InterruptedException {
    CountDownLatch ready = new CountDownLatch(THREADS);
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(THREADS);
    List<Integer> statuses = new CopyOnWriteArrayList<>();
    List<Throwable> failures = new CopyOnWriteArrayList<>();
    for (int i = 0; i < THREADS; i++) {
      Thread.ofPlatform().start(() -> {
        try {
          ready.countDown();
          go.await();
          statuses.add(attempt.getAsInt());
        } catch (Throwable failure) {
          failures.add(failure);
        } finally {
          done.countDown();
        }
      });
    }
    assertTrue(ready.await(10, TimeUnit.SECONDS));
    go.countDown();
    assertTrue(done.await(120, TimeUnit.SECONDS), "burst finished");
    assertTrue(failures.isEmpty(), () -> "no attempt failed: " + failures);
    return statuses;
  }

  private static DemoHandlers handlers(DemoUserStore users,
                                       LoginAttemptPolicy policy,
                                       InMemoryAbuseDetectionService abuseDetection) {
    DemoTokenStore tokens = new DemoTokenStore();
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    return new DemoHandlers(users, tokens, new DemoDocumentStore(), new DemoOperationRegistry(),
        resolver, policy, abuseDetection,
        new LocalBlocklistCompromisedPasswordChecker(List.of("password")),
        CompromisedPasswordPolicy.defaults());
  }

  private static DemoHttpResponse login(DemoHandlers handlers, String username, String password) {
    DemoHttpRequest request = new DemoHttpRequest("POST", "/api/login", Map.of(), Map.of(),
        "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}", CLIENT);
    DemoHttpResponse response = new DemoHttpResponse();
    handlers.login(request, response);
    return response;
  }
}
