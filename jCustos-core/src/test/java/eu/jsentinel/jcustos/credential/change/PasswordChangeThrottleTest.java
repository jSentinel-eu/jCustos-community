/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.change;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.PasswordChangeRejected;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CountingHashing;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL046 (CWE-307, CWE-799, CWE-208): with {@link PasswordChangeService#withAbuseDetection} the
 * change counts rejected current passwords per account and applies the shipped limit of
 * {@code PASSWORD_CHANGE} - three failures delay, six block within 15 minutes. Since SC183
 * (decision SC183-D2) the service refuses a delayed attempt like a blocked one and counts it, so
 * the fourth attempt is refused and the refusals reach the block. A refused attempt runs no KDF,
 * whatever the password. An unknown user name, a blocked credential and one that
 * requires a reset cost one KDF run like a wrong password.
 *
 * <p>The throttle is the real {@link InMemoryAbuseDetectionService} over
 * {@link AbuseLimitsPolicy#defaults()}; the KDF runs are counted by a JDK proxy over the real
 * pipeline; the end-to-end case runs a JDK {@link HttpServer} on loopback.</p>
 */
@DisplayName("SL046 - the password change is throttled per account")
class PasswordChangeThrottleTest {

  private static final String CURRENT = "the current password";
  private static final String NEXT = "a brand new password";
  private static final String CLIENT = "192.0.2.10";
  private static final int DELAY_AT = 3;
  private static final int BLOCK_AT = 6;

  private final CredentialTestKit kit = new CredentialTestKit();
  private final CountingHashing counting = new CountingHashing(kit.hashing);
  private final InMemoryAbuseDetectionService throttle =
      new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), kit.audit);

  private PasswordChangeService plain(PasswordHashingService hashing) {
    return new PasswordChangeService(kit.credentials, hashing, kit.validator, kit.inputPolicy,
        kit.lifecycle(), kit.clock).withAuditService(kit.audit);
  }

  private PasswordChangeService throttled() {
    return plain(counting.service).withAbuseDetection(throttle);
  }

  private static PasswordChangeCommand command(String user, String current, String next) {
    return new PasswordChangeCommand(user, SecretValue.ofString(current),
        SecretValue.ofString(next));
  }

  @Test
  @DisplayName("three wrong current passwords are rejected; the fourth attempt is refused without a KDF run, even with the right password (SC183)")
  void fourthAttemptIsRefusedWithoutKdf() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService service = throttled();

    for (int i = 0; i < DELAY_AT; i++) {
      assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE,
          service.change(command("alice", "guess " + i, NEXT), CLIENT), "guess " + i);
    }
    counting.reset();

    PasswordChangeResult refused = service.change(command("alice", CURRENT, NEXT), CLIENT);

    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE, refused,
        "decision SL046-D1: a throttled change is 'try again later'");
    assertEquals(0, counting.verifications.get(), "a throttled guess costs no KDF run");
    assertTrue(kit.passwordIs("alice", CURRENT));
    PasswordChangeRejected event = assertInstanceOf(PasswordChangeRejected.class,
        kit.audit.events.getLast());
    assertEquals(PasswordChangeRejected.Reason.THROTTLED, event.reason());
    assertEquals("alice", event.subjectId());
  }

  @Test
  @DisplayName("SC183: the attempts refused on the delay count on, so the block is reached and lasts")
  void delayedRefusalsReachTheBlock() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService service = throttled();
    for (int i = 0; i < DELAY_AT; i++) {
      service.change(command("alice", "guess " + i, NEXT), CLIENT);
    }
    for (int i = DELAY_AT; i < BLOCK_AT; i++) {
      assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
          service.change(command("alice", "guess " + i, NEXT), CLIENT), "attempt " + (i + 1));
    }

    // the refusals were counted as failures: the throttle now blocks the account
    AbuseAttemptContext next = new AbuseAttemptContext(AbuseAttemptType.PASSWORD_CHANGE,
        Optional.of("alice"), Optional.of(CLIENT), TenantId.DEFAULT, kit.clock.instant());
    assertInstanceOf(AbuseDecision.Block.class, throttle.evaluate(next),
        "given back instead of counted, the refusals would have left the account on the delay");
    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
        service.change(command("alice", CURRENT, NEXT), CLIENT));
    assertTrue(kit.passwordIs("alice", CURRENT));
    long throttled = kit.audit.events.stream()
        .filter(PasswordChangeRejected.class::isInstance)
        .map(PasswordChangeRejected.class::cast)
        .filter(event -> event.reason() == PasswordChangeRejected.Reason.THROTTLED)
        .count();
    assertEquals(BLOCK_AT - DELAY_AT + 1, throttled, "every refusal is audited as THROTTLED");
  }

  @Test
  @DisplayName("other spellings of the account share one counter")
  void spellingsShareTheCounter() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService service = throttled();

    for (int i = 0; i < DELAY_AT; i++) {
      String spelling = i % 2 == 0 ? "alice" : "ALICE";
      service.change(command(spelling, "guess " + i, NEXT), CLIENT);
    }

    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
        service.change(command("Alice", CURRENT, NEXT), CLIENT));
  }

  @Test
  @DisplayName("after the window the right password changes it, and the success clears the failure counter")
  void successAfterTheWindowClearsTheCounter() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService service = throttled();
    for (int i = 0; i < BLOCK_AT; i++) {
      service.change(command("alice", "guess " + i, NEXT), CLIENT);
    }
    kit.clock.advance(Duration.ofMinutes(15).plusSeconds(1));

    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        service.change(command("alice", CURRENT, NEXT), CLIENT));

    // two failures, a success, two failures: without the reset the success after them would
    // be refused on the delay (SC183)
    for (int i = 0; i < DELAY_AT - 1; i++) {
      service.change(command("alice", "guess " + i, CURRENT), CLIENT);
    }
    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        service.change(command("alice", NEXT, CURRENT), CLIENT));
    for (int i = 0; i < DELAY_AT - 1; i++) {
      assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE,
          service.change(command("alice", "again " + i, NEXT), CLIENT));
    }
    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        service.change(command("alice", CURRENT, NEXT), CLIENT));
  }

  @Test
  @DisplayName("a verification the KDF limiter shed does not count as a failure")
  void shedVerificationIsNotCounted() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    SemaphoreKdfExecutionLimiter limiter =
        new SemaphoreKdfExecutionLimiter(new KdfResourceBudget(1, Duration.ofMillis(20)));
    PasswordChangeService service = plain(PasswordHashingServices.defaults(fastPolicy(), limiter))
        .withAbuseDetection(throttle);
    for (int i = 0; i < DELAY_AT - 1; i++) {
      service.change(command("alice", "guess " + i, NEXT), CLIENT);
    }

    try (KdfExecutionLimiter.Lease held = limiter.acquire().orElseThrow()) {
      for (int i = 0; i < 3; i++) {
        assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
            service.change(command("alice", "shed " + i, NEXT), CLIENT));
      }
    }

    assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE,
        service.change(command("alice", "guess 3", NEXT), CLIENT),
        "the shed attempts must not have pushed the counter to the delay");
    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
        service.change(command("alice", CURRENT, NEXT), CLIENT));
  }

  @Test
  @DisplayName("unknown user names are counted too, so a name that exists is not singled out by the throttle")
  void unknownNamesAreCounted() {
    PasswordChangeService service = throttled();
    for (int i = 0; i < DELAY_AT; i++) {
      assertSame(PasswordChangeResult.NotFound.INSTANCE,
          service.change(command("nobody", "guess " + i, NEXT), CLIENT));
    }
    counting.reset();

    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
        service.change(command("nobody", "guess", NEXT), CLIENT));
    assertEquals(0, counting.verifications.get());
  }

  @Test
  @DisplayName("without the seam nothing is throttled and every refusal is still audited")
  void withoutTheSeamNothingIsThrottled() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService service = plain(kit.hashing);
    int auditedBefore = kit.audit.events.size();

    for (int i = 0; i < 2 * BLOCK_AT; i++) {
      assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE,
          service.change(command("alice", "guess " + i, NEXT)));
    }
    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        service.change(command("alice", CURRENT, NEXT)));

    assertEquals(2 * BLOCK_AT + 1, kit.audit.events.size() - auditedBefore);
    AuditEvent first = kit.audit.events.get(auditedBefore);
    assertEquals(PasswordChangeRejected.Reason.CURRENT_PASSWORD_REJECTED,
        assertInstanceOf(PasswordChangeRejected.class, first).reason());
  }

  @Test
  @DisplayName("an unknown name, a blocked credential and one that requires a reset each cost exactly one KDF run, like a wrong password")
  void everyAnswerCostsOneKdfRun() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    kit.register("bob", CURRENT, CredentialStatus.LOCKED);
    String hash = kit.hashing.hash(CURRENT.toCharArray()).encodedHash();
    kit.credentials.register(new CredentialRecord("carol", hash, CredentialStatus.MUST_CHANGE,
        1L, CredentialTestKit.T0, CredentialTestKit.T0, CredentialTestKit.T0,
        CredentialTestKit.T0));
    PasswordChangeService service = plain(counting.service);

    Map<String, Integer> runs = new LinkedHashMap<>();
    Map<String, PasswordChangeResult> results = new HashMap<>();
    for (String user : new String[] {"alice", "nobody", "bob", "carol"}) {
      counting.reset();
      results.put(user, service.change(command(user, "wrong guess", NEXT)));
      runs.put(user, counting.verifications.get());
    }

    assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE, results.get("alice"));
    assertSame(PasswordChangeResult.NotFound.INSTANCE, results.get("nobody"));
    assertInstanceOf(PasswordChangeResult.Blocked.class, results.get("bob"));
    assertSame(PasswordChangeResult.ResetRequired.INSTANCE, results.get("carol"));
    assertEquals(Map.of("alice", 1, "nobody", 1, "bob", 1, "carol", 1), runs);
    assertEquals(0, counting.hashes.get(), "nothing was hashed or written");
  }

  @Test
  @DisplayName("end to end over HTTP: from the fourth wrong request the endpoint answers 429 (SC183), and a right request then changes nothing")
  void endToEndOverHttp() throws Exception {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    ChangeEndpoint endpoint = new ChangeEndpoint(throttled());
    endpoint.sessions.put("session-of-alice", "alice");
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(ChangeEndpoint.PATH, endpoint::handle);
    server.start();
    try (HttpClient client = HttpClient.newHttpClient()) {
      URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort()
          + ChangeEndpoint.PATH);
      for (int i = 0; i < DELAY_AT; i++) {
        assertEquals(HttpStatus.BAD_REQUEST.code(),
            post(client, uri, "session-of-alice", "guess " + i, NEXT), "request " + i);
      }

      assertEquals(HttpStatus.TOO_MANY_REQUESTS.code(),
          post(client, uri, "session-of-alice", "guess 4", NEXT));
      assertEquals(HttpStatus.TOO_MANY_REQUESTS.code(),
          post(client, uri, "session-of-alice", CURRENT, NEXT));
      assertTrue(kit.passwordIs("alice", CURRENT), "the right request after the block changed nothing");
    } finally {
      server.stop(0);
    }
  }

  private static int post(HttpClient client, URI uri, String session, String current,
                          String next) throws IOException, InterruptedException {
    String form = ChangeEndpoint.CURRENT_FIELD + "=" + URLEncoder.encode(current, StandardCharsets.UTF_8)
        + "&" + ChangeEndpoint.NEXT_FIELD + "=" + URLEncoder.encode(next, StandardCharsets.UTF_8);
    HttpResponse<Void> response = client.send(HttpRequest.newBuilder(uri)
            .header(ChangeEndpoint.SESSION_HEADER, session)
            .header(ChangeEndpoint.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED.mime())
            .POST(HttpRequest.BodyPublishers.ofString(form))
            .build(),
        HttpResponse.BodyHandlers.discarding());
    return response.statusCode();
  }

  /**
   * A small change endpoint as an adapter writes it: the user name comes from the server-side
   * session, the passwords from the form, the client address from the connection.
   */
  private static final class ChangeEndpoint {
    static final String PATH = "/password/change";
    static final String SESSION_HEADER = "X-Test-Session";
    static final String CONTENT_TYPE = "Content-Type";
    static final String CURRENT_FIELD = "current";
    static final String NEXT_FIELD = "next";

    final Map<String, String> sessions = new ConcurrentHashMap<>();
    private final PasswordChangeService service;

    ChangeEndpoint(PasswordChangeService service) {
      this.service = service;
    }

    void handle(HttpExchange exchange) throws IOException {
      try (exchange) {
        String user = sessions.get(exchange.getRequestHeaders().getFirst(SESSION_HEADER));
        if (user == null) {
          exchange.sendResponseHeaders(HttpStatus.UNAUTHORIZED.code(), -1);
          return;
        }
        Map<String, String> form = new HashMap<>();
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        for (String pair : body.split("&")) {
          int eq = pair.indexOf('=');
          form.put(pair.substring(0, eq),
              URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
        PasswordChangeResult result = service.change(command(user, form.get(CURRENT_FIELD),
                form.get(NEXT_FIELD)),
            exchange.getRemoteAddress().getAddress().getHostAddress());
        HttpStatus status = switch (result) {
          case PasswordChangeResult.Succeeded succeeded -> HttpStatus.NO_CONTENT;
          case PasswordChangeResult.VerificationUnavailable unavailable ->
              HttpStatus.TOO_MANY_REQUESTS;
          default -> HttpStatus.BAD_REQUEST;
        };
        exchange.sendResponseHeaders(status.code(), -1);
      }
    }
  }

  private static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }
}
