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
package eu.jsentinel.jcustos.demo.restclient.backend;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.demo.restclient.LoginAnswerBackend;
import eu.jsentinel.jcustos.demo.restclient.LoginAnswerBackend.Answer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB75 (CWE-703, CWE-645): {@link HttpDemoBackendClient#login(Credentials)} reports only a
 * 401 or 400 as {@link LoginResult.InvalidCredentials}. Every answer that is no verdict about
 * the password - 429 and 503 with their {@code Retry-After}, any other 5xx or unexpected
 * status, a 200 without a token or with an unreadable body, a backend that is down, an
 * interrupt - is {@link LoginResult.Unavailable}. Before the fix all of them were
 * {@code TransportError}, which {@code RestBackedAuthenticationService} turned into
 * {@code false}, i.e. a wrong password.
 *
 * <p>No mocks: the real client against a JDK {@code HttpServer} on {@code 127.0.0.1:0}.
 */
@DisplayName("SB75 — HttpDemoBackendClient.login tells a verdict from no verdict")
class HttpDemoBackendClientLoginOutcomeTest {

  private static final Credentials ALICE = new Credentials("alice", "correct-password");

  private LoginAnswerBackend backend;
  private HttpDemoBackendClient client;

  @BeforeEach
  void start() throws IOException {
    backend = LoginAnswerBackend.start();
    client = backend.client();
  }

  @AfterEach
  void stop() {
    backend.close();
    Thread.interrupted();
  }

  @Test
  @DisplayName("200 with a token -> Authenticated with token and user")
  void tokenIsAuthenticated() {
    backend.answerLoginWith(Answer.token("tok-1"));

    LoginResult.Authenticated ok =
        assertInstanceOf(LoginResult.Authenticated.class, client.login(ALICE));
    assertEquals("tok-1", ok.token());
    assertEquals("alice", ok.user().subjectId());
  }

  @Test
  @DisplayName("401 -> InvalidCredentials")
  void unauthorizedIsAVerdict() {
    backend.answerLoginWith(Answer.status(HttpStatus.UNAUTHORIZED));

    assertInstanceOf(LoginResult.InvalidCredentials.class, client.login(ALICE));
  }

  @Test
  @DisplayName("400 (username or password missing) -> InvalidCredentials")
  void badRequestIsAVerdict() {
    backend.answerLoginWith(Answer.status(HttpStatus.BAD_REQUEST));

    assertInstanceOf(LoginResult.InvalidCredentials.class, client.login(ALICE));
  }

  @Test
  @DisplayName("429 with Retry-After: 30 -> Unavailable for 30 seconds")
  void tooManyRequestsIsUnavailable() {
    backend.answerLoginWith(Answer.status(HttpStatus.TOO_MANY_REQUESTS, "30"));

    LoginResult.Unavailable unavailable = unavailable(client.login(ALICE));
    assertEquals(Duration.ofSeconds(30), unavailable.retryAfter());
    assertEquals("backend_status_429", unavailable.reason());
  }

  @Test
  @DisplayName("503 with Retry-After: 5 -> Unavailable for 5 seconds")
  void serviceUnavailableIsUnavailable() {
    backend.answerLoginWith(Answer.status(HttpStatus.SERVICE_UNAVAILABLE, "5"));

    LoginResult.Unavailable unavailable = unavailable(client.login(ALICE));
    assertEquals(Duration.ofSeconds(5), unavailable.retryAfter());
    assertEquals("backend_status_503", unavailable.reason());
  }

  @Test
  @DisplayName("429 without Retry-After -> Unavailable without a wait")
  void tooManyRequestsWithoutRetryAfter() {
    backend.answerLoginWith(Answer.status(HttpStatus.TOO_MANY_REQUESTS));

    assertNull(unavailable(client.login(ALICE)).retryAfter());
  }

  @Test
  @DisplayName("Retry-After beyond one hour is capped; an unreadable one is dropped")
  void retryAfterIsBoundedAndParsedStrictly() {
    backend.answerLoginWith(Answer.status(HttpStatus.TOO_MANY_REQUESTS, "86400"));
    assertEquals(HttpDemoBackendClient.MAX_RETRY_AFTER,
        unavailable(client.login(ALICE)).retryAfter());

    backend.answerLoginWith(Answer.status(HttpStatus.TOO_MANY_REQUESTS,
        "99999999999999999999999999"));
    assertEquals(HttpDemoBackendClient.MAX_RETRY_AFTER,
        unavailable(client.login(ALICE)).retryAfter());

    backend.answerLoginWith(Answer.status(HttpStatus.SERVICE_UNAVAILABLE, "-5"));
    assertNull(unavailable(client.login(ALICE)).retryAfter());

    backend.answerLoginWith(Answer.status(HttpStatus.SERVICE_UNAVAILABLE,
        "Wed, 21 Oct 2026 07:28:00 GMT"));
    assertNull(unavailable(client.login(ALICE)).retryAfter());
  }

  @Test
  @DisplayName("500, 502 and 504 -> Unavailable")
  void serverErrorsAreUnavailable() {
    for (HttpStatus status : new HttpStatus[] {HttpStatus.INTERNAL_SERVER_ERROR,
        HttpStatus.BAD_GATEWAY, HttpStatus.GATEWAY_TIMEOUT}) {
      backend.answerLoginWith(Answer.status(status));
      LoginResult.Unavailable unavailable = unavailable(client.login(ALICE));
      assertNull(unavailable.retryAfter(), status.toString());
    }
  }

  @Test
  @DisplayName("403, 404 and a status HttpStatus does not know -> Unavailable")
  void unexpectedStatusesAreUnavailable() {
    backend.answerLoginWith(Answer.status(HttpStatus.FORBIDDEN));
    unavailable(client.login(ALICE));
    backend.answerLoginWith(Answer.status(HttpStatus.NOT_FOUND));
    unavailable(client.login(ALICE));
    backend.answerLoginWith(Answer.rawStatus(299));
    assertEquals("unexpected_status_299", unavailable(client.login(ALICE)).reason());
  }

  @Test
  @DisplayName("200 without a token -> Unavailable")
  void okWithoutTokenIsUnavailable() {
    backend.answerLoginWith(Answer.ok("{\"displayName\":\"Alice\"}"));
    assertEquals(HttpDemoBackendClient.MISSING_TOKEN_REASON,
        unavailable(client.login(ALICE)).reason());

    backend.answerLoginWith(Answer.ok("{\"token\":\"\"}"));
    assertEquals(HttpDemoBackendClient.MISSING_TOKEN_REASON,
        unavailable(client.login(ALICE)).reason());
  }

  @Test
  @DisplayName("200 with invalid JSON or an empty body -> Unavailable, no exception")
  void okWithUnreadableBodyIsUnavailable() {
    backend.answerLoginWith(Answer.ok("{\"token\": broken"));
    assertEquals(HttpDemoBackendClient.UNREADABLE_BODY_REASON,
        unavailable(client.login(ALICE)).reason());

    backend.answerLoginWith(Answer.ok("[\"token\"]"));
    assertEquals(HttpDemoBackendClient.UNREADABLE_BODY_REASON,
        unavailable(client.login(ALICE)).reason());

    backend.answerLoginWith(Answer.ok(""));
    unavailable(client.login(ALICE));
  }

  @Test
  @DisplayName("a backend that is down -> Unavailable")
  void stoppedBackendIsUnavailable() {
    backend.close();

    unavailable(client.login(ALICE));
  }

  @Test
  @DisplayName("an interrupt while waiting -> Unavailable, the interrupt flag stays set")
  void interruptIsUnavailableAndKeepsTheFlag() {
    backend.answerLoginWith(Answer.noAnswer());
    Thread caller = Thread.currentThread();
    ScheduledExecutorService interrupter = Executors.newSingleThreadScheduledExecutor();
    try {
      interrupter.schedule(caller::interrupt, 300, TimeUnit.MILLISECONDS);

      LoginResult result = client.login(ALICE);

      assertTrue(Thread.currentThread().isInterrupted(), "the interrupt flag must stay set");
      unavailable(result);
    } finally {
      interrupter.shutdownNow();
      Thread.interrupted();
    }
  }

  private static LoginResult.Unavailable unavailable(LoginResult result) {
    return assertInstanceOf(LoginResult.Unavailable.class, result,
        "an answer without a verdict must not be reported as " + result);
  }
}
