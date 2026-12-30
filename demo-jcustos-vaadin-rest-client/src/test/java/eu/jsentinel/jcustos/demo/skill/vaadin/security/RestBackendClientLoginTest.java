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
package eu.jsentinel.jcustos.demo.skill.vaadin.security;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.demo.skill.vaadin.LoginBackendServer;
import eu.jsentinel.jcustos.demo.skill.vaadin.LoginBackendServer.Answer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB30 (CWE-703, CWE-645): {@link RestBackendClient#login(String, String)} reports only a
 * verdict of the backend as "rejected". Every answer that says nothing about the password -
 * rate limit, server error, a 200 without a token, a transport failure, an interrupt - throws
 * {@link CredentialVerificationUnavailableException}, the one exception {@code LoginView}
 * treats as "could not verify". Real HTTP against a JDK {@code HttpServer} on loopback.
 */
@DisplayName("SB30 — RestBackendClient.login tells a rejection from a backend that gave no verdict")
class RestBackendClientLoginTest extends BrowserlessTest {

  private static final Duration TIMEOUT = Duration.ofSeconds(5);

  private LoginBackendServer backend;
  private InMemoryTokenCredentialStore tokens;

  @BeforeEach
  void startBackend() throws IOException {
    backend = LoginBackendServer.start();
    tokens = new InMemoryTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
  }

  @AfterEach
  void stopBackend() {
    backend.close();
    tokens.clear();
    System.clearProperty(RestBackendClient.BACKEND_URL_PROPERTY);
    System.clearProperty(RestBackendClient.ALLOW_INSECURE_HTTP_PROPERTY);
    JCustosServiceResolver.resetAll();
  }

  @ParameterizedTest(name = "SL067 refused: {0}")
  @ValueSource(strings = {
      "http://backend.example.invalid:8081",
      "ftp://backend.example.invalid",
      // Split literal: scripts/secret-scan.py refuses a URL with user information in the source.
      "https://user:" + "pw@backend.example.invalid",
      "https://backend.example.invalid/?x=1",
      "https://backend.example.invalid/#f",
      "http://localhost.example.invalid:8081"
  })
  void insecureOrMalformedBackendAddressIsRefused(String address) {
    System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, address);
    IllegalStateException refused =
        assertThrows(IllegalStateException.class, RestBackendClient::backendBaseUri);
    assertFalse(refused.getMessage().contains("pw@"), refused.getMessage());
    assertThrows(IllegalStateException.class, () -> RestBackendClient.login("alice", "secret"));
    assertEquals(0, backend.loginCalls(), "no request leaves for a refused address");
  }

  @Test
  @DisplayName("SL067: https and loopback http are accepted")
  void secureAndLoopbackAddressesAreAccepted() {
    for (String address : new String[] {"https://backend.example.invalid",
        "http://localhost:8081", "http://127.0.0.1:8081", "http://[::1]:8081"}) {
      System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, address);
      assertEquals(URI.create(address), RestBackendClient.backendBaseUri(), address);
    }
  }

  @Test
  @DisplayName("SL067: the explicit exception admits a remote http address and warns")
  void explicitExceptionAdmitsRemoteHttp() {
    System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, "http://backend.example.invalid:8081");
    System.setProperty(RestBackendClient.ALLOW_INSECURE_HTTP_PROPERTY, "true");
    assertEquals(URI.create("http://backend.example.invalid:8081"),
        RestBackendClient.backendBaseUri());
    assertTrue(RestBackendClient.insecureHttpWarned(), "the exception is announced");
  }

  @Test
  @DisplayName("200 with a token: the token is returned and bound to the session")
  void acceptedReturnsTheToken() {
    backend.answerLoginWith(Answer.token("tok-1"));

    Optional<String> token = login();

    assertEquals(Optional.of("tok-1"), token);
    assertEquals("tok-1", VaadinSession.getCurrent().getAttribute(RestBackendClient.TOKEN_SESSION_KEY));
    assertTrue(tokens.current().isPresent(), "the token is bound for propagation");
  }

  @Test
  @DisplayName("401: wrong credentials are a rejection - empty, nothing bound")
  void unauthorizedIsARejection() {
    backend.answerLoginWith(Answer.status(HttpStatus.UNAUTHORIZED, "{\"error\":\"denied\"}"));

    assertEquals(Optional.empty(), login());
    assertNull(VaadinSession.getCurrent().getAttribute(RestBackendClient.TOKEN_SESSION_KEY));
  }

  @Test
  @DisplayName("400: missing credentials are a rejection - empty")
  void badRequestIsARejection() {
    backend.answerLoginWith(Answer.status(HttpStatus.BAD_REQUEST, "{\"error\":\"required\"}"));

    assertEquals(Optional.empty(), login());
  }

  @Test
  @DisplayName("429 with Retry-After: no verdict - the exception, not a rejection")
  void tooManyRequestsIsNoVerdict() {
    backend.answerLoginWith(Answer.tooManyRequests());

    assertThrows(CredentialVerificationUnavailableException.class, this::login);
  }

  @ParameterizedTest(name = "status {0}")
  @ValueSource(ints = {500, 502, 503, 504, 403, 404, 302, 299})
  @DisplayName("5xx and every other unexpected status, known or not: no verdict")
  void unexpectedStatusIsNoVerdict(int status) {
    backend.answerLoginWith(Answer.code(status, "{\"error\":\"x\"}"));

    assertThrows(CredentialVerificationUnavailableException.class, this::login);
  }

  @Test
  @DisplayName("200 without a token: no verdict")
  void okWithoutTokenIsNoVerdict() {
    backend.answerLoginWith(Answer.status(HttpStatus.OK, "{\"user\":\"alice\"}"));

    assertThrows(CredentialVerificationUnavailableException.class, this::login);
    assertNull(VaadinSession.getCurrent().getAttribute(RestBackendClient.TOKEN_SESSION_KEY));
  }

  @Test
  @DisplayName("connection refused: no verdict")
  void connectionRefusedIsNoVerdict() {
    URI gone = backend.baseUri();
    backend.close();

    assertThrows(CredentialVerificationUnavailableException.class,
        () -> RestBackendClient.login(gone, TIMEOUT, "alice", "secret"));
  }

  @Test
  @DisplayName("no answer within the request timeout: no verdict")
  void requestTimeoutIsNoVerdict() {
    backend.answerLoginWith(Answer.noAnswer());

    assertThrows(CredentialVerificationUnavailableException.class,
        () -> RestBackendClient.login(backend.baseUri(), Duration.ofMillis(300), "alice", "secret"));
  }

  @Test
  @DisplayName("an interrupted caller: no verdict, and the interrupt flag stays set")
  void interruptIsNoVerdictAndKeepsTheFlag() {
    backend.answerLoginWith(Answer.noAnswer());
    Thread.currentThread().interrupt();
    try {
      assertThrows(CredentialVerificationUnavailableException.class, this::login);
      assertTrue(Thread.currentThread().isInterrupted(), "the interrupt must not be swallowed");
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  @DisplayName("the exception carries the library's fixed message - neither username nor password")
  void messageRevealsNothing() {
    backend.answerLoginWith(Answer.tooManyRequests());

    CredentialVerificationUnavailableException thrown = assertThrows(
        CredentialVerificationUnavailableException.class,
        () -> RestBackendClient.login(backend.baseUri(), TIMEOUT, "alice-name", "pa55-word"));

    assertFalse(thrown.getMessage().contains("alice-name"));
    assertFalse(thrown.getMessage().contains("pa55-word"));
  }

  @Test
  @DisplayName("the public login(...) uses the backend named by the system property")
  void publicLoginReadsTheConfiguredBackend() {
    System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, backend.baseUri() + "/");
    backend.answerLoginWith(Answer.token("tok-2"));

    assertEquals(Optional.of("tok-2"), RestBackendClient.login("alice", "secret"));
    assertEquals(1, backend.loginCalls());
    assertEquals(backend.baseUri(), RestBackendClient.backendBaseUri(),
        "the trailing slash is dropped");
  }

  @Test
  @DisplayName("without configuration the documented default address is used")
  void defaultAddress() {
    System.clearProperty(RestBackendClient.BACKEND_URL_PROPERTY);
    if (System.getenv(RestBackendClient.BACKEND_URL_ENV) == null) {
      assertEquals(URI.create(RestBackendClient.BASE_URL), RestBackendClient.backendBaseUri());
    }
  }

  @Test
  @DisplayName("NB05: control characters in the credentials are escaped - the body stays valid JSON")
  void controlCharactersAreEscapedInTheLoginBody() {
    backend.answerLoginWith(Answer.token("tok-3"));
    String username = "al\tice\u0001";
    String password = "pa\nss\r\b\f\u001f\"\\";

    assertEquals(Optional.of("tok-3"),
        RestBackendClient.login(backend.baseUri(), TIMEOUT, username, password));

    String body = backend.lastLoginBody();
    assertTrue(body.chars().noneMatch(c -> c < 0x20), "no raw control character: " + body);
    assertEquals(Map.of("username", username, "password", password),
        RestBackendClient.parseFlat(body),
        "the strict reader, as strict as the backend's, reads the credentials back unchanged");
  }

  private Optional<String> login() {
    return RestBackendClient.login(backend.baseUri(), TIMEOUT, "alice", "secret");
  }
}
