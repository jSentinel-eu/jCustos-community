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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.demo.restclient.LoginAnswerBackend;
import eu.jsentinel.jcustos.demo.restclient.LoginAnswerBackend.Answer;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB75 (CWE-703, CWE-645, XR09-6): {@link RestBackedAuthenticationService#checkCredentials}
 * returns {@code false} only for a verdict against the credentials (401). When the backend
 * gives no verdict it throws exactly {@link CredentialVerificationUnavailableException} - the
 * one exception {@code LoginView} treats as "could not verify"; any other exception would be
 * counted as a failed attempt. Before the fix every such answer returned {@code false}.
 *
 * <p>The accepted sign-in (200 with a token binds token and user to the Vaadin session) is
 * covered by {@code BackendWithoutVerdictLoginBrowserlessTest}, which has a session.
 *
 * <p>No mocks: the real service, the real {@code HttpDemoBackendClient} set through
 * {@link BackendClientProvider}, and a JDK {@code HttpServer} on loopback.
 */
@DisplayName("SB75 — RestBackedAuthenticationService throws when the backend gives no verdict")
class RestBackedAuthenticationVerdictTest {

  private static final Credentials ALICE = new Credentials("alice", "correct-password");

  private final RestBackedAuthenticationService service = new RestBackedAuthenticationService();
  private LoginAnswerBackend backend;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    backend = LoginAnswerBackend.start();
    BackendClientProvider.setClient(backend.client());
  }

  @AfterEach
  void stop() {
    BackendClientProvider.reset();
    backend.close();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("429, 503 and 500 throw CredentialVerificationUnavailableException")
  void statusesWithoutVerdictThrow() {
    backend.answerLoginWith(Answer.status(HttpStatus.TOO_MANY_REQUESTS, "30"));
    assertNoVerdict();
    backend.answerLoginWith(Answer.status(HttpStatus.SERVICE_UNAVAILABLE, "5"));
    assertNoVerdict();
    backend.answerLoginWith(Answer.status(HttpStatus.INTERNAL_SERVER_ERROR));
    assertNoVerdict();
  }

  @Test
  @DisplayName("200 without a token and 200 with invalid JSON throw CredentialVerificationUnavailableException")
  void okWithoutUsableTokenThrows() {
    backend.answerLoginWith(Answer.ok("{\"displayName\":\"Alice\"}"));
    assertNoVerdict();
    backend.answerLoginWith(Answer.ok("not json"));
    assertNoVerdict();
  }

  @Test
  @DisplayName("a backend that is down throws CredentialVerificationUnavailableException")
  void stoppedBackendThrows() {
    backend.close();
    assertNoVerdict();
  }

  @Test
  @DisplayName("401 returns false")
  void wrongPasswordIsFalse() {
    backend.answerLoginWith(Answer.status(HttpStatus.UNAUTHORIZED));

    assertFalse(service.checkCredentials(ALICE));
    assertTrue(ClientJCustosContext.user().isEmpty());
  }

  private void assertNoVerdict() {
    CredentialVerificationUnavailableException thrown = assertThrows(
        CredentialVerificationUnavailableException.class, () -> service.checkCredentials(ALICE));
    assertSame(CredentialVerificationUnavailableException.class, thrown.getClass(),
        "exactly this class - LoginView counts every other exception as a failed attempt");
    assertTrue(ClientJCustosContext.user().isEmpty(), "no user may be bound without a verdict");
  }
}
