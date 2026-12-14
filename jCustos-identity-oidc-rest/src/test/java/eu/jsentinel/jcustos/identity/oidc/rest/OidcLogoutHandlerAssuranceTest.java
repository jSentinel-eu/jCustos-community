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
package eu.jsentinel.jcustos.identity.oidc.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.identity.oidc.RpInitiatedLogoutInitiator;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oidc.api.PostLogoutRedirectValidator;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF02 (exit review of 00.86.00, CWE-770): an accepted OIDC logout removes the assurance of the
 * request's session through the registered {@link RestAuthenticationAssurance}; a refused one
 * removes nothing. Real handler, real in-memory store, a resolver over the request header - no
 * mocks.
 */
@DisplayName("RF02 - the OIDC logout of a REST session removes its assurance")
class OidcLogoutHandlerAssuranceTest {

  private static final URI END_SESSION = URI.create("https://idp.example/logout");
  private static final URI POST_LOGOUT = URI.create("https://app.example/");
  private static final String SESSION_HEADER = "X-Session";

  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore();
  /** The application's resolver: the session id travels in a header of its own. */
  private final RestSubjectResolver resolver = new RestSubjectResolver() {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.of(new JCustosSubject("alice", "alice", Set.of(), Set.of()));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return Optional.ofNullable(request.headers().get(SESSION_HEADER)).map(SessionId::of);
    }
  };
  private final RestAuthenticationAssurance assurance =
      new RestAuthenticationAssurance(store, resolver, TenantId.DEFAULT);

  @AfterEach
  void uninstall() {
    assurance.uninstall();
  }

  private OidcLogoutHandler handler() {
    return new OidcLogoutHandler(END_SESSION,
        new RpInitiatedLogoutInitiator(PostLogoutRedirectValidator.allowOnly(POST_LOGOUT)),
        OidcLogoutHandler.hintFrom(request -> "ID-TOKEN", POST_LOGOUT));
  }

  private static RestRequest request(String method, Map<String, String> headers) {
    return new RestRequest() {
      @Override
      public String method() {
        return method;
      }

      @Override
      public String path() {
        return "/logout";
      }

      @Override
      public Map<String, String> headers() {
        return headers;
      }

      @Override
      public Map<String, String> queryParameters() {
        return Map.of();
      }
    };
  }

  private static final class Status implements RestResponse {
    int status;

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      // not read
    }

    @Override
    public void header(String name, String value) {
      // not read
    }
  }

  private void signedIn(String session) {
    Instant now = Instant.now();
    store.recordProof(RestAuthenticationAssurance.sessionKey(SessionId.of(session)),
        TenantId.DEFAULT, SubjectId.of("alice"), AuthenticationProof.password(now), now)
        .getOrThrow();
  }

  @Test
  @DisplayName("an accepted logout removes the assurance of the request's session only")
  void acceptedLogoutRemovesTheAssurance() {
    assurance.install();
    signedIn("session-1");
    signedIn("session-2");

    Status response = new Status();
    handler().handle(request("POST", Map.of(SESSION_HEADER, "session-1")), response);

    assertEquals(HttpStatus.FOUND.code(), response.status);
    assertEquals(1, store.size());
    assertTrue(store.find(RestAuthenticationAssurance.sessionKey(SessionId.of("session-1")))
        .isEmpty());
    assertTrue(store.find(RestAuthenticationAssurance.sessionKey(SessionId.of("session-2")))
        .isPresent());
  }

  @Test
  @DisplayName("a refused logout (GET, foreign origin) removes nothing")
  void refusedLogoutKeepsTheAssurance() {
    assurance.install();
    signedIn("session-1");

    Status get = new Status();
    handler().handle(request("GET", Map.of(SESSION_HEADER, "session-1")), get);
    Status foreign = new Status();
    handler().handle(request("POST", Map.of(SESSION_HEADER, "session-1",
        "Origin", "https://evil.example", "Host", "app.example")), foreign);

    assertEquals(HttpStatus.METHOD_NOT_ALLOWED.code(), get.status);
    assertEquals(HttpStatus.FORBIDDEN.code(), foreign.status);
    assertEquals(1, store.size());
  }

  @Test
  @DisplayName("without a registered lookup the logout works as before")
  void withoutLookupNothingChanges() {
    signedIn("session-1");

    Status response = new Status();
    handler().handle(request("POST", Map.of(SESSION_HEADER, "session-1")), response);

    assertEquals(HttpStatus.FOUND.code(), response.status);
    assertEquals(1, store.size());
  }
}
