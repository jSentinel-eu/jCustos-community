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
package eu.jsentinel.jcustos.webauthn.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestSecondFactorTokens;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Set;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ORIGIN;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.DEFAULT_MOUNT_PATH;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION_OPTIONS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_REGISTRATION_OPTIONS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_STEP_UP_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10a acceptance, the protocol around the ceremonies over loopback HTTP: the origin guard
 * (CSRF, CWE-352; Architecture 6.10), method, media type, body size and shape, unknown and
 * unconfigured endpoints, and the checks of the builder. Real HTTP server and client. No mocks.
 */
@DisplayName("S10a - origin guard and protocol errors over loopback HTTP")
class WebAuthnRestProtocolHttpTest {

  private static final String JSON = MediaType.APPLICATION_JSON.mime();
  private static final String OPTIONS_PATH = DEFAULT_MOUNT_PATH + PATH_AUTHENTICATION_OPTIONS;

  private RestFixture fixture;

  @BeforeEach
  void start() throws Exception {
    fixture = new RestFixture();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  @Test
  @DisplayName("origin guard: a cross-origin POST is 403 and audited; no ceremony is started")
  void crossOrigin_isForbidden() {
    String token = fixture.session("alice");
    HttpResponse<String> refused = fixture.send("POST", DEFAULT_MOUNT_PATH
        + PATH_REGISTRATION_OPTIONS, "{}", Map.of("Origin", "https://attacker.example",
        "Sec-Fetch-Site", "cross-site", "Content-Type", JSON, "Authorization", "Bearer " + token));

    assertEquals(HttpStatus.FORBIDDEN.code(), refused.statusCode());
    AccessDenied denied = fixture.audit.single(AccessDenied.class);
    assertEquals(RestOriginGuard.REASON_ORIGIN_MISMATCH, denied.reason());
    assertTrue(fixture.audit.events().stream()
            .noneMatch(event -> event.getClass().getSimpleName().startsWith("SecurityKey")),
        "the handler did not run");
  }

  @Test
  @DisplayName("origin guard: the own origin, Sec-Fetch-Site same-origin and a non-browser client pass; a look-alike does not")
  void originGuard_decisions() {
    assertEquals(HttpStatus.OK.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Origin", ORIGIN, "Content-Type", JSON)).statusCode());
    assertEquals(HttpStatus.OK.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Sec-Fetch-Site", "same-origin", "Content-Type", JSON)).statusCode());
    assertEquals(HttpStatus.OK.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Content-Type", JSON)).statusCode(), "no Origin, no fetch metadata: not a browser");
    assertEquals(HttpStatus.FORBIDDEN.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Origin", "https://example.com.attacker.example", "Content-Type", JSON))
        .statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Origin", "http://example.com", "Content-Type", JSON)).statusCode(),
        "the scheme is part of the origin");
    assertEquals(HttpStatus.FORBIDDEN.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Sec-Fetch-Site", "cross-site", "Content-Type", JSON)).statusCode(),
        "fetch metadata without Origin");
  }

  @Test
  @DisplayName("a configured guard replaces the default; the strict setting refuses clients without headers")
  void configuredGuard() throws Exception {
    fixture.serve(WebAuthnRestHandler.builder(fixture.service, ORIGIN)
        .signIn(fixture.tokens).onSignIn(fixture.appSessions)
        .originGuard(RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(ORIGIN))
            .withMissingHeaders(RestOriginGuard.MissingHeaders.REFUSE))
        .build());
    assertEquals(HttpStatus.FORBIDDEN.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Content-Type", JSON)).statusCode());
    assertEquals(HttpStatus.OK.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Origin", ORIGIN, "Content-Type", JSON)).statusCode());
  }

  @Test
  @DisplayName("unknown endpoints are 404, other methods 405 with Allow: POST")
  void routing() {
    assertProblem(fixture.post("/credentials", "{}", null), HttpStatus.NOT_FOUND,
        WebAuthnRestHandler.CODE_NOT_FOUND);
    assertProblem(fixture.send("POST", "/elsewhere/authentication/options", "{}",
        Map.of("Origin", ORIGIN, "Content-Type", JSON)), HttpStatus.NOT_FOUND,
        WebAuthnRestHandler.CODE_NOT_FOUND);

    HttpResponse<String> get = fixture.send("GET", OPTIONS_PATH, null, Map.of("Origin", ORIGIN));
    assertProblem(get, HttpStatus.METHOD_NOT_ALLOWED, WebAuthnRestHandler.CODE_METHOD_NOT_ALLOWED);
    assertEquals("POST", get.headers().firstValue("Allow").orElseThrow());
    assertProblem(fixture.send("PUT", OPTIONS_PATH, "{}",
        Map.of("Origin", ORIGIN, "Content-Type", JSON)), HttpStatus.METHOD_NOT_ALLOWED,
        WebAuthnRestHandler.CODE_METHOD_NOT_ALLOWED);
  }

  @Test
  @DisplayName("a body that is not declared as JSON is 415; one above 64 KiB is 413")
  void mediaTypeAndSize() {
    assertProblem(fixture.send("POST", OPTIONS_PATH, "{}",
            Map.of("Origin", ORIGIN, "Content-Type", MediaType.TEXT_PLAIN.mime())),
        HttpStatus.UNSUPPORTED_MEDIA_TYPE, WebAuthnRestHandler.CODE_UNSUPPORTED_MEDIA_TYPE);
    assertProblem(fixture.send("POST", OPTIONS_PATH, "{}", Map.of("Origin", ORIGIN)),
        HttpStatus.UNSUPPORTED_MEDIA_TYPE, WebAuthnRestHandler.CODE_UNSUPPORTED_MEDIA_TYPE);
    assertEquals(HttpStatus.OK.code(), fixture.send("POST", OPTIONS_PATH, "{}",
        Map.of("Origin", ORIGIN, "Content-Type", "Application/JSON; charset=utf-8")).statusCode());

    String large = "{\"padding\":\"" + "x".repeat(WebAuthnRestHandler.MAX_BODY_BYTES) + "\"}";
    assertProblem(fixture.post(PATH_AUTHENTICATION_OPTIONS, large, null),
        HttpStatus.CONTENT_TOO_LARGE, WebAuthnRestHandler.CODE_REQUEST_TOO_LARGE);
  }

  @Test
  @DisplayName("a body that is no JSON object, a duplicate key or a missing member is 400 invalid-request")
  void bodyShape() {
    for (String body : new String[]{"not json", "[]", "{\"interimToken\":\"a\",\"interimToken\":\"b\"}",
        "{\"ceremonyId\":\"abc\"}", "{\"ceremonyId\":\"abc\",\"credential\":\"text\"}",
        "{\"credential\":{}}"}) {
      assertProblem(fixture.post(PATH_AUTHENTICATION, body, null), HttpStatus.BAD_REQUEST,
          WebAuthnRestHandler.CODE_INVALID_REQUEST);
    }
  }

  @Test
  @DisplayName("an endpoint whose services are not configured is 404")
  void unconfiguredEndpoints() throws Exception {
    fixture.serve(WebAuthnRestHandler.builder(fixture.service, ORIGIN).build());
    String token = fixture.session("alice");
    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token), HttpStatus.NOT_FOUND,
        WebAuthnRestHandler.CODE_NOT_FOUND);
    assertProblem(fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null), HttpStatus.NOT_FOUND,
        WebAuthnRestHandler.CODE_NOT_FOUND);
    assertProblem(fixture.post(PATH_STEP_UP_OPTIONS, "{}", token), HttpStatus.NOT_FOUND,
        WebAuthnRestHandler.CODE_NOT_FOUND);

    fixture.serve(WebAuthnRestHandler.builder(fixture.service, ORIGIN).signIn(fixture.tokens)
        .onSignIn(fixture.appSessions)
        .build());
    assertProblem(fixture.post(PATH_AUTHENTICATION,
            "{\"interimToken\":\"t\",\"ceremonyId\":\"abc\",\"credential\":{}}", null),
        HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
  }

  @Test
  @DisplayName("another mount path moves every endpoint")
  void mountPath() throws Exception {
    fixture.serve(WebAuthnRestHandler.builder(fixture.service, ORIGIN).signIn(fixture.tokens)
        .onSignIn(fixture.appSessions)
        .mountPath("/api/keys").build());
    assertEquals(HttpStatus.OK.code(), fixture.send("POST", "/api/keys" + PATH_AUTHENTICATION_OPTIONS,
        "{}", Map.of("Origin", ORIGIN, "Content-Type", JSON)).statusCode());
    assertEquals(HttpStatus.NOT_FOUND.code(), fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null)
        .statusCode());
  }

  @Test
  @DisplayName("the builder refuses a value that is no origin, foreign interim tokens, a requirement without keys and a bad mount path")
  void builderChecks() {
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnRestHandler.builder(fixture.service, "example.com"));
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnRestHandler.builder(fixture.service, "https://example.com/login"));
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnRestHandler.builder(fixture.service, ORIGIN)
            .secondFactor(RestSecondFactorTokens.builder().tenant(TenantId.of("other")).build())
            .build());
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnRestHandler.builder(fixture.service, ORIGIN).stepUpRequirement(
            new StepUpRequirement(Duration.ofMinutes(5), Set.of(ProofMethod.TOTP), false,
                "TOTP only")));
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnRestHandler.builder(fixture.service, ORIGIN).mountPath("auth"));
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnRestHandler.builder(fixture.service, ORIGIN).mountPath("/auth/"));
    assertEquals("/auth/keys",
        WebAuthnRestHandler.builder(fixture.service, ORIGIN).mountPath("/auth/keys").build()
            .mountPath());
  }
}
