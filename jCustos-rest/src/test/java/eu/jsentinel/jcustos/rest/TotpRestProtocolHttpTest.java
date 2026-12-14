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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.AccessDenied;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.Map;

import static eu.jsentinel.jcustos.rest.TotpRestFixture.assertProblem;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.challenge;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Loopback tests of the protocol of {@link TotpRestHandler} (00.86.00, T5): routing, methods,
 * media type, size limit, CSRF guard, sessions, and endpoints whose services are not configured.
 */
@DisplayName("T5 - TOTP REST protocol: routing, methods, media type, size, origin, session")
class TotpRestProtocolHttpTest {

  private TotpRestFixture fixture;

  @AfterEach
  void stop() {
    if (fixture != null) {
      fixture.close();
    }
  }

  @Test
  @DisplayName("unknown path 404, wrong method 405 with Allow, no-store on every answer")
  void routing() throws IOException {
    fixture = new TotpRestFixture();
    String token = fixture.session("alice");

    assertProblem(fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH + "/nothing", null,
        token), HttpStatus.NOT_FOUND, TotpRestHandler.CODE_NOT_FOUND);
    assertProblem(fixture.request("GET", "/elsewhere", null, token),
        HttpStatus.NOT_FOUND, TotpRestHandler.CODE_NOT_FOUND);
    HttpResponse<String> wrongMethod = fixture.request("GET",
        TotpRestHandler.DEFAULT_MOUNT_PATH + TotpRestHandler.PATH_ENROLMENT, null, token);
    assertProblem(wrongMethod, HttpStatus.METHOD_NOT_ALLOWED,
        TotpRestHandler.CODE_METHOD_NOT_ALLOWED);
    assertEquals("POST", wrongMethod.headers().firstValue("Allow").orElse(null));
    HttpResponse<String> rootMethod = fixture.request("PUT", TotpRestHandler.DEFAULT_MOUNT_PATH,
        "{}", token);
    assertEquals("DELETE, GET", rootMethod.headers().firstValue("Allow").orElse(null));
  }

  @Test
  @DisplayName("a body not declared as JSON is 415, above the limit 413, not an object 400")
  void bodies() throws IOException {
    fixture = new TotpRestFixture();
    String token = fixture.session("alice");
    String path = TotpRestHandler.DEFAULT_MOUNT_PATH + TotpRestHandler.PATH_STEP_UP;

    assertProblem(fixture.send("POST", path, "{\"code\":\"1\"}", Map.of("Origin",
            fixture.ownOrigin(), "Content-Type", MediaType.TEXT_PLAIN.mime(), "Authorization",
            "Bearer " + token)),
        HttpStatus.UNSUPPORTED_MEDIA_TYPE, TotpRestHandler.CODE_UNSUPPORTED_MEDIA_TYPE);
    assertProblem(fixture.post(TotpRestHandler.PATH_STEP_UP,
            "{\"code\":\"" + "1".repeat(TotpRestHandler.MAX_BODY_BYTES) + "\"}", token),
        HttpStatus.CONTENT_TOO_LARGE, TotpRestHandler.CODE_REQUEST_TOO_LARGE);
    assertProblem(fixture.post(TotpRestHandler.PATH_STEP_UP, "[1,2]", token),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(TotpRestHandler.PATH_STEP_UP,
            "{\"code\":\"1\",\"code\":\"2\"}", token),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
  }

  @Test
  @DisplayName("a cross-origin POST is refused by the origin guard (403) and audited; nothing starts")
  void crossOriginRefused() throws IOException {
    fixture = new TotpRestFixture();
    String token = fixture.session("alice");

    HttpResponse<String> refused = fixture.send("POST",
        TotpRestHandler.DEFAULT_MOUNT_PATH + TotpRestHandler.PATH_ENROLMENT, "{}",
        Map.of("Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site",
            "Content-Type", MediaType.APPLICATION_JSON.mime(), "Authorization",
            "Bearer " + token));

    assertEquals(HttpStatus.FORBIDDEN.code(), refused.statusCode(), refused.body());
    assertEquals(0, fixture.enrolments.size());
    assertTrue(fixture.audit.all(AccessDenied.class).stream()
        .anyMatch(denied -> RestOriginGuard.REASON_ORIGIN_MISMATCH.equals(denied.reason())));
  }

  @Test
  @DisplayName("a configured guard replaces the default: MissingHeaders.REFUSE refuses a client without Origin")
  void configuredGuard() throws IOException {
    fixture = new TotpRestFixture(builder -> builder.originGuard(RestOriginGuard.sameOrigin()
        .withMissingHeaders(RestOriginGuard.MissingHeaders.REFUSE)));
    String token = fixture.session("alice");

    HttpResponse<String> refused = fixture.send("POST",
        TotpRestHandler.DEFAULT_MOUNT_PATH + TotpRestHandler.PATH_ENROLMENT, "{}",
        Map.of("Content-Type", MediaType.APPLICATION_JSON.mime(), "Authorization",
            "Bearer " + token));

    assertEquals(HttpStatus.FORBIDDEN.code(), refused.statusCode(), refused.body());
    assertEquals(HttpStatus.OK.code(),
        fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token).statusCode());
  }

  @Test
  @DisplayName("without a bearer token 401 Bearer; a session without id 401 totp/no-session")
  void sessions() throws IOException {
    fixture = new TotpRestFixture();

    HttpResponse<String> anonymous =
        fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH, null, null);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), anonymous.statusCode(), anonymous.body());
    assertTrue(String.valueOf(challenge(anonymous)).startsWith("Bearer"), challenge(anonymous));

    String token = fixture.session("alice");
    fixture.sessions.withoutSessionId.add(token);
    HttpResponse<String> noSession =
        fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token);
    assertProblem(noSession, HttpStatus.UNAUTHORIZED, TotpRestHandler.CODE_NO_SESSION);
  }

  @Test
  @DisplayName("an endpoint whose services are not configured answers 404")
  void unconfiguredEndpoints() throws IOException {
    fixture = new TotpRestFixture((self, builder) -> TotpRestHandler.builder()
        .subjectResolver(self.sessions));
    String token = fixture.session("alice");

    for (String path : new String[] {TotpRestHandler.DEFAULT_MOUNT_PATH,
        TotpRestHandler.DEFAULT_MOUNT_PATH + TotpRestHandler.PATH_STEP_UP,
        TotpRestHandler.DEFAULT_MOUNT_PATH + TotpRestHandler.PATH_VERIFY,
        TotpRestHandler.DEFAULT_ADMINISTRATION_PATH + TotpRestHandler.PATH_ADMIN_RESET}) {
      assertProblem(fixture.request("POST", path, "{}", token), HttpStatus.NOT_FOUND,
          TotpRestHandler.CODE_NOT_FOUND);
    }
  }

  @Test
  @DisplayName("custom mount and administration paths")
  void customPaths() throws IOException {
    fixture = new TotpRestFixture(builder -> builder.mountPath("/api/mfa/totp")
        .administrationPath("/api/admin/totp"));
    String token = fixture.session("alice");

    assertEquals(HttpStatus.OK.code(),
        fixture.request("GET", "/api/mfa/totp", null, token).statusCode());
    assertProblem(fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token),
        HttpStatus.NOT_FOUND, TotpRestHandler.CODE_NOT_FOUND);
    assertEquals(HttpStatus.FORBIDDEN.code(),
        fixture.request("GET", "/api/admin/totp?user=bob", null, token).statusCode());
    assertEquals("/api/mfa/totp", fixture.handler.mountPath());
    assertEquals("/api/admin/totp", fixture.handler.administrationPath());
  }
}
