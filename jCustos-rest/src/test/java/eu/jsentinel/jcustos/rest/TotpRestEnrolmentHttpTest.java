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
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentError;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static eu.jsentinel.jcustos.rest.TotpRestFixture.assertProblem;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.challenge;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.codeBody;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.confirmBody;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.json;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.wrongCode;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Loopback tests of the holder's endpoints of {@link TotpRestHandler} (00.86.00, T5; TOTP concept
 * A.4): status, set-up, confirmation and removal over a real JDK HTTP server and the real TOTP
 * services of the core.
 */
@DisplayName("T5 - TOTP set-up, confirmation, status and removal over REST")
class TotpRestEnrolmentHttpTest {

  private TotpRestFixture fixture;

  @BeforeEach
  void start() throws IOException {
    fixture = new TotpRestFixture();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  private HttpResponse<String> status(String token) {
    return fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token);
  }

  @Test
  @DisplayName("set-up: the URI, the key and the token once; the first code activates TOTP")
  void enrolment_startAndConfirm() {
    String token = fixture.session("alice");
    HttpResponse<String> before = status(token);
    assertEquals(HttpStatus.OK.code(), before.statusCode(), before.body());
    assertEquals(Boolean.FALSE, json(before).get("enrolled"));

    HttpResponse<String> started = fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token);

    assertEquals(HttpStatus.OK.code(), started.statusCode(), started.body());
    assertEquals("no-store", started.headers().firstValue("Cache-Control").orElse(null));
    Map<String, Object> issued = json(started);
    String uri = (String) issued.get(TotpRestHandler.FIELD_OTPAUTH_URI);
    String key = (String) issued.get(TotpRestHandler.FIELD_MANUAL_KEY);
    assertTrue(uri.startsWith("otpauth://totp/"), uri);
    assertTrue(uri.contains("secret=" + key), "the URI carries the manual key");
    assertTrue(uri.contains("alice%40example.org") || uri.contains("alice@example.org"), uri);
    assertEquals("alice@example.org", issued.get("accountName"));
    assertEquals(TotpRestFixture.ISSUER, issued.get("issuer"));
    assertEquals("SHA1", issued.get("algorithm"));
    assertEquals(6L, issued.get("digits"));
    assertEquals(30L, issued.get("period"));
    assertTrue(issued.get(TotpRestHandler.FIELD_EXPIRES_AT) instanceof String);
    TotpRestFixture.App app = fixture.new App(key);

    HttpResponse<String> confirmed = fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
        confirmBody((String) issued.get(TotpRestHandler.FIELD_ENROLMENT_TOKEN), app.code()),
        token);

    assertEquals(HttpStatus.CREATED.code(), confirmed.statusCode(), confirmed.body());
    assertEquals(Boolean.TRUE, json(confirmed).get("enrolled"));
    assertEquals(Boolean.FALSE, json(confirmed).get("replacedExisting"));
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of("alice")).isPresent());
    HttpResponse<String> after = status(token);
    assertEquals(Boolean.TRUE, json(after).get("enrolled"));
    assertEquals("SHA1", json(after).get("algorithm"));
    assertEquals(6L, json(after).get("digits"));
    assertEquals(1, fixture.audit.all(TotpEnrolled.class).size());
    // the secret never reaches the audit trail
    for (AuditEvent event : fixture.audit.events()) {
      assertFalse(String.valueOf(event).contains(key), String.valueOf(event));
    }
  }

  @Test
  @DisplayName("confirmation: a wrong code is 422 and the set-up stays open; the right one then activates")
  void confirm_wrongCodeKeepsEnrolmentOpen() {
    String token = fixture.session("alice");
    Map<String, Object> issued =
        json(fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token));
    TotpRestFixture.App app =
        fixture.new App((String) issued.get(TotpRestHandler.FIELD_MANUAL_KEY));
    String enrolmentToken = (String) issued.get(TotpRestHandler.FIELD_ENROLMENT_TOKEN);

    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
            confirmBody(enrolmentToken, wrongCode(app)), token),
        HttpStatus.UNPROCESSABLE_CONTENT, TotpEnrolmentError.CODE_REJECTED);
    HttpResponse<String> confirmed = fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
        confirmBody(enrolmentToken, app.code()), token);

    assertEquals(HttpStatus.CREATED.code(), confirmed.statusCode(), confirmed.body());
  }

  @Test
  @DisplayName("confirmation: a token of an older start, a used token and another account's token are 410")
  void confirm_invalidTokensAreGone() {
    String token = fixture.session("alice");
    Map<String, Object> first = json(fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token));
    Map<String, Object> second = json(fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token));
    TotpRestFixture.App firstApp =
        fixture.new App((String) first.get(TotpRestHandler.FIELD_MANUAL_KEY));
    TotpRestFixture.App secondApp =
        fixture.new App((String) second.get(TotpRestHandler.FIELD_MANUAL_KEY));

    // a new start retires the older set-up
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
            confirmBody((String) first.get(TotpRestHandler.FIELD_ENROLMENT_TOKEN),
                firstApp.code()), token),
        HttpStatus.GONE, TotpEnrolmentError.ENROLMENT_INVALID);
    // another account cannot confirm alice's set-up
    String bob = fixture.session("bob");
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
            confirmBody((String) second.get(TotpRestHandler.FIELD_ENROLMENT_TOKEN),
                secondApp.code()), bob),
        HttpStatus.GONE, TotpEnrolmentError.ENROLMENT_INVALID);
    assertEquals(HttpStatus.CREATED.code(), fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
        confirmBody((String) second.get(TotpRestHandler.FIELD_ENROLMENT_TOKEN),
            secondApp.code()), token).statusCode());
    // used once
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
            confirmBody((String) second.get(TotpRestHandler.FIELD_ENROLMENT_TOKEN),
                secondApp.code()), token),
        HttpStatus.GONE, TotpEnrolmentError.ENROLMENT_INVALID);
  }

  @Test
  @DisplayName("set-up without a fresh proof: 401 with StepUp REAUTH for a first set-up, MFA once TOTP is set up")
  void start_freshProofRequired() {
    String stale = fixture.session("alice", 600);

    HttpResponse<String> first = fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", stale);

    assertProblem(first, HttpStatus.UNAUTHORIZED, TotpEnrolmentError.FRESH_PROOF_REQUIRED);
    assertEquals("StepUp method=\"REAUTH\"", challenge(first));
    assertEquals("REAUTH", json(first).get(TotpRestHandler.FIELD_METHOD));

    fixture.enrol("alice");
    // a fresh password no longer replaces TOTP: a second factor is needed
    HttpResponse<String> again =
        fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", fixture.session("alice"));
    assertProblem(again, HttpStatus.UNAUTHORIZED, TotpEnrolmentError.FRESH_PROOF_REQUIRED);
    assertEquals("StepUp method=\"MFA\"", challenge(again));
  }

  @Test
  @DisplayName("set-up again after a step-up with the current code replaces the credential")
  void start_replacesAfterStepUp() {
    TotpRestFixture.App old = fixture.enrol("alice");
    String token = fixture.session("alice");
    assertEquals(HttpStatus.OK.code(), fixture.post(TotpRestHandler.PATH_STEP_UP,
        codeBody(old.code()), token).statusCode());

    Map<String, Object> issued = json(fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token));
    TotpRestFixture.App next =
        fixture.new App((String) issued.get(TotpRestHandler.FIELD_MANUAL_KEY));
    fixture.nextStep();
    HttpResponse<String> confirmed = fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
        confirmBody((String) issued.get(TotpRestHandler.FIELD_ENROLMENT_TOKEN), next.code()),
        token);

    assertEquals(HttpStatus.CREATED.code(), confirmed.statusCode(), confirmed.body());
    assertEquals(Boolean.TRUE, json(confirmed).get("replacedExisting"));
  }

  @Test
  @DisplayName("a role with a hardware requirement is refused TOTP: 403")
  void start_hardwareRoleRefused() {
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", fixture.session("carol")),
        HttpStatus.FORBIDDEN, TotpEnrolmentError.NOT_ALLOWED);
    assertEquals(0, fixture.enrolments.size(), "no set-up was issued");
  }

  @Test
  @DisplayName("an unusable account name starts nothing: 503, no set-up issued")
  void start_invalidAccountNameIs503() {
    String token = fixture.session("alice");
    List<Function<String, String>> unusable = List.of(user -> "with:colon", user -> " ",
        user -> null, user -> "line\nbreak", user -> {
          throw new IllegalStateException("directory down");
        });
    for (Function<String, String> name : unusable) {
      fixture.accountName = name;
      assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token),
          HttpStatus.SERVICE_UNAVAILABLE, TotpEnrolmentError.UNAVAILABLE);
    }
    assertEquals(0, fixture.enrolments.size(), "no set-up was issued");
    fixture.accountName = user -> "Alice Example";
    HttpResponse<String> started = fixture.post(TotpRestHandler.PATH_ENROLMENT, "{}", token);
    assertEquals(HttpStatus.OK.code(), started.statusCode(), started.body());
    assertEquals("Alice Example", json(started).get("accountName"));
    assertEquals(1, fixture.enrolments.size());
  }

  @Test
  @DisplayName("removal: 401 without a fresh second factor, 200 after the step-up, then not enrolled")
  void remove_needsFreshSecondFactor() {
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = fixture.session("alice");

    HttpResponse<String> refused =
        fixture.request("DELETE", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token);
    assertProblem(refused, HttpStatus.UNAUTHORIZED, TotpEnrolmentError.FRESH_PROOF_REQUIRED);
    assertEquals("StepUp method=\"MFA\"", challenge(refused));
    assertEquals(HttpStatus.OK.code(), fixture.post(TotpRestHandler.PATH_STEP_UP,
        codeBody(app.code()), token).statusCode());

    HttpResponse<String> removed =
        fixture.request("DELETE", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token);

    assertEquals(HttpStatus.OK.code(), removed.statusCode(), removed.body());
    assertEquals(Boolean.TRUE, json(removed).get("removed"));
    assertEquals(Boolean.FALSE, json(status(token)).get("enrolled"));
    assertEquals(1, fixture.audit.all(TotpReset.class).size());
    assertProblem(fixture.request("DELETE", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token),
        HttpStatus.NOT_FOUND, TotpEnrolmentError.NOT_ENROLLED);
  }

  @Test
  @DisplayName("removal: an account whose rule needs TOTP is refused with 409")
  void remove_requiredSecondFactorIs409() {
    TotpRestFixture.App app = fixture.enrol("bob");
    String token = fixture.session("bob");
    fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody(app.code()), token);

    assertProblem(fixture.request("DELETE", TotpRestHandler.DEFAULT_MOUNT_PATH, null, token),
        HttpStatus.CONFLICT, TotpEnrolmentError.REMOVAL_REFUSED);
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of("bob")).isPresent());
  }

  @Test
  @DisplayName("confirmation: missing token or code, and a code above the limit, are 400")
  void confirm_invalidBodies() {
    String token = fixture.session("alice");
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM, codeBody("123456"),
        token), HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
            "{\"enrolmentToken\":\"x\"}", token),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
            confirmBody("x", "1".repeat(TotpRestHandler.MAX_CODE_LENGTH + 1)), token),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
            "{\"enrolmentToken\":7,\"code\":\"123456\"}", token),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertNull(json(fixture.post(TotpRestHandler.PATH_ENROLMENT_CONFIRM, codeBody("1"), token))
        .get("enrolled"));
  }
}
