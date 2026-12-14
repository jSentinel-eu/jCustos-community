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
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.audit.TotpVerified;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static eu.jsentinel.jcustos.rest.TotpRestFixture.assertProblem;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.challenge;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.json;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.verifyBody;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.wrongCode;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Loopback tests of the code as second factor after the password ({@value TotpRestHandler#PATH_VERIFY},
 * 00.86.00, T5; TOTP concept A.5, Architecture 5.2, 7.2): the interim token of the password
 * login, the token pair, the proofs of the session, replay and failure counting.
 */
@DisplayName("T5 - TOTP as second factor with the interim token over REST")
class TotpRestVerifyHttpTest {

  private TotpRestFixture fixture;

  @BeforeEach
  void start() throws IOException {
    fixture = new TotpRestFixture();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  @Test
  @DisplayName("the right code answers the token pair; the session holds PASSWORD and TOTP")
  void verify_signsIn() {
    TotpRestFixture.App app = fixture.enrol("alice");
    String interim = fixture.interimFor("alice");

    HttpResponse<String> signedIn = fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(interim, app.code()), null);

    assertEquals(HttpStatus.OK.code(), signedIn.statusCode(), signedIn.body());
    Map<String, Object> pair = json(signedIn);
    assertEquals("alice", pair.get("subjectId"));
    String accessToken = (String) pair.get("accessToken");
    assertTrue(accessToken != null && !accessToken.isBlank());
    assertTrue(pair.get("refreshToken") instanceof String);
    assertEquals(1, fixture.appSessions.opened.size());
    assertEquals(List.of(ProofMethod.PASSWORD, ProofMethod.TOTP),
        fixture.appSessions.opened.getFirst().methods());
    SessionId session = fixture.sessions.sessionIdOf(accessToken).orElseThrow();
    AuthenticationAssurance assurance = fixture.assuranceOf(session).orElseThrow();
    assertTrue(assurance.proof(ProofMethod.PASSWORD).isPresent());
    assertTrue(assurance.proof(ProofMethod.TOTP).isPresent());
    assertEquals(1, fixture.audit.all(TotpVerified.class).size());
    // the interim token is used up
    assertProblem(fixture.post(TotpRestHandler.PATH_VERIFY, verifyBody(interim, app.code()), null),
        HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
    // the new session is a signed-in session of the handler
    HttpResponse<String> status =
        fixture.request("GET", TotpRestHandler.DEFAULT_MOUNT_PATH, null, accessToken);
    assertEquals(Boolean.TRUE, json(status).get("enrolled"));
  }

  @Test
  @DisplayName("a replayed code is refused like a wrong one, counted against the interim token and audited")
  void verify_replayRefused() {
    TotpRestFixture.App app = fixture.enrol("alice");
    String code = app.code();
    assertEquals(HttpStatus.OK.code(), fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(fixture.interimFor("alice"), code), null).statusCode());

    HttpResponse<String> replayed = fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(fixture.interimFor("alice"), code), null);

    assertProblem(replayed, HttpStatus.UNAUTHORIZED, TotpVerificationError.REJECTED);
    assertEquals("StepUp method=\"MFA\"", challenge(replayed));
    assertEquals(TotpRejected.Reason.REPLAY,
        fixture.audit.single(TotpRejected.class).reason());
    SecondFactorFailedAfterPassword failed =
        fixture.audit.single(SecondFactorFailedAfterPassword.class);
    assertEquals(ProofMethod.TOTP, failed.factor());
    assertEquals(1, fixture.appSessions.opened.size());
  }

  @Test
  @DisplayName("five refused codes use the interim token up; the TOTP path then throttles the account (429)")
  void verify_failuresUseUpTokenThenThrottle() {
    TotpRestFixture.App app = fixture.enrol("alice");
    String interim = fixture.interimFor("alice");
    for (int i = 0; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
      assertProblem(fixture.post(TotpRestHandler.PATH_VERIFY,
              verifyBody(interim, wrongCode(app)), null),
          HttpStatus.UNAUTHORIZED, TotpVerificationError.REJECTED);
    }
    assertEquals(RestSecondFactorTokens.MAX_FAILURES,
        fixture.audit.all(SecondFactorFailedAfterPassword.class).size());

    // used up: even the right code is refused with this token
    assertProblem(fixture.post(TotpRestHandler.PATH_VERIFY, verifyBody(interim, app.code()), null),
        HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
    // a new password login: the TOTP path of the account is locked, nothing is counted
    HttpResponse<String> throttled = fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(fixture.interimFor("alice"), app.code()), null);
    assertProblem(throttled, HttpStatus.TOO_MANY_REQUESTS, TotpVerificationError.THROTTLED);
    assertTrue(throttled.headers().firstValue("Retry-After").isPresent());
    assertEquals(RestSecondFactorTokens.MAX_FAILURES,
        fixture.audit.all(SecondFactorFailedAfterPassword.class).size());
    assertTrue(fixture.appSessions.opened.isEmpty());
  }

  @Test
  @DisplayName("an account without TOTP and one whose rule excludes it get the same 401 as a wrong code")
  void verify_uniformRefusal() {
    HttpResponse<String> none = fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(fixture.interimFor("alice"), "123456"), null);
    HttpResponse<String> hardware = fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(fixture.interimFor("carol"), "123456"), null);

    assertProblem(none, HttpStatus.UNAUTHORIZED, TotpVerificationError.REJECTED);
    assertProblem(hardware, HttpStatus.UNAUTHORIZED, TotpVerificationError.REJECTED);
    assertEquals(json(none).get(TotpRestHandler.FIELD_MESSAGE),
        json(hardware).get(TotpRestHandler.FIELD_MESSAGE));
  }

  @Test
  @DisplayName("an unknown interim token is 401 interim-token-rejected; no token or no code is 400")
  void verify_badRequests() {
    assertProblem(fixture.post(TotpRestHandler.PATH_VERIFY, verifyBody("unknown", "123456"), null),
        HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
    assertProblem(fixture.post(TotpRestHandler.PATH_VERIFY, "{\"code\":\"123456\"}", null),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(TotpRestHandler.PATH_VERIFY,
            "{\"interimToken\":\"" + fixture.interimFor("alice") + "\"}", null),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
  }

  @Test
  @DisplayName("a sign-in hook that refuses: 503, the pair is not written and its refresh token revoked")
  void verify_hookRefusalFailsClosed() {
    TotpRestFixture.App app = fixture.enrol("alice");
    fixture.appSessions.refusal = Result.failure("app/session-store-full");

    HttpResponse<String> refused = fixture.post(TotpRestHandler.PATH_VERIFY,
        verifyBody(fixture.interimFor("alice"), app.code()), null);

    assertProblem(refused, HttpStatus.SERVICE_UNAVAILABLE, TotpVerificationError.UNAVAILABLE);
    assertFalse(refused.body().contains("accessToken"));
    assertEquals(1, fixture.appSessions.opened.size());
    String refreshToken = fixture.appSessions.opened.getFirst().pair().refreshToken();
    assertTrue(fixture.tokens.rotate(refreshToken).isEmpty(), "the refresh token is revoked");
  }
}
