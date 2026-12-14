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
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.Map;

import static eu.jsentinel.jcustos.rest.TotpRestFixture.assertProblem;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.challenge;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.codeBody;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.json;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.sessionKey;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.wrongCode;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Loopback tests of the step-up with a TOTP code ({@value TotpRestHandler#PATH_STEP_UP}, 00.86.00,
 * T5; Architecture 5.4): the proof in the session's assurance, uniform refusal, replay, an account
 * that is not offered TOTP, and the end of the session at the lockout of the TOTP path.
 */
@DisplayName("T5 - step-up with a TOTP code over REST")
class TotpRestStepUpHttpTest {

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
  @DisplayName("the right code satisfies the requirement and records TOTP in the session")
  void stepUp_satisfied() {
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = fixture.session("alice", 600);

    HttpResponse<String> confirmed =
        fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody(app.code()), token);

    assertEquals(HttpStatus.OK.code(), confirmed.statusCode(), confirmed.body());
    Map<String, Object> answer = json(confirmed);
    assertEquals(Boolean.TRUE, answer.get("satisfied"));
    assertEquals("MFA", answer.get(TotpRestHandler.FIELD_METHOD));
    assertEquals("TOTP", answer.get("proof"));
    assertTrue(fixture.assurances.find(sessionKey(token)).orElseThrow()
        .proof(ProofMethod.TOTP).isPresent());
  }

  @Test
  @DisplayName("a wrong and a replayed code are 401 totp/rejected with the requirement's challenge")
  void stepUp_wrongAndReplayRejected() {
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = fixture.session("alice");
    String code = app.code();
    assertEquals(HttpStatus.OK.code(),
        fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody(code), token).statusCode());

    HttpResponse<String> replayed =
        fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody(code), token);
    HttpResponse<String> wrong =
        fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody(wrongCode(app)), token);

    assertProblem(replayed, HttpStatus.UNAUTHORIZED, TotpVerificationError.REJECTED);
    assertEquals("StepUp method=\"MFA\"", challenge(replayed));
    assertProblem(wrong, HttpStatus.UNAUTHORIZED, TotpVerificationError.REJECTED);
  }

  @Test
  @DisplayName("an account without TOTP, and one with a hardware requirement, are 403 before a code is checked")
  void stepUp_notOffered() {
    HttpResponse<String> none =
        fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody("123456"), fixture.session("alice"));
    HttpResponse<String> hardware =
        fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody("123456"), fixture.session("carol"));

    assertProblem(none, HttpStatus.FORBIDDEN, TotpVerificationError.NOT_ACCEPTED);
    assertProblem(hardware, HttpStatus.FORBIDDEN, TotpVerificationError.NOT_ACCEPTED);
    assertTrue(fixture.audit.all(eu.jsentinel.jcustos.audit.TotpRejected.class).isEmpty(),
        "nothing was checked or counted");
  }

  @Test
  @DisplayName("refused codes that reach the lockout of the TOTP path end the session")
  void stepUp_lockoutEndsSession() {
    TotpRestFixture.App app = fixture.enrol("alice");
    String token = fixture.session("alice");
    HttpResponse<String> last = null;
    for (int i = 0; i < 5; i++) {
      last = fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody(wrongCode(app)), token);
      if (last.statusCode() != HttpStatus.UNAUTHORIZED.code()
          || TotpRestHandler.CODE_SESSION_ENDED.equals(json(last).get("code"))) {
        break;
      }
    }

    assertProblem(last, HttpStatus.UNAUTHORIZED, TotpRestHandler.CODE_SESSION_ENDED);
    assertEquals("Bearer", challenge(last));
    assertEquals(SessionStatus.REVOKED,
        fixture.sessionStore.findById(SessionId.of(token)).orElseThrow().status());
    assertTrue(fixture.assurances.find(sessionKey(token)).isEmpty(), "the assurance is removed");
  }

  @Test
  @DisplayName("a missing or too long code is 400; nothing is counted")
  void stepUp_badRequests() {
    String token = fixture.session("alice");
    assertProblem(fixture.post(TotpRestHandler.PATH_STEP_UP, "{}", token),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(TotpRestHandler.PATH_STEP_UP,
            codeBody("9".repeat(TotpRestHandler.MAX_CODE_LENGTH + 1)), token),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
  }
}
