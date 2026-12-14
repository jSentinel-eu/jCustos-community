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

import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.SequencedMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * B4 (TOTP/bridge concept B.1, item 4): the step-up challenge carries the hints an evaluator
 * named, and only those that can be written without splitting or extending the header (CWE-113).
 */
@DisplayName("B4 — HttpStatusDecisionMapper writes step-up hints into the StepUp challenge")
class StepUpChallengeHintsMapperTest {

  private static final AuthorizationDecision STEP_UP =
      AuthorizationDecision.stepUpRequired("assurance level required", "MFA");

  @Test
  @DisplayName("hints follow the method as quoted auth-params, in order")
  void hintsInOrder() {
    RecordingResponse response = new RecordingResponse();

    boolean proceed = new HttpStatusDecisionMapper().apply(STEP_UP, response,
        hints("acr_values", "urn:jcustos:acr:mfa phr", "max_age", "0", "prompt", "login"));

    assertFalse(proceed);
    assertEquals(401, response.status);
    assertEquals("StepUp method=\"MFA\", acr_values=\"urn:jcustos:acr:mfa phr\", max_age=\"0\", "
        + "prompt=\"login\"", response.headers.get(RestHeaders.WWW_AUTHENTICATE));
  }

  @Test
  @DisplayName("without hints the challenge is exactly the one of 00.85.00")
  void noHints() {
    RecordingResponse twoArg = new RecordingResponse();
    RecordingResponse empty = new RecordingResponse();

    new HttpStatusDecisionMapper().apply(STEP_UP, twoArg);
    new HttpStatusDecisionMapper().apply(STEP_UP, empty, new LinkedHashMap<>());

    assertEquals("StepUp method=\"MFA\"", twoArg.headers.get(RestHeaders.WWW_AUTHENTICATE));
    assertEquals("StepUp method=\"MFA\"", empty.headers.get(RestHeaders.WWW_AUTHENTICATE));
  }

  @Test
  @DisplayName("an unsafe hint is left out: CR/LF, quote, backslash, a non-token name, a second method")
  void unsafeHintsDropped() {
    RecordingResponse response = new RecordingResponse();

    new HttpStatusDecisionMapper().apply(STEP_UP, response, hints(
        "acr_values", "phr\r\nSet-Cookie: x=y",
        "max_age", "0\"",
        "prompt", "lo\\gin",
        "bad name", "x",
        "method", "NONE",
        "METHOD", "NONE",
        "ok", "kept"));

    assertEquals("StepUp method=\"MFA\", ok=\"kept\"",
        response.headers.get(RestHeaders.WWW_AUTHENTICATE));
  }

  @Test
  @DisplayName("hints of a decision other than StepUpRequired are ignored")
  void otherDecisions() {
    RecordingResponse response = new RecordingResponse();

    boolean proceed = new HttpStatusDecisionMapper().apply(AuthorizationDecision.granted(),
        response, hints("acr_values", "phr"));

    assertEquals(true, proceed);
    assertFalse(response.headers.containsKey(RestHeaders.WWW_AUTHENTICATE));
  }

  @Test
  @DisplayName("a mapper written before 00.86.00 ignores the hints through the default method")
  void legacyMapperIgnoresHints() {
    RecordingResponse response = new RecordingResponse();
    RestDecisionMapping legacy = (decision, out) -> {
      out.status(499);
      return false;
    };

    legacy.apply(STEP_UP, response, hints("acr_values", "phr"));

    assertEquals(499, response.status);
    assertFalse(response.headers.containsKey(RestHeaders.WWW_AUTHENTICATE));
  }

  private static SequencedMap<String, String> hints(String... pairs) {
    SequencedMap<String, String> hints = new LinkedHashMap<>();
    for (int i = 0; i < pairs.length; i += 2) {
      hints.put(pairs[i], pairs[i + 1]);
    }
    return hints;
  }

  private static final class RecordingResponse implements RestResponse {
    int status = 200;
    final Map<String, String> headers = new LinkedHashMap<>();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      // not inspected
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }
}
