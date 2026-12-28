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
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.answer;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ceremonyId;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.publicKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.sessionKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_STEP_UP;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_STEP_UP_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SC080 (CWE-613): the session end of the WebAuthn step-up - at the lockout and for a foreign
 * assurance - anchors its {@code REVOKED} record at the instant of the handler's clock
 * ({@link WebAuthnRestHandler.Builder#clock}), the time line of the session store and policy.
 * Until 00.86.00 the handler read the system clock. Real loopback HTTP, real services,
 * emulated authenticator; the handler clock is fixed two days ahead of the system clock.
 */
@DisplayName("SC080 - the WebAuthn session end anchors the REVOKED mark at the handler's clock")
class WebAuthnRestStepUpRetentionHttpTest {

  private static final int LOCKOUT_ATTEMPTS = 5;

  private final Instant handlerNow = Instant.now().plus(Duration.ofDays(2));
  private final Clock handlerClock = Clock.fixed(handlerNow, ZoneOffset.UTC);

  @Test
  @DisplayName("a foreign assurance ends the session; the REVOKED record carries the handler clock")
  void foreignAssurance_isAnchoredAtTheHandlerClock() throws Exception {
    try (RestFixture fixture = new RestFixture(builder -> builder.clock(handlerClock))) {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String token = fixture.session("alice");
      fixture.assurances.remove(sessionKey(token));
      fixture.assurances.recordProof(sessionKey(token), TenantId.DEFAULT, SubjectId.of("mallory"),
          AuthenticationProof.password(Instant.now()), Instant.now());
      saveActive(fixture, token);

      HttpResponse<String> ended = stepUp(fixture, key, token, false);

      assertProblem(ended, HttpStatus.UNAUTHORIZED, WebAuthnRestHandler.CODE_SESSION_ENDED);
      assertAnchoredAtTheHandlerClock(fixture, token);
    }
  }

  @Test
  @DisplayName("the lockout ends the session; the REVOKED record carries the handler clock")
  void lockout_isAnchoredAtTheHandlerClock() throws Exception {
    try (RestFixture fixture = new RestFixture(builder -> builder.clock(handlerClock))) {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String token = fixture.session("alice");
      saveActive(fixture, token);

      HttpResponse<String> last = null;
      for (int i = 0; i < LOCKOUT_ATTEMPTS; i++) {
        last = stepUp(fixture, key, token, true);
      }

      assertProblem(last, HttpStatus.UNAUTHORIZED, WebAuthnRestHandler.CODE_SESSION_ENDED);
      assertAnchoredAtTheHandlerClock(fixture, token);
    }
  }

  @Test
  @DisplayName("clock(null) is refused when the handler is configured")
  void nullClock_isRefused() throws Exception {
    try (RestFixture fixture = new RestFixture()) {
      WebAuthnRestHandler.Builder builder = WebAuthnRestHandler.builder(fixture.service,
          RestFixture.ORIGIN);
      assertThrows(NullPointerException.class, () -> builder.clock(null));
    }
  }

  private static void saveActive(RestFixture fixture, String token) {
    Instant now = Instant.now();
    fixture.sessionStore.save(new SessionRecord(SessionId.of(token), SubjectId.of("alice"),
        TenantId.DEFAULT, now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));
  }

  private void assertAnchoredAtTheHandlerClock(RestFixture fixture, String token) {
    SessionRecord revoked = fixture.sessionStore.findById(SessionId.of(token)).orElseThrow();
    assertEquals(SessionStatus.REVOKED, revoked.status());
    assertEquals(handlerNow, revoked.lastActivityAt(),
        "until 00.86.00 the system clock, two days off the handler's time line");
  }

  private static HttpResponse<String> stepUp(RestFixture fixture, EmulatedBrowser key,
                                             String token, boolean brokenSignature) {
    HttpResponse<String> options = fixture.post(PATH_STEP_UP_OPTIONS, "{}", token);
    String credential = brokenSignature
        ? key.getWithBrokenSignature(publicKey(options))
        : key.get(publicKey(options));
    return fixture.post(PATH_STEP_UP, answer(ceremonyId(options), credential), token);
  }
}
