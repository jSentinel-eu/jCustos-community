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
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;

import static eu.jsentinel.jcustos.rest.TotpRestFixture.assertProblem;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.codeBody;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.json;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.wrongCode;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC080 (CWE-613): the session end after a failed TOTP step-up anchors its {@code REVOKED} record
 * at the instant of the handler's clock ({@link TotpRestHandler.Builder#clock}), the time line of
 * the session store and policy. Until 00.86.00 the handler read the system clock, so a store
 * that measured its retention on another clock removed or kept the mark at the wrong time.
 * Real loopback HTTP, real services, the movable clock of {@link TotpRestFixture}.
 */
@DisplayName("SC080 - the TOTP session end anchors the REVOKED mark at the handler's clock")
class TotpRestStepUpRetentionHttpTest {

  private static final int ATTEMPTS = 5;

  @Test
  @DisplayName("with clock(...) the REVOKED record carries the instant of that clock")
  void configuredClock_anchorsTheRevocation() throws IOException {
    try (TotpRestFixture fixture = new TotpRestFixture((f, builder) -> builder.clock(f.clock))) {
      TotpRestFixture.App app = fixture.enrol("alice");
      String token = fixture.session("alice");
      fixture.clock.advance(Duration.ofDays(2));
      Instant revokedAt = fixture.clock.instant();

      lockOut(fixture, app, token);

      SessionRecord revoked = fixture.sessionStore.findById(SessionId.of(token)).orElseThrow();
      assertEquals(SessionStatus.REVOKED, revoked.status());
      assertEquals(revokedAt, revoked.lastActivityAt(),
          "until 00.86.00 the system clock, two days off the store's time line");
    }
  }

  @Test
  @DisplayName("without clock(...) the system UTC clock anchors the revocation, never the login")
  void defaultClock_isTheSystemClock() throws IOException {
    try (TotpRestFixture fixture = new TotpRestFixture()) {
      TotpRestFixture.App app = fixture.enrol("alice");
      String token = fixture.session("alice");
      Instant login = fixture.sessionStore.findById(SessionId.of(token)).orElseThrow()
          .lastActivityAt();
      Instant before = Instant.now();

      lockOut(fixture, app, token);

      Instant anchor = fixture.sessionStore.findById(SessionId.of(token)).orElseThrow()
          .lastActivityAt();
      // revokedAt never moves the anchor backwards: the later of the login and the system clock
      Instant after = Instant.now();
      assertFalse(anchor.isBefore(later(login, before)), anchor.toString());
      assertFalse(anchor.isAfter(later(login, after)), anchor.toString());
    }
  }

  @Test
  @DisplayName("clock(null) is refused when the handler is configured")
  void nullClock_isRefused() {
    TotpRestHandler.Builder builder = TotpRestHandler.builder();
    assertTrue(assertThrows(NullPointerException.class,
        () -> builder.clock(null)).getMessage().contains("clock"));
  }

  private static Instant later(Instant first, Instant second) {
    return first.isAfter(second) ? first : second;
  }

  private static void lockOut(TotpRestFixture fixture, TotpRestFixture.App app, String token) {
    HttpResponse<String> last = null;
    for (int i = 0; i < ATTEMPTS; i++) {
      last = fixture.post(TotpRestHandler.PATH_STEP_UP, codeBody(wrongCode(app)), token);
      if (last.statusCode() != HttpStatus.UNAUTHORIZED.code()
          || TotpRestHandler.CODE_SESSION_ENDED.equals(json(last).get("code"))) {
        break;
      }
    }
    assertProblem(last, HttpStatus.UNAUTHORIZED, TotpRestHandler.CODE_SESSION_ENDED);
  }
}
