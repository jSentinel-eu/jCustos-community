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
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministrationError;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.Map;

import static eu.jsentinel.jcustos.rest.TotpRestFixture.ADMIN;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.assertProblem;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.challenge;
import static eu.jsentinel.jcustos.rest.TotpRestFixture.json;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Loopback tests of the TOTP administration over REST (00.86.00, T5; TOTP concept A.5): the
 * permission {@code admin:second-factors} through the application's authorisation filter, the
 * status of an account, the reset with the four-eyes rule, the administrator's fresh second
 * factor and the mandatory reason.
 */
@DisplayName("T5 - TOTP administration over REST")
class TotpRestAdministrationHttpTest {

  private static final String RESET = TotpRestHandler.DEFAULT_ADMINISTRATION_PATH
      + TotpRestHandler.PATH_ADMIN_RESET;
  private static final String REASON = "{\"reason\":\"phone lost, ticket 4711\"}";

  private TotpRestFixture fixture;

  @BeforeEach
  void start() throws IOException {
    fixture = new TotpRestFixture();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  /** A session of the administrator with a fresh second factor. */
  private String adminSession() {
    String token = fixture.session(ADMIN);
    fixture.freshTotpProof(token, ADMIN);
    return token;
  }

  @Test
  @DisplayName("status and reset: the account's TOTP is shown, then reset and audited")
  void reset_removesCredential() {
    fixture.enrol("alice");
    String admin = adminSession();

    HttpResponse<String> shown = fixture.request("GET",
        TotpRestHandler.DEFAULT_ADMINISTRATION_PATH + "?user=alice", null, admin);
    assertEquals(HttpStatus.OK.code(), shown.statusCode(), shown.body());
    assertEquals("alice", json(shown).get("subjectId"));
    assertEquals(Boolean.TRUE, json(shown).get("enrolled"));

    HttpResponse<String> reset = fixture.request("POST", RESET + "?user=alice", REASON, admin);

    assertEquals(HttpStatus.OK.code(), reset.statusCode(), reset.body());
    Map<String, Object> outcome = json(reset);
    assertEquals("alice", outcome.get("subjectId"));
    assertEquals(Boolean.TRUE, outcome.get("credentialRemoved"));
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of("alice")).isEmpty());
    TotpReset event = fixture.audit.single(TotpReset.class);
    assertEquals(ADMIN, event.actor());
    assertEquals(Boolean.FALSE, json(fixture.request("GET",
        TotpRestHandler.DEFAULT_ADMINISTRATION_PATH + "?user=alice", null, admin))
        .get("enrolled"));
  }

  @Test
  @DisplayName("without the permission the filter answers 403 and nothing is reset")
  void reset_withoutPermission() {
    fixture.enrol("alice");
    String bob = fixture.session("bob");
    fixture.freshTotpProof(bob, "bob");

    HttpResponse<String> refused = fixture.request("POST", RESET + "?user=alice", REASON, bob);

    assertEquals(HttpStatus.FORBIDDEN.code(), refused.statusCode(), refused.body());
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of("alice")).isPresent());
    assertEquals(HttpStatus.FORBIDDEN.code(), fixture.request("GET",
        TotpRestHandler.DEFAULT_ADMINISTRATION_PATH + "?user=alice", null, bob).statusCode());
  }

  @Test
  @DisplayName("the own TOTP is refused (four-eyes rule): 403")
  void reset_selfRefused() {
    fixture.enrol(ADMIN);
    assertProblem(fixture.request("POST", RESET + "?user=" + ADMIN, REASON, adminSession()),
        HttpStatus.FORBIDDEN, TotpAdministrationError.SELF_RESET_REFUSED);
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of(ADMIN)).isPresent());
  }

  @Test
  @DisplayName("without a fresh second factor of the administrator: 401 with StepUp MFA")
  void reset_freshProofRequired() {
    fixture.enrol("alice");
    HttpResponse<String> refused = fixture.request("POST", RESET + "?user=alice", REASON,
        fixture.session(ADMIN));

    assertProblem(refused, HttpStatus.UNAUTHORIZED, TotpAdministrationError.FRESH_PROOF_REQUIRED);
    assertEquals("StepUp method=\"MFA\"", challenge(refused));
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of("alice")).isPresent());
  }

  @Test
  @DisplayName("an account without TOTP is 404; missing reason or user is 400")
  void reset_badRequests() {
    String admin = adminSession();
    assertProblem(fixture.request("POST", RESET + "?user=bob", REASON, admin),
        HttpStatus.NOT_FOUND, TotpAdministrationError.NOT_ENROLLED);
    assertProblem(fixture.request("POST", RESET + "?user=alice", "{}", admin),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.request("POST", RESET + "?user=alice",
            "{\"reason\":\"" + "x".repeat(TotpRestHandler.MAX_REASON_LENGTH + 1) + "\"}", admin),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.request("POST", RESET, REASON, admin),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.request("POST", RESET + "?user=alice&user=bob", REASON, admin),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.request("GET", TotpRestHandler.DEFAULT_ADMINISTRATION_PATH, null, admin),
        HttpStatus.BAD_REQUEST, TotpRestHandler.CODE_INVALID_REQUEST);
  }

  @Test
  @DisplayName("SC009: a revocation that fails after the removal answers 503, not 200")
  void reset_failedRevocationIsUnavailable() throws IOException {
    fixture.close();
    JCustosVersionStore down = new JCustosVersionStore() {
      @Override
      public JCustosVersion current(JCustosVersionKey key) {
        return JCustosVersion.INITIAL;
      }

      @Override
      public JCustosVersion increment(JCustosVersionKey key) {
        throw new IllegalStateException("store down");
      }

      @Override
      public void reset(JCustosVersionKey key) {
        throw new IllegalStateException("store down");
      }
    };
    fixture = new TotpRestFixture((fx, builder) -> builder.administration(
        fx.administration.withChangeListener(RevokingCredentialChangeListener.builder()
            .versionStore(down).failClosed().build()),
        new RestAuthorizationFilter(fx.sessions)));
    fixture.enrol("alice");

    assertProblem(fixture.request("POST", RESET + "?user=alice", REASON, adminSession()),
        HttpStatus.SERVICE_UNAVAILABLE, TotpAdministrationError.UNAVAILABLE);
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of("alice")).isEmpty(),
        "the credential stays removed; repeating the reset completes the revocation");
  }

  @Test
  @DisplayName("SC009: without a change listener every reset answers 503 and nothing changes")
  void reset_withoutListenerIsUnavailable() throws IOException {
    fixture.close();
    fixture = new TotpRestFixture((fx, builder) -> builder.administration(
        new TotpAdministration(fx.credentials, fx.enrolments, fx.stepUp)
            .withClock(fx.clock).withAudit(fx.audit),
        new RestAuthorizationFilter(fx.sessions)));
    fixture.enrol("alice");

    assertProblem(fixture.request("POST", RESET + "?user=alice", REASON, adminSession()),
        HttpStatus.SERVICE_UNAVAILABLE, TotpAdministrationError.UNAVAILABLE);
    assertTrue(fixture.credentials.find(TenantId.DEFAULT, SubjectId.of("alice")).isPresent());
    assertTrue(fixture.audit.all(TotpReset.class).isEmpty());
  }

  @Test
  @DisplayName("SC009: a reset ends the attacker's refresh token, version and step-up")
  void reset_endsTheAttackersAccess() {
    fixture.enrol("alice");
    String attacker = fixture.session("alice");
    fixture.freshTotpProof(attacker, "alice");
    TokenService.TokenPair pair = fixture.tokens.issue(SubjectId.of("alice"));

    HttpResponse<String> reset = fixture.request("POST", RESET + "?user=alice", REASON,
        adminSession());

    assertEquals(HttpStatus.OK.code(), reset.statusCode(), reset.body());
    assertTrue(fixture.tokens.rotate(pair.refreshToken()).isEmpty(), "the refresh token is dead");
    assertEquals(new JCustosVersion(1), fixture.versions.current(
        new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice"))));
    assertTrue(fixture.assuranceOf(SessionId.of(attacker)).isEmpty(),
        "a step-up of the attacker's session needs a new proof");
  }
}
