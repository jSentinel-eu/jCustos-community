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
import eu.jsentinel.jcustos.audit.RecoveryCodeUsed;
import eu.jsentinel.jcustos.audit.RecoveryCodesGenerated;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.RestSecondFactorTokens;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.AUDITOR;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.pairOf;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_RECOVERY_CODES_REMAINING;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_RECOVERY_CODES_RUNNING_LOW;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_RECOVERY;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_RECOVERY_CODES;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10b acceptance, recovery codes over REST (Architecture-WebAuthn 3.2, 4.4, 5.7, 7.2): a new
 * generation needs a fresh second factor and is answered once; an account with a hardware
 * requirement holds none; a code replaces the key after the password, on its own counter, and a
 * refused code counts against the interim token. Real HTTP on the loopback interface, real
 * services and stores, emulated authenticators. No mocks.
 */
@DisplayName("S10b - recovery codes over loopback HTTP")
class WebAuthnRestRecoveryHttpTest {

  private RestFixture fixture;
  private EmulatedBrowser key;

  @BeforeEach
  void start() throws Exception {
    fixture = RestFixture.withManagement();
    key = newKey();
    fixture.register("alice", key);
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  /** A new generation for alice through the endpoints, after a step-up. */
  @SuppressWarnings("unchecked")
  private List<String> generate() {
    String token = fixture.session("alice");
    fixture.stepUp(token, key);
    HttpResponse<String> issued = fixture.post(PATH_RECOVERY_CODES, "{}", token);
    assertEquals(HttpStatus.CREATED.code(), issued.statusCode(), issued.body());
    return (List<String>) json(issued).get("codes");
  }

  private static String recovery(String interimToken, String code) {
    return "{\"interimToken\":\"" + interimToken + "\",\"recoveryCode\":\"" + code + "\"}";
  }

  @Test
  @DisplayName("a new generation without a fresh second factor is 401 StepUp MFA and issues nothing")
  void regenerate_needsAFreshSecondFactor() {
    String token = fixture.session("alice");

    HttpResponse<String> refused = fixture.post(PATH_RECOVERY_CODES, "{}", token);

    assertProblem(refused, HttpStatus.UNAUTHORIZED, RecoveryCodeError.FRESH_PROOF_REQUIRED);
    assertEquals("StepUp method=\"MFA\"",
        refused.headers().firstValue("WWW-Authenticate").orElseThrow());
    assertEquals(0, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("alice")));
  }

  @Test
  @DisplayName("after the step-up: 201 with ten codes shown once, GET counts them, a new generation retires them")
  void regenerate_issuesAGenerationOnce() {
    String token = fixture.session("alice");
    fixture.stepUp(token, key);

    HttpResponse<String> issued = fixture.post(PATH_RECOVERY_CODES, "{}", token);

    assertEquals(HttpStatus.CREATED.code(), issued.statusCode(), issued.body());
    assertEquals("no-store", issued.headers().firstValue("Cache-Control").orElseThrow());
    @SuppressWarnings("unchecked")
    List<String> codes = (List<String>) json(issued).get("codes");
    assertEquals(10, codes.size());
    assertTrue(codes.getFirst().matches("[A-Z0-9]{4}(-[A-Z0-9]{4}){3}"), codes.getFirst());
    assertEquals(1L, json(issued).get("generation"));
    assertEquals(1, fixture.audit.all(RecoveryCodesGenerated.class).size());

    HttpResponse<String> counted = fixture.request("GET", PATH_RECOVERY_CODES, null, token);
    assertEquals(HttpStatus.OK.code(), counted.statusCode(), counted.body());
    assertEquals(10L, json(counted).get("remaining"));
    assertFalse(counted.body().contains(codes.getFirst()), "the codes are never shown again");

    HttpResponse<String> next = fixture.post(PATH_RECOVERY_CODES, "{}", token);
    assertEquals(HttpStatus.CREATED.code(), next.statusCode(), next.body());
    assertEquals(2L, json(next).get("generation"));
    String interimToken = fixture.interimFor("alice");
    assertProblem(fixture.post(PATH_RECOVERY, recovery(interimToken, codes.getFirst()), null),
        HttpStatus.UNAUTHORIZED, RecoveryCodeError.REJECTED);
  }

  @Test
  @DisplayName("SC109, SC183: the fourth generation within the hour is 429 throttled with Retry-After (a delay refuses) and leaves the open codes open")
  void regenerate_isThrottledPerAccount() throws Exception {
    fixture.close();
    fixture = RestFixture.configured((configured, builder) -> builder.recoveryCodes(
        configured.recoveryCodes.withAbuseDetection(new InMemoryAbuseDetectionService(
            AbuseLimitsPolicy.defaults(), configured.audit))));
    key = newKey();
    fixture.register("alice", key);
    String token = fixture.session("alice");
    fixture.stepUp(token, key);
    for (int generation = 1; generation <= 3; generation++) {
      HttpResponse<String> issued = fixture.post(PATH_RECOVERY_CODES, "{}", token);
      assertEquals(HttpStatus.CREATED.code(), issued.statusCode(), issued.body());
    }

    HttpResponse<String> throttled = fixture.post(PATH_RECOVERY_CODES, "{}", token);

    assertProblem(throttled, HttpStatus.TOO_MANY_REQUESTS, RecoveryCodeError.THROTTLED);
    assertTrue(Long.parseLong(throttled.headers().firstValue("Retry-After").orElseThrow()) >= 1,
        throttled.headers().map().toString());
    assertEquals(10, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("alice")),
        "the codes of the third generation stay open");
    assertEquals(3, fixture.audit.all(RecoveryCodesGenerated.class).size());
  }

  @Test
  @DisplayName("an account with a hardware requirement holds no recovery codes: 403")
  void regenerate_isRefusedForAHardwareRequirement() {
    fixture.grant("dora", AUDITOR);
    String token = fixture.session("dora");

    assertProblem(fixture.post(PATH_RECOVERY_CODES, "{}", token), HttpStatus.FORBIDDEN,
        RecoveryCodeError.NOT_ALLOWED);
    assertEquals(0, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("dora")));
  }

  @Test
  @DisplayName("SC016: a reset between password and recovery code retires the interim token; the code stays unused")
  void recovery_afterReset_isRefusedWithPendingSignIns() {
    List<String> codes = generate();
    int opened = fixture.appSessions.opened.size();
    String interimToken = fixture.interimFor("alice");
    WebAuthnRestSignInHttpTest.awaitClockAfter(
        fixture.interim.peek(interimToken).getOrThrow().passwordVerifiedAt());

    RevokingCredentialChangeListener.builder().versionStore(new InMemoryJCustosVersionStore())
        .refreshTokens(fixture.tokens).pendingSignIns(fixture.interim).failClosed().build()
        .credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET, Instant.now());
    HttpResponse<String> refused = fixture.post(PATH_RECOVERY,
        recovery(interimToken, codes.get(3)), null);

    assertProblem(refused, HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
    assertFalse(refused.body().contains("accessToken"), refused.body());
    assertEquals(opened, fixture.appSessions.opened.size(), "the sign-in hook must not run");
    assertEquals(10, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("alice")),
        "the code is not consumed for a retired sign-in");
  }

  @Test
  @DisplayName("SC016: with the refresh-token step alone the pair after a reset is refused")
  void recovery_afterReset_isRefusedByTheMark() {
    List<String> codes = generate();
    int opened = fixture.appSessions.opened.size();
    String interimToken = fixture.interimFor("alice");
    WebAuthnRestSignInHttpTest.awaitClockAfter(
        fixture.interim.peek(interimToken).getOrThrow().passwordVerifiedAt());

    RevokingCredentialChangeListener.builder().versionStore(new InMemoryJCustosVersionStore())
        .refreshTokens(fixture.tokens).failClosed().build()
        .credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET, Instant.now());
    HttpResponse<String> refused = fixture.post(PATH_RECOVERY,
        recovery(interimToken, codes.get(3)), null);

    assertProblem(refused, HttpStatus.UNAUTHORIZED, CeremonyError.ASSERTION_REJECTED);
    assertFalse(refused.body().contains("accessToken"), refused.body());
    assertEquals(opened, fixture.appSessions.opened.size(), "the sign-in hook must not run");
  }

  @Test
  @DisplayName("password then recovery code: the token pair, both proofs recorded, the count of codes left")
  void recovery_signsInAfterThePassword() {
    List<String> codes = generate();
    String interimToken = fixture.interimFor("alice");

    HttpResponse<String> signedIn = fixture.post(PATH_RECOVERY,
        recovery(interimToken, codes.get(3)), null);

    RestFixture.TokenPairAnswer pair = pairOf(signedIn);
    assertEquals("alice", pair.subjectId());
    assertEquals(9L, json(signedIn).get(FIELD_RECOVERY_CODES_REMAINING));
    assertEquals(Boolean.FALSE, json(signedIn).get(FIELD_RECOVERY_CODES_RUNNING_LOW));
    assertEquals(List.of(ProofMethod.PASSWORD, ProofMethod.RECOVERY_CODE),
        fixture.appSessions.opened.getLast().methods());
    assertTrue(fixture.assurances.find(fixture.sessionKeyOf(pair.accessToken())).orElseThrow()
        .proof(ProofMethod.RECOVERY_CODE).isPresent());
    assertEquals(9, fixture.audit.single(RecoveryCodeUsed.class).remaining());

    // the interim token and the code are used up
    assertProblem(fixture.post(PATH_RECOVERY, recovery(interimToken, codes.get(4)), null),
        HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
    assertProblem(fixture.post(PATH_RECOVERY, recovery(fixture.interimFor("alice"),
        codes.get(3)), null), HttpStatus.UNAUTHORIZED, RecoveryCodeError.REJECTED);
  }

  @Test
  @DisplayName("a wrong code is 401 StepUp MFA, counts against the interim token and is audited")
  void recovery_wrongCode_isCountedAndAudited() {
    List<String> codes = generate();
    String interimToken = fixture.interimFor("alice");

    HttpResponse<String> refused = fixture.post(PATH_RECOVERY,
        recovery(interimToken, "AAAA-BBBB-CCCC-DDDD"), null);

    assertProblem(refused, HttpStatus.UNAUTHORIZED, RecoveryCodeError.REJECTED);
    assertEquals("StepUp method=\"MFA\"",
        refused.headers().firstValue("WWW-Authenticate").orElseThrow());
    SecondFactorFailedAfterPassword failed =
        fixture.audit.single(SecondFactorFailedAfterPassword.class);
    assertEquals("alice", failed.subjectId());
    assertEquals(ProofMethod.RECOVERY_CODE, failed.factor());
    assertEquals(10, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("alice")));

    // the same interim token still admits the right code
    HttpResponse<String> signedIn = fixture.post(PATH_RECOVERY,
        recovery(interimToken, codes.getFirst()), null);
    assertEquals(HttpStatus.OK.code(), signedIn.statusCode(), signedIn.body());
  }

  @Test
  @DisplayName("after the failure budget of the interim token, the token is used up")
  void recovery_usesUpTheInterimToken() {
    List<String> codes = generate();
    String interimToken = fixture.interimFor("alice");
    for (int attempt = 0; attempt < RestSecondFactorTokens.MAX_FAILURES; attempt++) {
      HttpResponse<String> refused = fixture.post(PATH_RECOVERY,
          recovery(interimToken, "AAAA-BBBB-CCCC-DDD" + attempt), null);
      assertNotEquals(HttpStatus.OK.code(), refused.statusCode(), refused.body());
    }

    assertProblem(fixture.post(PATH_RECOVERY, recovery(interimToken, codes.getFirst()), null),
        HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
  }

  @Test
  @DisplayName("malformed requests are 400; an unknown interim token is refused like an expired one")
  void recovery_malformed() {
    assertProblem(fixture.post(PATH_RECOVERY, "{\"recoveryCode\":\"AAAA\"}", null),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(PATH_RECOVERY, "{\"interimToken\":\"x\"}", null),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(PATH_RECOVERY,
        "{\"interimToken\":\"x\",\"recoveryCode\":\"" + "A".repeat(65) + "\"}", null),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(PATH_RECOVERY, recovery("no-such-token", "AAAA-BBBB-CCCC-DDDD"),
        null), HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
  }

  @Test
  @DisplayName("without recovery codes configured, the sign-in with a code does not exist")
  void notConfigured_isNotFound() throws Exception {
    try (RestFixture plain = new RestFixture()) {
      assertProblem(plain.post(PATH_RECOVERY, recovery(plain.interimFor("alice"),
          "AAAA-BBBB-CCCC-DDDD"), null), HttpStatus.NOT_FOUND, WebAuthnRestHandler.CODE_NOT_FOUND);
    }
  }

  @Test
  @DisplayName("GET of the remaining codes needs a session; a fresh account has none")
  void status_ofAFreshAccount() {
    assertEquals(HttpStatus.UNAUTHORIZED.code(),
        fixture.request("GET", PATH_RECOVERY_CODES, null, null).statusCode());
    HttpResponse<String> counted = fixture.request("GET", PATH_RECOVERY_CODES, null,
        fixture.session("bob"));
    assertEquals(HttpStatus.OK.code(), counted.statusCode(), counted.body());
    assertEquals(Map.of("remaining", 0L), json(counted));
  }
}
