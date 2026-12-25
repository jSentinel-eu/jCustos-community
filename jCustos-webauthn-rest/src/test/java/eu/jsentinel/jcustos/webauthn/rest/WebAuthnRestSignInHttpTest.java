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
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.BodyRestRequest;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSecondFactorTokens;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.util.json.BoundedJson;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.answer;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ceremonyId;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.pairOf;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.publicKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.withInterim;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION_OPTIONS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_REGISTRATION_OPTIONS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_STEP_UP;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_STEP_UP_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10a acceptance, sign-in over REST (Architecture-WebAuthn 5.2, 5.3, 6.7, 7.2): the key as
 * second factor behind the interim token of the password login, and the passwordless sign-in;
 * the token pair of {@code TokenService}, the application's session of the pair (sign-in hook),
 * the proofs in the session's assurance and across a refresh, the uniform refusal, the throttle
 * and the interim token's limits. Real HTTP, real services, emulated authenticator. No mocks;
 * failing stores are JDK proxies.
 */
@DisplayName("S10a - sign-in endpoints and interim token over loopback HTTP")
class WebAuthnRestSignInHttpTest {

  private static final String MFA_CHALLENGE = "StepUp method=\"MFA\"";
  private static final String LOGIN_PATH = "/login";
  private static final Map<String, String> PASSWORDS = Map.of("alice", "correct horse battery");

  private RestFixture fixture;

  @BeforeEach
  void start() throws Exception {
    fixture = new RestFixture();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  private HttpResponse<String> optionsWith(String interimToken) {
    return fixture.post(PATH_AUTHENTICATION_OPTIONS,
        "{\"interimToken\":\"" + interimToken + "\"}", null);
  }

  /** Waits until the system clock, which both the interim tokens and the token service read, has moved on. */
  static void awaitClockAfter(Instant instant) {
    while (!Instant.now().isAfter(instant)) {
      Thread.onSpinWait();
    }
  }

  /**
   * SC016 (CWE-613, CWE-367): a password change or reset between the password step and the key
   * ends the pending sign-in - with {@code pendingSignIns(interim)} through the retired interim
   * token, with the refresh-token step alone through the pair issued for the instant of the
   * password step.
   */
  @Nested
  @DisplayName("SC016 - credential change between the two steps")
  class CredentialChangeBetweenSteps {

    private RevokingCredentialChangeListener listener(boolean retirePending) {
      RevokingCredentialChangeListener.Builder builder = RevokingCredentialChangeListener.builder()
          .versionStore(new InMemoryJCustosVersionStore()).refreshTokens(fixture.tokens);
      if (retirePending) {
        builder.pendingSignIns(fixture.interim);
      }
      return builder.failClosed().build();
    }

    private HttpResponse<String> finishWithKey(EmulatedBrowser key, String interim,
                                               HttpResponse<String> options) {
      return fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(options), key.get(publicKey(options))), interim), null);
    }

    @Test
    @DisplayName("with pendingSignIns a reset retires the interim token: 401 interim-token-rejected, no pair")
    void resetRetiresTheInterimToken() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      HttpResponse<String> options = optionsWith(interim);
      awaitClockAfter(fixture.interim.peek(interim).getOrThrow().passwordVerifiedAt());

      listener(true).credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET,
          Instant.now());
      HttpResponse<String> refused = finishWithKey(key, interim, options);

      assertProblem(refused, HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
      assertFalse(refused.body().contains("accessToken"), refused.body());
      assertTrue(fixture.appSessions.opened.isEmpty(), "the sign-in hook must not run");
    }

    @Test
    @DisplayName("with the refresh-token step alone the pair is refused for the password step's instant")
    void refreshTokenStepAlone_refusesThePair() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      HttpResponse<String> options = optionsWith(interim);
      awaitClockAfter(fixture.interim.peek(interim).getOrThrow().passwordVerifiedAt());

      listener(false).credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_CHANGED,
          Instant.now());
      HttpResponse<String> refused = finishWithKey(key, interim, options);

      assertProblem(refused, HttpStatus.UNAUTHORIZED, CeremonyError.ASSERTION_REJECTED);
      assertFalse(refused.body().contains("accessToken"), refused.body());
      assertTrue(fixture.appSessions.opened.isEmpty(), "the sign-in hook must not run");
    }

    @Test
    @DisplayName("control without a change: 200, the hook sees the instant of the password step")
    void withoutChange_signsIn() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      Instant passwordVerifiedAt = fixture.interim.peek(interim).getOrThrow().passwordVerifiedAt();
      HttpResponse<String> options = optionsWith(interim);

      HttpResponse<String> signedIn = finishWithKey(key, interim, options);

      assertEquals(HttpStatus.OK.code(), signedIn.statusCode(), signedIn.body());
      assertEquals(passwordVerifiedAt, fixture.appSessions.opened.getFirst().authenticatedAt());
    }
  }

  @Nested
  @DisplayName("key as second factor")
  class SecondFactor {

    @Test
    @DisplayName("password, interim token, key: token pair, proofs PASSWORD and SECURITY_KEY in the session")
    void signsIn() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      Instant beforePassword = Instant.now();
      String interim = fixture.interimFor("alice");

      HttpResponse<String> options = optionsWith(interim);
      assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
      @SuppressWarnings("unchecked")
      Map<String, Object> publicKey = (Map<String, Object>) json(options).get("publicKey");
      assertEquals(1, ((List<?>) publicKey.get("allowCredentials")).size(),
          "the account's key, offered after the first factor only (6.7)");

      HttpResponse<String> signedIn = fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(options), key.get(publicKey(options))), interim), null);

      assertEquals(HttpStatus.OK.code(), signedIn.statusCode(), signedIn.body());
      Map<String, Object> pair = json(signedIn);
      assertEquals("alice", pair.get("subjectId"));
      String accessToken = (String) pair.get("accessToken");
      assertTrue(fixture.tokens.rotate((String) pair.get("refreshToken")).isPresent(),
          "a real refresh token of the TokenService");

      AuthenticationAssurance assurance = fixture.assurances.find(fixture.sessionKeyOf(accessToken))
          .orElseThrow();
      assertTrue(assurance.belongsTo(TenantId.DEFAULT, SubjectId.of("alice")));
      assertFalse(assurance.proof(ProofMethod.PASSWORD).orElseThrow().at()
          .isBefore(beforePassword.minusSeconds(1)), "dated when the password was verified");
      assertTrue(assurance.proof(ProofMethod.SECURITY_KEY).isPresent());
      SessionId session = fixture.sessions.sessionIdOf(accessToken).orElseThrow();
      assertEquals(SessionRef.of(session.value()), fixture.sessionKeyOf(accessToken).value(),
          "stored under the reference of the hook's session id, never a token");
      WebAuthnRestHandler.SignIn signIn = fixture.appSessions.opened.getFirst();
      assertEquals(List.of(ProofMethod.PASSWORD, ProofMethod.SECURITY_KEY), signIn.methods());
      assertEquals(SubjectId.of("alice"), signIn.subject());
      assertFalse(signIn.toString().contains(accessToken), "the pair stays masked");
    }

    @Test
    @DisplayName("the interim token is used up by the sign-in: a second finish gets 401 interim-token-rejected")
    void interimToken_isSingleUse() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      HttpResponse<String> first = optionsWith(interim);
      HttpResponse<String> second = optionsWith(interim);
      assertEquals(HttpStatus.OK.code(), fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(first), key.get(publicKey(first))), interim), null)
          .statusCode());

      HttpResponse<String> again = fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(second), key.get(publicKey(second))), interim), null);
      assertProblem(again, HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
      assertEquals("Bearer", again.headers().firstValue("WWW-Authenticate").orElseThrow());
      assertProblem(optionsWith(interim), HttpStatus.UNAUTHORIZED,
          RestSecondFactorTokens.CODE_REJECTED);
    }

    @Test
    @DisplayName("an unknown, missing or ill-typed interim token is refused")
    void unknownInterimToken() {
      assertProblem(optionsWith("forged-token"), HttpStatus.UNAUTHORIZED,
          RestSecondFactorTokens.CODE_REJECTED);
      assertProblem(fixture.post(PATH_AUTHENTICATION,
              withInterim(answer("abc", "{}"), "forged-token"), null),
          HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED);
      assertProblem(fixture.post(PATH_AUTHENTICATION_OPTIONS, "{\"interimToken\":7}", null),
          HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    }

    @Test
    @DisplayName("a wrong signature: 401 assertion-rejected with StepUp MFA, audited, interim token still open")
    void wrongSignature_isRejectedUniformly() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      HttpResponse<String> options = optionsWith(interim);

      HttpResponse<String> refused = fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(options), key.getWithBrokenSignature(publicKey(options))),
              interim), null);

      assertProblem(refused, HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
      assertEquals(MFA_CHALLENGE, refused.headers().firstValue("WWW-Authenticate").orElseThrow());
      assertFalse(refused.body().contains("signature"), "the precise reason stays in the audit");
      SecondFactorFailedAfterPassword failed =
          fixture.audit.single(SecondFactorFailedAfterPassword.class);
      assertEquals("alice", failed.subjectId());
      assertEquals("webauthn/signature-invalid", failed.failureCode());
      assertEquals(SessionRef.of(interim), failed.sessionRef());

      HttpResponse<String> retry = optionsWith(interim);
      assertEquals(HttpStatus.OK.code(), fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(retry), key.get(publicKey(retry))), interim), null)
          .statusCode(), "the interim token survives a failure below the bound");
    }

    @Test
    @DisplayName("five failures use the interim token up, and the key path then answers 429 with Retry-After")
    void failures_endInLockout() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      for (int i = 0; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
        HttpResponse<String> options = optionsWith(interim);
        assertProblem(fixture.post(PATH_AUTHENTICATION, withInterim(answer(ceremonyId(options),
                key.getWithBrokenSignature(publicKey(options))), interim), null),
            HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
      }
      assertProblem(optionsWith(interim), HttpStatus.UNAUTHORIZED,
          RestSecondFactorTokens.CODE_REJECTED);

      String next = fixture.interimFor("alice");
      HttpResponse<String> options = optionsWith(next);
      HttpResponse<String> locked = fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(options), key.get(publicKey(options))), next), null);
      assertProblem(locked, HttpStatus.TOO_MANY_REQUESTS, "webauthn/throttled");
      assertTrue(Long.parseLong(locked.headers().firstValue("Retry-After").orElseThrow()) >= 1);

      // a throttle judged no key: it neither uses up the interim token nor is reported as a
      // failed second factor after a right password
      for (int i = 0; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
        HttpResponse<String> again = optionsWith(next);
        assertProblem(fixture.post(PATH_AUTHENTICATION,
                withInterim(answer(ceremonyId(again), key.get(publicKey(again))), next), null),
            HttpStatus.TOO_MANY_REQUESTS, "webauthn/throttled");
      }
      assertTrue(fixture.interim.peek(next).isSuccess(), "the interim token is still open");
      List<SecondFactorFailedAfterPassword> failed =
          fixture.audit.all(SecondFactorFailedAfterPassword.class);
      assertEquals(RestSecondFactorTokens.MAX_FAILURES, failed.size());
      assertTrue(failed.stream().noneMatch(event -> "webauthn/throttled".equals(event.failureCode())));
    }

    @Test
    @DisplayName("a ceremony bound to one interim token cannot be finished with another")
    void ceremony_isBoundToItsInterimToken() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String first = fixture.interimFor("alice");
      String second = fixture.interimFor("alice");
      HttpResponse<String> options = optionsWith(first);
      String credential = key.get(publicKey(options));

      assertProblem(fixture.post(PATH_AUTHENTICATION,
              withInterim(answer(ceremonyId(options), credential), second), null),
          HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
      assertEquals(HttpStatus.OK.code(), fixture.post(PATH_AUTHENTICATION,
              withInterim(answer(ceremonyId(options), credential), first), null).statusCode(),
          "the ceremony stays usable for its own interim token");
    }

    @Test
    @DisplayName("RF07: an account locked after the right password: 401 assertion-rejected, not audited, not counted")
    void lockedAccount_isNotAFailedFactor() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      HttpResponse<String> options = optionsWith(interim);
      fixture.lockedAccounts.add("alice");

      for (int i = 0; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
        HttpResponse<String> again = i == 0 ? options : optionsWith(interim);
        HttpResponse<String> refused = fixture.post(PATH_AUTHENTICATION,
            withInterim(answer(ceremonyId(again), key.get(publicKey(again))), interim), null);
        assertProblem(refused, HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
        assertEquals(MFA_CHALLENGE, refused.headers().firstValue("WWW-Authenticate")
            .orElseThrow());
      }

      assertTrue(fixture.audit.all(SecondFactorFailedAfterPassword.class).isEmpty(),
          "a locked account is no sign of a known password");
      assertTrue(fixture.interim.peek(interim).isSuccess(),
          "the refusals did not use up the interim token");
      fixture.lockedAccounts.remove("alice");
      assertFullFailureBudget(key, interim);
    }

    @Test
    @DisplayName("RF07: an already consumed ceremony sent again: 401 assertion-rejected, not audited, not counted")
    void consumedCeremony_isNotAFailedFactor() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String interim = fixture.interimFor("alice");
      HttpResponse<String> options = optionsWith(interim);
      String broken = withInterim(answer(ceremonyId(options),
          key.getWithBrokenSignature(publicKey(options))), interim);
      assertProblem(fixture.post(PATH_AUTHENTICATION, broken, null), HttpStatus.UNAUTHORIZED,
          "webauthn/assertion-rejected");
      assertEquals(1, fixture.audit.all(SecondFactorFailedAfterPassword.class).size(),
          "a signature that does not verify is a failed factor");

      // the client submits the consumed ceremony again, as many times as the token's budget
      for (int i = 0; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
        HttpResponse<String> resubmitted = fixture.post(PATH_AUTHENTICATION, broken, null);
        assertProblem(resubmitted, HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
        assertEquals(MFA_CHALLENGE, resubmitted.headers().firstValue("WWW-Authenticate")
            .orElseThrow());
      }

      List<SecondFactorFailedAfterPassword> failed =
          fixture.audit.all(SecondFactorFailedAfterPassword.class);
      assertEquals(1, failed.size(), "a double submit is not audited as a failed factor");
      assertEquals("webauthn/signature-invalid", failed.getFirst().failureCode());
      assertTrue(fixture.interim.peek(interim).isSuccess(),
          "the resubmissions did not use up the interim token");
      HttpResponse<String> retry = optionsWith(interim);
      assertEquals(HttpStatus.OK.code(), fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(retry), key.get(publicKey(retry))), interim), null)
          .statusCode(), "the second factor still signs in");
    }

    @Test
    @DisplayName("RF07: a ceremony of another interim token is not counted against the presented one")
    void foreignCeremony_isNotAFailedFactor() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      String first = fixture.interimFor("alice");
      String second = fixture.interimFor("alice");
      for (int i = 0; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
        HttpResponse<String> options = optionsWith(first);
        assertProblem(fixture.post(PATH_AUTHENTICATION,
                withInterim(answer(ceremonyId(options), key.get(publicKey(options))), second),
                null),
            HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
      }
      assertTrue(fixture.audit.all(SecondFactorFailedAfterPassword.class).isEmpty());
      assertTrue(fixture.interim.peek(second).isSuccess());
      assertFullFailureBudget(key, second);
    }

    /**
     * The token's whole budget is still there: {@code MAX_FAILURES - 1} wrong signatures leave
     * it open, each audited; the next one uses it up.
     */
    private void assertFullFailureBudget(EmulatedBrowser key, String interim) {
      int before = fixture.audit.all(SecondFactorFailedAfterPassword.class).size();
      for (int i = 1; i <= RestSecondFactorTokens.MAX_FAILURES; i++) {
        assertTrue(fixture.interim.peek(interim).isSuccess(),
            "open before failure " + i + " of the full budget");
        HttpResponse<String> options = optionsWith(interim);
        assertProblem(fixture.post(PATH_AUTHENTICATION, withInterim(answer(ceremonyId(options),
                key.getWithBrokenSignature(publicKey(options))), interim), null),
            HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
      }
      assertTrue(fixture.interim.peek(interim).isFailure(),
          "used up after the fifth counted failure");
      assertEquals(before + RestSecondFactorTokens.MAX_FAILURES,
          fixture.audit.all(SecondFactorFailedAfterPassword.class).size(),
          "every wrong signature is audited");
    }

    @Test
    @DisplayName("an account without a key gets the uniform refusal at the start")
    void accountWithoutKey() {
      assertProblem(optionsWith(fixture.interimFor("bob")), HttpStatus.UNAUTHORIZED,
          "webauthn/assertion-rejected");
    }

    @Test
    @DisplayName("an interim store that fails answers 503 unavailable")
    void failingInterimStore() throws Exception {
      fixture.close();
      @SuppressWarnings("unchecked")
      SingleUseTokenStore<BasicSingleUseToken> broken =
          (SingleUseTokenStore<BasicSingleUseToken>) Proxy.newProxyInstance(
              getClass().getClassLoader(), new Class<?>[]{SingleUseTokenStore.class},
              (proxy, method, args) -> {
                throw new IllegalStateException("store down");
              });
      fixture = new RestFixture(builder -> builder.secondFactor(
          RestSecondFactorTokens.builder().store(broken).build()));
      assertProblem(optionsWith("any-token"), HttpStatus.SERVICE_UNAVAILABLE,
          "webauthn/unavailable");
    }
  }

  @Nested
  @DisplayName("passwordless")
  class Passwordless {

    @Test
    @DisplayName("a passkey names the account: token pair, only the key proof in the session")
    void signsIn() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);

      HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
      assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
      @SuppressWarnings("unchecked")
      Map<String, Object> publicKey = (Map<String, Object>) json(options).get("publicKey");
      Object allowed = publicKey.get("allowCredentials");
      assertTrue(allowed == null || ((List<?>) allowed).isEmpty(), "no account is named");

      HttpResponse<String> signedIn = fixture.post(PATH_AUTHENTICATION,
          answer(ceremonyId(options), key.get(publicKey(options))), null);

      assertEquals(HttpStatus.OK.code(), signedIn.statusCode(), signedIn.body());
      Map<String, Object> pair = json(signedIn);
      assertEquals("alice", pair.get("subjectId"));
      AuthenticationAssurance assurance = fixture.assurances
          .find(fixture.sessionKeyOf((String) pair.get("accessToken"))).orElseThrow();
      assertTrue(assurance.proof(ProofMethod.SECURITY_KEY).isPresent());
      assertTrue(assurance.proof(ProofMethod.PASSWORD).isEmpty());
    }

    @Test
    @DisplayName("an empty body starts a passwordless sign-in as well")
    void emptyBody() {
      HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "", null);
      assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
    }

    @Test
    @DisplayName("a changed handle is refused uniformly; a handle without its transaction is 400")
    void handle_isBound() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
      String handle = ceremonyId(options);
      String credential = key.get(publicKey(options));
      String ceremony = handle.substring(0, handle.indexOf('.'));
      HttpResponse<String> other = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
      String otherTransaction = ceremonyId(other).substring(ceremonyId(other).indexOf('.'));

      assertProblem(fixture.post(PATH_AUTHENTICATION,
              answer(ceremony + otherTransaction, credential), null),
          HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
      assertProblem(fixture.post(PATH_AUTHENTICATION, answer(ceremony, credential), null),
          HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
      assertEquals(HttpStatus.OK.code(), fixture.post(PATH_AUTHENTICATION,
          answer(handle, credential), null).statusCode());
    }

    @Test
    @DisplayName("the token service's account gate: a refusal is the uniform 401, a gate that cannot decide 503")
    void tokenServiceGate() throws Exception {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      fixture.serve(WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN)
          .signIn(fixture.tokens.withSignInGate((tenant, subject) -> false))
          .onSignIn(fixture.appSessions).build());
      HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
      assertProblem(fixture.post(PATH_AUTHENTICATION,
              answer(ceremonyId(options), key.get(publicKey(options))), null),
          HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");

      fixture.serve(WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN)
          .signIn(fixture.tokens.withSignInGate((tenant, subject) -> {
            throw new IllegalStateException("account store down");
          })).onSignIn(fixture.appSessions).build());
      options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
      assertProblem(fixture.post(PATH_AUTHENTICATION,
              answer(ceremonyId(options), key.get(publicKey(options))), null),
          HttpStatus.SERVICE_UNAVAILABLE, "webauthn/unavailable");
    }

    @Test
    @DisplayName("a failing assurance store refuses the sign-in with 503 and takes the refresh token back")
    void failingAssuranceStore_failsClosed() throws Exception {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      AuthenticationAssuranceStore broken = (AuthenticationAssuranceStore) Proxy.newProxyInstance(
          getClass().getClassLoader(), new Class<?>[]{AuthenticationAssuranceStore.class},
          (proxy, method, args) -> {
            throw new IllegalStateException("store down");
          });
      List<RefreshTokenRecord> saved = new CopyOnWriteArrayList<>();
      TokenService tokens = recordingTokens(saved);
      fixture.serve(WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN)
          .signIn(tokens).onSignIn(fixture.appSessions).assurance(broken).build());

      HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
      HttpResponse<String> refused = fixture.post(PATH_AUTHENTICATION,
          answer(ceremonyId(options), key.get(publicKey(options))), null);

      assertProblem(refused, HttpStatus.SERVICE_UNAVAILABLE, "webauthn/unavailable");
      assertFalse(refused.body().contains("accessToken"));
      assertEquals(1, saved.size(), "one pair was issued");
      assertTrue(fixture.refreshTokens.findByHash(saved.getFirst().tokenHash()).orElseThrow()
          .revokedAt().isPresent(), "and its refresh token revoked");
      SessionId abandoned = fixture.appSessions.abandoned.getFirst();
      assertTrue(fixture.sessionStore.findById(abandoned).isEmpty(),
          "the hook was told, and discarded the session it had opened");
    }
  }

  /** The real refresh-token store behind a recording JDK proxy, so a test sees the issued record. */
  private TokenService recordingTokens(List<RefreshTokenRecord> saved) {
    RefreshTokenStore recording = (RefreshTokenStore) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[]{RefreshTokenStore.class},
        (proxy, method, args) -> {
          if (method.getName().startsWith("save") && args[0] instanceof RefreshTokenRecord r) {
            saved.add(r);
          }
          try {
            return method.invoke(fixture.refreshTokens, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
    return new TokenService(recording, new Sha256TokenHasher(), fixture.audit);
  }

  @Nested
  @DisplayName("the issued pair: the application's session, its use and its refresh")
  class IssuedPair {

    /** The application's password login: a right password answers the interim-token challenge. */
    private void login(RestRequest request, RestResponse response) {
      byte[] bytes = request instanceof BodyRestRequest withBody ? withBody.bodyBytes() : new byte[0];
      Map<String, Object> body = BoundedJson.parseObject(new String(bytes, StandardCharsets.UTF_8))
          .fold(object -> object, reason -> Map.of());
      String expected = body.get("user") instanceof String user ? PASSWORDS.get(user) : null;
      boolean right = expected != null && body.get("password") instanceof String given
          && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
          given.getBytes(StandardCharsets.UTF_8));
      if (!right) {
        response.status(HttpStatus.UNAUTHORIZED.code());
        response.body("{\"code\":\"authentication/rejected\"}");
        return;
      }
      fixture.interim.issue(SubjectId.of((String) body.get("user")),
              RestClientAddress.resolve(request).orElse(null))
          .fold(issued -> {
            fixture.interim.writeChallenge(response, issued, EnumSet.of(SignInPath.SECURITY_KEY));
            return null;
          }, unavailable -> {
            response.status(HttpStatus.SERVICE_UNAVAILABLE.code());
            return null;
          });
    }

    private void serveWithLogin() throws Exception {
      fixture.serve((request, response) -> {
        if (LOGIN_PATH.equals(request.path())) {
          login(request, response);
        } else {
          fixture.handler.handle(request, response);
        }
      });
    }

    private HttpResponse<String> passwordLogin(String user, String password) {
      return fixture.send("POST", LOGIN_PATH,
          "{\"user\":\"" + user + "\",\"password\":\"" + password + "\"}",
          Map.of("Origin", RestFixture.ORIGIN, "Content-Type", MediaType.APPLICATION_JSON.mime()));
    }

    private RestFixture.TokenPairAnswer passwordless(EmulatedBrowser key) {
      HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
      return pairOf(fixture.post(PATH_AUTHENTICATION,
          answer(ceremonyId(options), key.get(publicKey(options))), null));
    }

    @Test
    @DisplayName("password login over HTTP answers the interim challenge; the 2FA pair then opens /step-up")
    void twoFactorPair_reachesTheStepUp() throws Exception {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      serveWithLogin();
      assertEquals(HttpStatus.UNAUTHORIZED.code(), passwordLogin("alice", "wrong").statusCode());

      HttpResponse<String> challenge = passwordLogin("alice", PASSWORDS.get("alice"));

      assertProblem(challenge, HttpStatus.UNAUTHORIZED,
          RestSecondFactorTokens.CODE_SECOND_FACTOR_REQUIRED);
      assertEquals(MFA_CHALLENGE, challenge.headers().firstValue("WWW-Authenticate").orElseThrow());
      assertEquals(List.of("security-key"), json(challenge).get(RestSecondFactorTokens.FIELD_FACTORS));
      String interim = (String) json(challenge).get(RestSecondFactorTokens.FIELD_INTERIM_TOKEN);
      HttpResponse<String> options = optionsWith(interim);
      RestFixture.TokenPairAnswer pair = pairOf(fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(options), key.get(publicKey(options))), interim), null));

      HttpResponse<String> stepUpOptions = fixture.post(PATH_STEP_UP_OPTIONS, "{}",
          pair.accessToken());
      HttpResponse<String> confirmed = fixture.post(PATH_STEP_UP,
          answer(ceremonyId(stepUpOptions), key.get(publicKey(stepUpOptions))), pair.accessToken());
      assertEquals(HttpStatus.OK.code(), confirmed.statusCode(), confirmed.body());
      assertEquals(Boolean.TRUE, json(confirmed).get("satisfied"));

      SessionId session = fixture.sessions.sessionIdOf(pair.accessToken()).orElseThrow();
      fixture.sessionStore.save(fixture.sessionStore.findById(session).orElseThrow()
          .withStatus(SessionStatus.REVOKED));
      assertEquals(HttpStatus.UNAUTHORIZED.code(), fixture.post(PATH_STEP_UP_OPTIONS, "{}",
          pair.accessToken()).statusCode(), "the session record of the hook is revocable");
    }

    @Test
    @DisplayName("a passwordless pair opens /registration: the key proof of the sign-in is the fresh proof")
    void passwordlessPair_registersAnotherKey() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      RestFixture.TokenPairAnswer pair = passwordless(key);

      HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}",
          pair.accessToken());
      HttpResponse<String> registered = fixture.post(WebAuthnRestHandler.PATH_REGISTRATION,
          answer(ceremonyId(options), newKey().create(publicKey(options))), pair.accessToken());

      assertEquals(HttpStatus.CREATED.code(), registered.statusCode(), registered.body());
      assertEquals(2, fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
          RestFixture.RP_ID).size());
    }

    @Test
    @DisplayName("a session id that stays stable across the refresh keeps the proofs")
    void stableSessionId_keepsTheProofsAcrossTheRefresh() {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      RestFixture.TokenPairAnswer pair = passwordless(key);

      TokenService.TokenPair next = fixture.refresh(pair.accessToken(), pair.refreshToken());

      assertNotEquals(pair.accessToken(), next.accessToken());
      assertEquals(HttpStatus.UNAUTHORIZED.code(), fixture.post(PATH_REGISTRATION_OPTIONS, "{}",
          pair.accessToken()).statusCode(), "the old access token is gone");
      assertEquals(HttpStatus.OK.code(), fixture.post(PATH_REGISTRATION_OPTIONS, "{}",
          next.accessToken()).statusCode(), "the proofs of the sign-in still count");
    }

    @Test
    @DisplayName("a session id that is the access token: the refresh endpoint moves the proofs with rekey")
    void accessTokenAsSessionId_needsTheRekey() throws Exception {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      fixture.serve(WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN)
          .subjectResolver(fixture.sessions)
          .signIn(fixture.tokens)
          .onSignIn(signIn -> {
            fixture.sessions.subjects.put(signIn.pair().accessToken(), signIn.subject().value());
            return Result.success(SessionId.of(signIn.pair().accessToken()));
          })
          .assurance(fixture.assurances)
          .build());

      RestFixture.TokenPairAnswer lost = passwordless(key);
      String withoutRekey = rotate(lost, false);
      assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{}", withoutRekey),
          HttpStatus.UNAUTHORIZED, "webauthn/fresh-proof-required");

      RestFixture.TokenPairAnswer kept = passwordless(key);
      String withRekey = rotate(kept, true);
      assertEquals(HttpStatus.OK.code(), fixture.post(PATH_REGISTRATION_OPTIONS, "{}",
          withRekey).statusCode(), "rekey moved the proofs to the new session id");
      assertTrue(fixture.assurances.find(RestFixture.sessionKey(kept.accessToken())).isEmpty());
    }

    /** A refresh endpoint whose session id is the access token. */
    private String rotate(RestFixture.TokenPairAnswer pair, boolean rekey) {
      TokenService.TokenPair next = fixture.tokens.rotate(pair.refreshToken()).orElseThrow();
      fixture.sessions.forget(pair.accessToken());
      fixture.sessions.subjects.put(next.accessToken(), next.subjectId().value());
      if (rekey) {
        assertTrue(RestAuthenticationAssurance.rekey(fixture.assurances,
            SessionId.of(pair.accessToken()), SessionId.of(next.accessToken())).isSuccess());
      }
      return next.accessToken();
    }

    @Test
    @DisplayName("a hook that refuses or throws: 503, no pair, the refresh token revoked")
    void failingHook_failsClosed() throws Exception {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      List<RefreshTokenRecord> saved = new CopyOnWriteArrayList<>();
      TokenService tokens = recordingTokens(saved);
      List<WebAuthnRestHandler.SignInHook> hooks = List.of(
          signIn -> Result.failure("app/session-store-full"),
          signIn -> {
            throw new IllegalStateException("session store down");
          },
          signIn -> Result.success(null));
      for (WebAuthnRestHandler.SignInHook hook : hooks) {
        fixture.serve(WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN)
            .signIn(tokens).onSignIn(hook).assurance(fixture.assurances).build());
        HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
        HttpResponse<String> refused = fixture.post(PATH_AUTHENTICATION,
            answer(ceremonyId(options), key.get(publicKey(options))), null);

        assertProblem(refused, HttpStatus.SERVICE_UNAVAILABLE, "webauthn/unavailable");
        assertFalse(refused.body().contains("accessToken"));
      }
      assertEquals(hooks.size(), saved.size(), "one pair per attempt was issued");
      assertTrue(saved.stream().allMatch(record -> fixture.refreshTokens
          .findByHash(record.tokenHash()).orElseThrow().revokedAt().isPresent()),
          "and every refresh token revoked");
    }

    @Test
    @DisplayName("the sign-in endpoints cannot be configured without the hook")
    void signInWithoutHook_isRefusedAtBuild() {
      WebAuthnRestHandler.Builder builder =
          WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN).signIn(fixture.tokens);
      assertThrows(IllegalStateException.class, builder::build);
    }
  }
}
