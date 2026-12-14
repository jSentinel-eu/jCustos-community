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
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestSessionRevocation;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.answer;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ceremonyId;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.publicKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.sessionKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_STEP_UP;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_STEP_UP_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10a acceptance, step-up over REST (Architecture-WebAuthn 5.4, 7.2; decision S5a-D2): a
 * signed-in session confirms itself with its key, a fresh-proof policy behind
 * {@link RestAuthorizationFilter} sees the proof through the tenant-checking
 * {@link RestAuthenticationAssurance}, and a step-up that reaches the lockout ends the session.
 * Real HTTP, real services, emulated authenticator. No mocks; a failing assurance store is a JDK
 * proxy over the real one.
 */
@DisplayName("S10a - step-up endpoints over loopback HTTP")
class WebAuthnRestStepUpHttpTest {

  private static final String HARDWARE_CHALLENGE = "StepUp method=\"HARDWARE\"";

  private RestFixture fixture;
  private EmulatedBrowser key;

  @BeforeEach
  void start() throws Exception {
    fixture = new RestFixture();
    key = newKey();
    fixture.register("alice", key);
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  private HttpResponse<String> stepUp(String token, boolean brokenSignature) {
    HttpResponse<String> options = fixture.post(PATH_STEP_UP_OPTIONS, "{}", token);
    String credential = brokenSignature
        ? key.getWithBrokenSignature(publicKey(options))
        : key.get(publicKey(options));
    return fixture.post(PATH_STEP_UP, answer(ceremonyId(options), credential), token);
  }

  @Test
  @DisplayName("a signed-in session confirms itself with its key: 200 satisfied, proof recorded, audited")
  void stepUp_isSatisfied() {
    String token = fixture.session("alice", 600);
    HttpResponse<String> options = fixture.post(PATH_STEP_UP_OPTIONS, "{}", token);
    assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
    assertEquals("HARDWARE", json(options).get(WebAuthnRestHandler.FIELD_METHOD));

    HttpResponse<String> confirmed = fixture.post(PATH_STEP_UP,
        answer(ceremonyId(options), key.get(publicKey(options))), token);

    assertEquals(HttpStatus.OK.code(), confirmed.statusCode(), confirmed.body());
    Map<String, Object> body = json(confirmed);
    assertEquals(Boolean.TRUE, body.get("satisfied"));
    assertEquals("SECURITY_KEY", body.get("proof"));
    assertTrue(fixture.assurances.find(sessionKey(token)).orElseThrow()
        .proof(ProofMethod.SECURITY_KEY).isPresent());
    StepUpSatisfied satisfied = fixture.audit.single(StepUpSatisfied.class);
    assertEquals("alice", satisfied.subjectId());
    assertEquals("HARDWARE", satisfied.method());
  }

  @Test
  @DisplayName("end to end: a fresh-proof policy asks for the step-up, the step-up over REST meets it")
  void freshProofPolicy_isMetByTheRestStepUp() throws Exception {
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(JCustosPolicies.requireFreshProof("payments.approve",
        StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE)));
    JCustosServiceResolver.setPolicyRegistry(registry);
    new RestAuthenticationAssurance(fixture.assurances, fixture.sessions, TenantId.DEFAULT)
        .install();
    RestAuthorizationFilter filter = new RestAuthorizationFilter(fixture.sessions);
    Method approve = Payments.class.getDeclaredMethod("approve");
    fixture.serve((request, response) -> {
      if (request.path().startsWith("/api/")) {
        filter.authorizeAndHandle(request, response,
            (req, res) -> res.status(HttpStatus.NO_CONTENT.code()), approve);
      } else {
        fixture.handler.handle(request, response);
      }
    });
    String token = fixture.session("alice");

    HttpResponse<String> before = payment(token);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), before.statusCode());
    assertEquals(HARDWARE_CHALLENGE, before.headers().firstValue("WWW-Authenticate").orElseThrow());

    assertEquals(HttpStatus.OK.code(), stepUp(token, false).statusCode());

    assertEquals(HttpStatus.NO_CONTENT.code(), payment(token).statusCode(),
        "the key proof of the step-up meets the policy");
    String bob = fixture.session("bob");
    fixture.assurances.remove(sessionKey(bob));
    fixture.assurances.recordProof(sessionKey(bob), TenantId.of("other"), SubjectId.of("bob"),
        fixture.assurances.find(sessionKey(token)).orElseThrow()
            .proof(ProofMethod.SECURITY_KEY).orElseThrow(), Instant.now());
    assertEquals(HttpStatus.UNAUTHORIZED.code(), payment(bob).statusCode(),
        "S5a-D2: a proof stored for another tenant does not count");
  }

  private HttpResponse<String> payment(String token) {
    return fixture.send("POST", "/api/payments", "{}", Map.of("Origin", RestFixture.ORIGIN,
        "Content-Type", MediaType.APPLICATION_JSON.mime(), "Authorization", "Bearer " + token));
  }

  @Test
  @DisplayName("a proof that does not meet the requirement: 401 step-up-unmet with the challenge")
  void unmetRequirement() throws Exception {
    Clock tenMinutesAhead = Clock.offset(Clock.systemUTC(), Duration.ofMinutes(10));
    fixture.serve(WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN)
        .subjectResolver(fixture.sessions)
        .assurance(fixture.assurances)
        .stepUpService(new StoreBackedStepUpService(fixture.assurances,
            AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), fixture.audit,
            tenMinutesAhead))
        .build());
    String token = fixture.session("alice");

    HttpResponse<String> unmet = stepUp(token, false);

    assertProblem(unmet, HttpStatus.UNAUTHORIZED, WebAuthnRestHandler.CODE_STEP_UP_UNMET);
    assertEquals(HARDWARE_CHALLENGE, unmet.headers().firstValue("WWW-Authenticate").orElseThrow());
  }

  @Test
  @DisplayName("a wrong signature is the uniform 401 with the challenge; the fifth ends the session")
  void lockout_endsTheSession() {
    InMemorySessionStore sessions = new InMemorySessionStore();
    RestSessionRevocation.useSessionStore(sessions);
    String token = fixture.session("alice");
    Instant now = Instant.now();
    sessions.save(new SessionRecord(SessionId.of(token), SubjectId.of("alice"), TenantId.DEFAULT,
        now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    for (int i = 1; i < 5; i++) {
      HttpResponse<String> refused = stepUp(token, true);
      assertProblem(refused, HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
      assertEquals(HARDWARE_CHALLENGE,
          refused.headers().firstValue("WWW-Authenticate").orElseThrow(), "failure " + i);
    }
    HttpResponse<String> ended = stepUp(token, true);

    assertProblem(ended, HttpStatus.UNAUTHORIZED, WebAuthnRestHandler.CODE_SESSION_ENDED);
    assertEquals(SessionStatus.REVOKED,
        sessions.findById(SessionId.of(token)).orElseThrow().status());
    assertTrue(fixture.assurances.find(sessionKey(token)).isEmpty(), "assurance removed");
    assertEquals(HttpStatus.UNAUTHORIZED.code(),
        fixture.post(PATH_STEP_UP_OPTIONS, "{}", token).statusCode(),
        "the revoked session is refused by the filter");
  }

  @Test
  @DisplayName("a step-up ceremony of another session is refused uniformly; an account without a key too")
  void foreignCeremonyAndNoKey() {
    String alice = fixture.session("alice");
    String aliceElsewhere = fixture.session("alice");
    HttpResponse<String> options = fixture.post(PATH_STEP_UP_OPTIONS, "{}", alice);
    assertProblem(fixture.post(PATH_STEP_UP,
            answer(ceremonyId(options), key.get(publicKey(options))), aliceElsewhere),
        HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");

    assertProblem(fixture.post(PATH_STEP_UP_OPTIONS, "{}", fixture.session("carol")),
        HttpStatus.UNAUTHORIZED, "webauthn/assertion-rejected");
  }

  @Test
  @DisplayName("a signed-in request without a session id: 401 no-session on options and finish")
  void noSession() {
    String token = fixture.session("alice");
    HttpResponse<String> options = fixture.post(PATH_STEP_UP_OPTIONS, "{}", token);
    String body = answer(ceremonyId(options), key.get(publicKey(options)));
    fixture.sessions.withoutSessionId.add(token);

    for (HttpResponse<String> refused : List.of(
        fixture.post(PATH_STEP_UP_OPTIONS, "{}", token),
        fixture.post(PATH_STEP_UP, body, token))) {
      assertProblem(refused, HttpStatus.UNAUTHORIZED, WebAuthnRestHandler.CODE_NO_SESSION);
      assertEquals("Bearer", refused.headers().firstValue("WWW-Authenticate").orElseThrow());
    }
  }

  @Test
  @DisplayName("an assurance store that fails while the step-up is recorded: 503 unavailable, the session lives on")
  void failingStore_isUnavailable() throws Exception {
    AuthenticationAssuranceStore broken = (AuthenticationAssuranceStore) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[]{AuthenticationAssuranceStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("recordProof")) {
            throw new IllegalStateException("store down");
          }
          try {
            return method.invoke(fixture.assurances, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
    fixture.serve(WebAuthnRestHandler.builder(fixture.service, RestFixture.ORIGIN)
        .subjectResolver(fixture.sessions)
        .assurance(broken)
        .build());
    String token = fixture.session("alice");

    assertProblem(stepUp(token, false), HttpStatus.SERVICE_UNAVAILABLE, "webauthn/unavailable");
    assertTrue(fixture.assurances.find(sessionKey(token)).orElseThrow()
        .proof(ProofMethod.SECURITY_KEY).isEmpty(), "nothing was recorded");
    assertEquals(HttpStatus.OK.code(),
        fixture.post(PATH_STEP_UP_OPTIONS, "{}", token).statusCode(), "the session is not ended");
  }

  @Test
  @DisplayName("CWE-384: a session whose assurance belongs to another subject is ended by the step-up")
  void foreignAssurance_endsTheSession() {
    String token = fixture.session("alice");
    fixture.assurances.remove(sessionKey(token));
    fixture.assurances.recordProof(sessionKey(token), TenantId.DEFAULT, SubjectId.of("mallory"),
        AuthenticationProof.password(Instant.now()), Instant.now());
    Instant now = Instant.now();
    fixture.sessionStore.save(new SessionRecord(SessionId.of(token), SubjectId.of("alice"),
        TenantId.DEFAULT, now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    HttpResponse<String> ended = stepUp(token, false);

    assertProblem(ended, HttpStatus.UNAUTHORIZED, WebAuthnRestHandler.CODE_SESSION_ENDED);
    assertEquals("Bearer", ended.headers().firstValue("WWW-Authenticate").orElseThrow());
    assertTrue(fixture.assurances.find(sessionKey(token)).isEmpty(), "assurance removed");
    assertEquals(SessionStatus.REVOKED,
        fixture.sessionStore.findById(SessionId.of(token)).orElseThrow().status());
    assertEquals(HttpStatus.UNAUTHORIZED.code(),
        fixture.post(PATH_STEP_UP_OPTIONS, "{}", token).statusCode(),
        "the revoked session is refused by the filter");
  }

  static final class Payments {
    @RequiresPolicy("payments.approve")
    void approve() {
    }
  }
}
