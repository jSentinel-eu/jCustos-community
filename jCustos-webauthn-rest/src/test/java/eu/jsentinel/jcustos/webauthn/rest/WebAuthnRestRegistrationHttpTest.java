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
import com.svenruppert.functional.result.Result;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistered;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.webauthn.DefaultWebAuthnCeremonyService;
import eu.jsentinel.jcustos.webauthn.SecurityKeyRules;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.List;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.answer;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ceremonyId;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.publicKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_REGISTRATION;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_REGISTRATION_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10a acceptance, registration over REST (Architecture-WebAuthn 5.1, 7.2): a signed-in session
 * with a fresh proof registers a key through the loopback endpoints; every refusal is answered
 * with its code and status. Real HTTP server and client, real ceremony service, emulated
 * authenticator (webauthn4j-test). No mocks; failing stores and a throttling ceremony service
 * are JDK proxies over the real ones.
 */
@DisplayName("S10a - registration endpoints over loopback HTTP")
class WebAuthnRestRegistrationHttpTest {

  private RestFixture fixture;

  @BeforeEach
  void start() throws Exception {
    fixture = new RestFixture();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  @Test
  @DisplayName("a fresh session registers a key: options 200, finish 201, key stored and audited")
  void freshSession_registersAKey() {
    String token = fixture.session("alice");
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS,
        "{\"displayName\":\"Alice Example\"}", token);

    assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
    Map<String, Object> body = json(options);
    assertTrue(body.get(WebAuthnRestHandler.FIELD_PUBLIC_KEY) instanceof Map<?, ?>);
    @SuppressWarnings("unchecked")
    Map<String, Object> publicKey = (Map<String, Object>) body.get("publicKey");
    assertEquals(Map.of("id", RestFixture.RP_ID, "name", "Example"), publicKey.get("rp"));
    assertTrue(body.get(WebAuthnRestHandler.FIELD_EXPIRES_AT) instanceof String);

    EmulatedBrowser key = newKey();
    HttpResponse<String> finished = fixture.post(PATH_REGISTRATION,
        answer(ceremonyId(options), key.create(publicKey(options))), token);

    assertEquals(HttpStatus.CREATED.code(), finished.statusCode(), finished.body());
    Map<String, Object> registered = json(finished);
    CredentialId id = CredentialId.fromBase64Url((String) registered.get("credentialId"));
    assertEquals(id.reference(), registered.get("keyRef"));
    assertEquals(1, fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
        RestFixture.RP_ID).size());
    assertEquals(1, fixture.audit.all(SecurityKeyRegistered.class).size());
    assertEquals("no-store", finished.headers().firstValue("Cache-Control").orElseThrow());
  }

  @Test
  @DisplayName("a session whose proof is older than five minutes gets 401 fresh-proof-required with StepUp REAUTH")
  void staleSession_needsAFreshProof() {
    String token = fixture.session("alice", 600);
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);

    assertProblem(options, HttpStatus.UNAUTHORIZED, "webauthn/fresh-proof-required");
    assertEquals("StepUp method=\"REAUTH\"",
        options.headers().firstValue("WWW-Authenticate").orElseThrow(),
        "the first key cannot be confirmed by a key: signing in again is what every account can do");
  }

  @Test
  @DisplayName("SC049: a second key from a password session gets 401 fresh-proof-required; a step-up with the first key opens it")
  void secondKey_needsAStepUpWithTheFirstKey() {
    EmulatedBrowser first = newKey();
    fixture.register("alice", first);
    String token = fixture.session("alice");

    HttpResponse<String> refused = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    assertProblem(refused, HttpStatus.UNAUTHORIZED, "webauthn/fresh-proof-required");
    assertEquals(WebAuthnRestHandler.MESSAGE_FRESH_PROOF_REQUIRED, json(refused).get("message"));

    fixture.stepUp(token, first);
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    HttpResponse<String> finished = fixture.post(PATH_REGISTRATION,
        answer(ceremonyId(options), newKey().create(publicKey(options))), token);
    assertEquals(HttpStatus.CREATED.code(), finished.statusCode(), finished.body());
    assertEquals(2, fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
        RestFixture.RP_ID).size());
  }

  @Test
  @DisplayName("a key whose credential id is registered already is refused with 409 duplicate-credential")
  void sameKeyTwice_isAConflict() {
    EmulatedBrowser first = newKey();
    String registered = fixture.register("alice", first);
    EmulatedBrowser rogue = new EmulatedBrowser(RestFixture.ORIGIN,
        new CredentialIdReusingAuthenticator(new AAGUID(RestFixture.MODEL),
            CredentialId.fromBase64Url(registered).bytes()));
    String token = fixture.session("alice");
    fixture.stepUp(token, first);
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);

    HttpResponse<String> duplicate = fixture.post(PATH_REGISTRATION,
        answer(ceremonyId(options), rogue.create(publicKey(options))), token);

    assertProblem(duplicate, HttpStatus.CONFLICT, "webauthn/duplicate-credential");
    assertEquals(1, fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
        RestFixture.RP_ID).size());
  }

  @Test
  @DisplayName("a ceremony service that throttles registrations: 429 throttled with Retry-After on options and finish")
  void throttledRegistration() throws Exception {
    String token = fixture.session("alice");
    HttpResponse<String> opened = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    String body = answer(ceremonyId(opened), newKey().create(publicKey(opened)));
    WebAuthnCeremonyService throttling = (WebAuthnCeremonyService) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[]{WebAuthnCeremonyService.class},
        (proxy, method, args) -> {
          if (method.getName().endsWith("Registration")) {
            return Result.failure(new CeremonyError.Throttled(Duration.ofSeconds(42)));
          }
          try {
            return method.invoke(fixture.service, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
    fixture.serve(WebAuthnRestHandler.builder(throttling, RestFixture.ORIGIN)
        .subjectResolver(fixture.sessions).assurance(fixture.assurances).build());

    for (HttpResponse<String> throttled : List.of(
        fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token),
        fixture.post(PATH_REGISTRATION, body, token))) {
      assertProblem(throttled, HttpStatus.TOO_MANY_REQUESTS, "webauthn/throttled");
      assertEquals("42", throttled.headers().firstValue("Retry-After").orElseThrow());
    }
  }

  @Test
  @DisplayName("RF11: the twenty-first registration of an account within an hour is 429 throttled with Retry-After")
  void defaultRegistrationLimit_isEnforced() {
    for (int i = 0; i < 20; i++) {
      fixture.register("alice", newKey());
    }
    String token = fixture.session("alice");
    fixture.keyProof(token, "alice");
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());

    HttpResponse<String> throttled = fixture.post(PATH_REGISTRATION,
        answer(ceremonyId(options), newKey().create(publicKey(options))), token);

    assertProblem(throttled, HttpStatus.TOO_MANY_REQUESTS, "webauthn/throttled");
    assertEquals(String.valueOf(Duration.ofHours(1).toSeconds()),
        throttled.headers().firstValue("Retry-After").orElseThrow());
    assertEquals(20, fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
        RestFixture.RP_ID).size());
    fixture.register("bob", newKey());
  }

  @Test
  @DisplayName("a store that fails: 503 unavailable on options (account state) and on finish (credential store)")
  void failingStores_areUnavailable() throws Exception {
    SecurityKeyAccountStateStore accounts = failing(SecurityKeyAccountStateStore.class,
        fixture.accounts, "createIfAbsent");
    fixture.serve(handlerOver(fixture.credentials, accounts));
    String token = fixture.session("alice");
    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token),
        HttpStatus.SERVICE_UNAVAILABLE, "webauthn/unavailable");

    WebAuthnCredentialStore credentials = failing(WebAuthnCredentialStore.class,
        fixture.credentials, "addIfNotRemovedSince");
    fixture.serve(handlerOver(credentials, fixture.accounts));
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    assertProblem(fixture.post(PATH_REGISTRATION,
            answer(ceremonyId(options), newKey().create(publicKey(options))), token),
        HttpStatus.SERVICE_UNAVAILABLE, "webauthn/unavailable");
    assertTrue(fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
        RestFixture.RP_ID).isEmpty());
  }

  private WebAuthnRestHandler handlerOver(WebAuthnCredentialStore credentials,
                                          SecurityKeyAccountStateStore accounts) {
    DefaultWebAuthnCeremonyService service = DefaultWebAuthnCeremonyService.builder(
            fixture.configuration, credentials, accounts,
            SecurityKeyRules.of(fixture.evaluator, fixture.roles, () -> NoopRoleHierarchy.INSTANCE))
        .signInPaths(fixture.paths)
        .freshProof(WebAuthnRestHandler.freshProofCheck(fixture.assurances),
            DefaultWebAuthnCeremonyService.DEFAULT_FRESH_PROOF_MAX_AGE)
        .audit(fixture.audit)
        .build();
    return WebAuthnRestHandler.builder(service, RestFixture.ORIGIN)
        .subjectResolver(fixture.sessions).assurance(fixture.assurances).build();
  }

  /** The real {@code target}, except that {@code failingMethod} throws as a broken store would. */
  @SuppressWarnings("unchecked")
  private <T> T failing(Class<T> type, T target, String failingMethod) {
    return (T) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{type},
        (proxy, method, args) -> {
          if (method.getName().equals(failingMethod)) {
            throw new IllegalStateException("store down");
          }
          try {
            return method.invoke(target, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }

  @Test
  @DisplayName("without a subject the filter answers 401 Bearer; without a session id 401 no-session")
  void signedInOnly() {
    HttpResponse<String> anonymous = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", null);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), anonymous.statusCode());
    assertEquals("Bearer", anonymous.headers().firstValue("WWW-Authenticate").orElseThrow());

    HttpResponse<String> unknown = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", "no-such-token");
    assertEquals(HttpStatus.UNAUTHORIZED.code(), unknown.statusCode());

    String token = fixture.session("alice");
    fixture.sessions.withoutSessionId.add(token);
    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token), HttpStatus.UNAUTHORIZED,
        WebAuthnRestHandler.CODE_NO_SESSION);
  }

  @Test
  @DisplayName("a finished ceremony cannot be finished again: 410 challenge-unknown")
  void replay_isGone() {
    String token = fixture.session("alice");
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    String body = answer(ceremonyId(options), newKey().create(publicKey(options)));
    assertEquals(HttpStatus.CREATED.code(),
        fixture.post(PATH_REGISTRATION, body, token).statusCode());

    assertProblem(fixture.post(PATH_REGISTRATION, body, token), HttpStatus.GONE,
        "webauthn/challenge-unknown");
  }

  @Test
  @DisplayName("a ceremony of another session is refused with 403 binding-mismatch")
  void foreignSession_isForbidden() {
    String alice = fixture.session("alice");
    String bob = fixture.session("bob");
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", alice);
    String body = answer(ceremonyId(options), newKey().create(publicKey(options)));

    assertProblem(fixture.post(PATH_REGISTRATION, body, bob), HttpStatus.FORBIDDEN,
        "webauthn/binding-mismatch");
    assertEquals(HttpStatus.CREATED.code(), fixture.post(PATH_REGISTRATION, body, alice)
        .statusCode(), "the ceremony stays usable for its own session");
  }

  @Test
  @DisplayName("a credential the browser created for another origin is refused with 403 origin-rejected")
  void foreignOriginInClientData_isForbidden() {
    String token = fixture.session("alice");
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    String credential = newKey("https://attacker.example").create(publicKey(options));

    assertProblem(fixture.post(PATH_REGISTRATION, answer(ceremonyId(options), credential), token),
        HttpStatus.FORBIDDEN, "webauthn/origin-rejected");
    assertTrue(fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
        RestFixture.RP_ID).isEmpty());
  }

  @Test
  @DisplayName("a credential created for another ceremony is refused with 422")
  void credentialOfAnotherCeremony_isUnprocessable() {
    String token = fixture.session("alice");
    HttpResponse<String> first = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    HttpResponse<String> second = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    String credentialForSecond = newKey().create(publicKey(second));

    HttpResponse<String> refused = fixture.post(PATH_REGISTRATION,
        answer(ceremonyId(first), credentialForSecond), token);
    assertEquals(HttpStatus.UNPROCESSABLE_CONTENT.code(), refused.statusCode(), refused.body());
    assertTrue(((String) json(refused).get("code")).startsWith("webauthn/"));
  }

  @Test
  @DisplayName("an unreadable credential is 400 malformed; a bad display name or handle is 400 invalid-request")
  void badInput_isBadRequest() {
    String token = fixture.session("alice");
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    assertProblem(fixture.post(PATH_REGISTRATION,
            answer(ceremonyId(options), "{\"id\":\"AAAA\",\"type\":\"public-key\"}"), token),
        HttpStatus.BAD_REQUEST, "webauthn/malformed");

    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{\"displayName\":42}", token),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{\"displayName\":\"a\\u0007b\"}",
        token), HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(PATH_REGISTRATION, answer("x".repeat(65), "{}"), token),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertFalse(fixture.audit.all(SecurityKeyRegistered.class).iterator().hasNext());
  }
}
