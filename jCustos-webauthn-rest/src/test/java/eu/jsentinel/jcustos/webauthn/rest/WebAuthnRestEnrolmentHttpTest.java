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
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentRedemptionError;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.util.Map;
import java.util.Optional;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.CAROL_PASSWORD;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.OFFICE;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.RP_ID;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.answer;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ceremonyId;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.publicKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_ENROLMENT_TOKEN;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_CREDENTIALS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ENROLMENT;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ENROLMENT_REGISTRATION;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ENROLMENT_REGISTRATION_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10b acceptance, enrolment links over REST (Architecture-WebAuthn 5.8 step 4, open point 10):
 * an account with a password redeems its link with the password, a passwordless account with the
 * link alone; the enrolment token admits the registrations the rule demands - two keys for a
 * two-key role - and ends then; a link works once; a refused link is one answer. Real HTTP on
 * the loopback interface, real services and stores, emulated authenticators. No mocks.
 */
@DisplayName("S10b - enrolment links over loopback HTTP")
class WebAuthnRestEnrolmentHttpTest {

  private RestFixture fixture;

  @BeforeEach
  void start() throws Exception {
    fixture = RestFixture.withManagement();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  /** A link as the administration issues it, in plain text. */
  private String linkFor(String user) {
    return fixture.links.issue(TenantId.DEFAULT, SubjectId.of(user), RP_ID,
            EnrolmentLinkPurpose.ADMIN_RESET, Optional.of(SubjectId.of("root")),
            EnrolmentLinkStore.DEFAULT_ADMIN_RESET_TTL)
        .fold(issued -> new String(issued.token().asChars()), refusal -> {
          throw new AssertionError(refusal);
        });
  }

  private static String redeemBody(String link, String password) {
    return password == null
        ? "{\"token\":\"" + link + "\"}"
        : "{\"token\":\"" + link + "\",\"password\":\"" + password + "\"}";
  }

  /** Registers one key with the enrolment token; answers the finish. */
  private HttpResponse<String> enrol(String enrolmentToken, EmulatedBrowser key) {
    HttpResponse<String> options = fixture.post(PATH_ENROLMENT_REGISTRATION_OPTIONS,
        "{\"enrolmentToken\":\"" + enrolmentToken + "\"}", null);
    return fixture.post(PATH_ENROLMENT_REGISTRATION, withEnrolment(
        answer(ceremonyId(options), key.create(publicKey(options))), enrolmentToken), null);
  }

  private static String withEnrolment(String body, String enrolmentToken) {
    return "{\"enrolmentToken\":\"" + enrolmentToken + "\"," + body.substring(1);
  }

  @Test
  @DisplayName("an account with a password: without it 400, wrong 403, right 200 - then two keys and the end")
  void withPassword_twoKeyRole() {
    fixture.grant("carol", OFFICE);
    String link = linkFor("carol");

    assertProblem(fixture.post(PATH_ENROLMENT, redeemBody(link, null), null),
        HttpStatus.BAD_REQUEST, EnrolmentRedemptionError.PASSWORD_REQUIRED);
    assertProblem(fixture.post(PATH_ENROLMENT, redeemBody(link, "wrong"), null),
        HttpStatus.FORBIDDEN, EnrolmentRedemptionError.REJECTED);

    HttpResponse<String> redeemed = fixture.post(PATH_ENROLMENT,
        redeemBody(link, CAROL_PASSWORD), null);

    assertEquals(HttpStatus.OK.code(), redeemed.statusCode(), redeemed.body());
    assertEquals("no-store", redeemed.headers().firstValue("Cache-Control").orElseThrow());
    Map<String, Object> body = json(redeemed);
    assertEquals("carol", body.get("subjectId"));
    assertEquals(2L, body.get(EnrolmentEndpoints.FIELD_KEYS_NEEDED));
    String enrolmentToken = (String) body.get(FIELD_ENROLMENT_TOKEN);
    assertFalse(redeemed.body().contains(link), "the link is never echoed");
    assertEquals(1, fixture.audit.all(EnrolmentLinkRedeemed.class).size());
    assertTrue(fixture.changes.contains("carol:"
        + CredentialChangeListener.Cause.SECURITY_KEYS_RESET));

    HttpResponse<String> firstKey = enrol(enrolmentToken, newKey());
    assertEquals(HttpStatus.CREATED.code(), firstKey.statusCode(), firstKey.body());
    assertEquals(1L, json(firstKey).get(EnrolmentEndpoints.FIELD_KEYS_STILL_NEEDED));

    HttpResponse<String> secondKey = enrol(enrolmentToken, newKey());
    assertEquals(HttpStatus.CREATED.code(), secondKey.statusCode(), secondKey.body());
    assertEquals(0L, json(secondKey).get(EnrolmentEndpoints.FIELD_KEYS_STILL_NEEDED));
    assertEquals(2, fixture.keyRefsOf("carol").size());

    // the account holds what its rule demands: the enrolment token admits nothing more
    assertProblem(fixture.post(PATH_ENROLMENT_REGISTRATION_OPTIONS,
        "{\"enrolmentToken\":\"" + enrolmentToken + "\"}", null), HttpStatus.FORBIDDEN,
        WebAuthnRestHandler.CODE_ENROLMENT_TOKEN_REJECTED);
    // and the link works once
    assertProblem(fixture.post(PATH_ENROLMENT, redeemBody(link, CAROL_PASSWORD), null),
        HttpStatus.FORBIDDEN, EnrolmentRedemptionError.REJECTED);
  }

  @Test
  @DisplayName("a passwordless account redeems with the link alone; one key ends its enrolment")
  void passwordless_oneKey() {
    String link = linkFor("dave");

    HttpResponse<String> redeemed = fixture.post(PATH_ENROLMENT, redeemBody(link, null), null);

    assertEquals(HttpStatus.OK.code(), redeemed.statusCode(), redeemed.body());
    assertEquals(1L, json(redeemed).get(EnrolmentEndpoints.FIELD_KEYS_NEEDED));
    String enrolmentToken = (String) json(redeemed).get(FIELD_ENROLMENT_TOKEN);
    HttpResponse<String> key = enrol(enrolmentToken, newKey());
    assertEquals(HttpStatus.CREATED.code(), key.statusCode(), key.body());
    assertEquals(0L, json(key).get(EnrolmentEndpoints.FIELD_KEYS_STILL_NEEDED));
    assertEquals(json(key).get(AccountEndpoints.FIELD_KEY_REF), fixture.keyRefsOf("dave").getFirst());
    assertProblem(fixture.post(PATH_ENROLMENT_REGISTRATION_OPTIONS,
        "{\"enrolmentToken\":\"" + enrolmentToken + "\"}", null), HttpStatus.FORBIDDEN,
        WebAuthnRestHandler.CODE_ENROLMENT_TOKEN_REJECTED);
    assertEquals(1, fixture.keyRefsOf("dave").size());
  }

  @Test
  @DisplayName("unknown, displaced and foreign links are one answer, the reason is audited")
  void refusedLinks_areOneAnswer() {
    String displaced = linkFor("dave");
    String current = linkFor("dave");

    assertProblem(fixture.post(PATH_ENROLMENT, redeemBody(displaced, null), null),
        HttpStatus.FORBIDDEN, EnrolmentRedemptionError.REJECTED);
    assertProblem(fixture.post(PATH_ENROLMENT, redeemBody("not-a-link", null), null),
        HttpStatus.FORBIDDEN, EnrolmentRedemptionError.REJECTED);
    assertEquals(2, fixture.audit.all(EnrolmentLinkRejected.class).size());

    assertEquals(HttpStatus.OK.code(),
        fixture.post(PATH_ENROLMENT, redeemBody(current, null), null).statusCode());
  }

  @Test
  @DisplayName("the enrolment token is required, opens only the enrolment and is no bearer token")
  void enrolmentToken_isNarrow() {
    String enrolmentToken = (String) json(fixture.post(PATH_ENROLMENT,
        redeemBody(linkFor("dave"), null), null)).get(FIELD_ENROLMENT_TOKEN);

    assertProblem(fixture.post(PATH_ENROLMENT_REGISTRATION_OPTIONS, "{}", null),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(PATH_ENROLMENT_REGISTRATION_OPTIONS,
        "{\"enrolmentToken\":\"guessed\"}", null), HttpStatus.FORBIDDEN,
        WebAuthnRestHandler.CODE_ENROLMENT_TOKEN_REJECTED);
    assertEquals(HttpStatus.UNAUTHORIZED.code(),
        fixture.request("GET", PATH_CREDENTIALS, null, enrolmentToken).statusCode());
    assertProblem(fixture.post(PATH_ENROLMENT, "{}", null), HttpStatus.BAD_REQUEST,
        WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.post(PATH_ENROLMENT, "{\"token\":\"x\",\"password\":7}", null),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
  }

  @Test
  @DisplayName("a credential signed for another origin is refused, and the enrolment stays open")
  void foreignOrigin_isRefused() {
    String enrolmentToken = (String) json(fixture.post(PATH_ENROLMENT,
        redeemBody(linkFor("dave"), null), null)).get(FIELD_ENROLMENT_TOKEN);

    HttpResponse<String> forged = enrol(enrolmentToken, newKey("https://attacker.example"));

    assertEquals(HttpStatus.FORBIDDEN.code(), forged.statusCode(), forged.body());
    assertTrue(fixture.keyRefsOf("dave").isEmpty());
    assertEquals(HttpStatus.CREATED.code(), enrol(enrolmentToken, newKey()).statusCode());
  }

  @Test
  @DisplayName("without an enrolment redemption configured, the endpoints do not exist")
  void notConfigured_isNotFound() throws Exception {
    try (RestFixture plain = new RestFixture()) {
      assertProblem(plain.post(PATH_ENROLMENT, "{\"token\":\"x\"}", null), HttpStatus.NOT_FOUND,
          WebAuthnRestHandler.CODE_NOT_FOUND);
    }
  }
}
