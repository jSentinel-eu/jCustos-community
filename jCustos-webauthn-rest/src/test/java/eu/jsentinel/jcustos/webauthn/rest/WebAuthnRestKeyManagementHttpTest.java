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
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyChangeError;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.EDITOR;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.RP_ID;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_CREDENTIALS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_RECOVERY_CODES;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10b acceptance, own keys over REST (Architecture-WebAuthn 4.5, 5.6, 7.2): list, rename and
 * remove the keys of the session's account; a foreign key is not found; a removal needs a fresh
 * second factor, which the step-up endpoints provide; the last key that meets a requirement is
 * refused with {@code 409}. Real HTTP on the loopback interface, real services and stores,
 * emulated authenticators. No mocks.
 */
@DisplayName("S10b - own keys over loopback HTTP")
class WebAuthnRestKeyManagementHttpTest {

  private static final String MFA_CHALLENGE = "StepUp method=\"MFA\"";

  private RestFixture fixture;
  private EmulatedBrowser first;
  private EmulatedBrowser second;

  @BeforeEach
  void start() throws Exception {
    fixture = RestFixture.withManagement();
    first = newKey();
    second = newKey();
    fixture.register("alice", first);
    fixture.register("alice", second);
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> keysOf(HttpResponse<String> listed) {
    return (List<Map<String, Object>>) json(listed).get(AccountEndpoints.FIELD_KEYS);
  }

  private List<WebAuthnCredentialRecord> stored(String user) {
    return fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of(user), RP_ID);
  }

  @Test
  @DisplayName("GET lists the own keys by reference, never by credential id, with the standing")
  void list_showsTheOwnKeys() {
    HttpResponse<String> listed = fixture.request("GET", PATH_CREDENTIALS, null,
        fixture.session("alice"));

    assertEquals(HttpStatus.OK.code(), listed.statusCode(), listed.body());
    assertEquals("no-store", listed.headers().firstValue("Cache-Control").orElseThrow());
    List<Map<String, Object>> keys = keysOf(listed);
    assertEquals(fixture.keyRefsOf("alice"),
        keys.stream().map(key -> key.get(AccountEndpoints.FIELD_KEY_REF)).toList());
    assertEquals("ACTIVE", keys.getFirst().get("status"));
    assertEquals(RestFixture.MODEL.toString(), keys.getFirst().get("aaguid"));
    for (WebAuthnCredentialRecord record : stored("alice")) {
      assertFalse(listed.body().contains(record.credentialId().toBase64Url()),
          "the credential id is never answered");
    }
    @SuppressWarnings("unchecked")
    Map<String, Object> standing = (Map<String, Object>) json(listed).get("standing");
    assertEquals("NOT_REQUIRED", standing.get("state"));
    assertEquals(0L, json(listed).get("keysStillNeeded"));
    assertEquals(Boolean.TRUE, json(listed).get("mayAddKeys"));
  }

  @Test
  @DisplayName("a request without a subject is 401 Bearer; the keys stay unread")
  void list_needsASignedInSession() {
    HttpResponse<String> anonymous = fixture.request("GET", PATH_CREDENTIALS, null, null);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), anonymous.statusCode(), anonymous.body());
    assertTrue(anonymous.headers().firstValue("WWW-Authenticate").orElseThrow()
        .startsWith("Bearer"));
  }

  @Test
  @DisplayName("PATCH renames an own key without a fresh proof; a bad label is 400")
  void rename_changesTheLabel() {
    String token = fixture.session("alice", 3600);
    String ref = fixture.keyRefsOf("alice").getFirst();

    HttpResponse<String> renamed = fixture.request("PATCH", PATH_CREDENTIALS + "/" + ref,
        "{\"label\":\"  Office key \"}", token);

    assertEquals(HttpStatus.OK.code(), renamed.statusCode(), renamed.body());
    assertEquals("Office key", json(renamed).get("label"));
    assertEquals(ref, json(renamed).get(AccountEndpoints.FIELD_KEY_REF));
    assertEquals("Office key", stored("alice").getFirst().label());

    assertProblem(fixture.request("PATCH", PATH_CREDENTIALS + "/" + ref,
        "{\"label\":\"a\\u0007b\"}", token), HttpStatus.BAD_REQUEST,
        new KeyChangeError.InvalidLabel().code());
    assertProblem(fixture.request("PATCH", PATH_CREDENTIALS + "/" + ref, "{}", token),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
  }

  @Test
  @DisplayName("a key of another account, an unknown and a malformed reference are all 404")
  void foreignKey_isNotFound() {
    fixture.register("bob", newKey());
    String bobsKey = fixture.keyRefsOf("bob").getFirst();
    String token = fixture.session("alice");
    fixture.stepUp(token, first);

    assertProblem(fixture.request("PATCH", PATH_CREDENTIALS + "/" + bobsKey,
        "{\"label\":\"mine now\"}", token), HttpStatus.NOT_FOUND,
        new KeyChangeError.KeyNotFound().code());
    assertProblem(fixture.request("DELETE", PATH_CREDENTIALS + "/" + bobsKey, null, token),
        HttpStatus.NOT_FOUND, new KeyChangeError.KeyNotFound().code());
    assertProblem(fixture.request("DELETE", PATH_CREDENTIALS + "/kref-0000000000000000", null,
        token), HttpStatus.NOT_FOUND, new KeyChangeError.KeyNotFound().code());
    assertProblem(fixture.request("DELETE", PATH_CREDENTIALS + "/not%20a%20ref", null, token),
        HttpStatus.NOT_FOUND, new KeyChangeError.KeyNotFound().code());

    assertEquals(1, stored("bob").size());
    assertFalse(stored("bob").getFirst().label().equals("mine now"));
    assertEquals(2, stored("alice").size());
  }

  @Test
  @DisplayName("DELETE without a fresh second factor is 401 StepUp MFA; after the step-up it removes")
  void remove_needsAFreshSecondFactor() {
    String token = fixture.session("alice");
    String ref = fixture.keyRefsOf("alice").getFirst();

    HttpResponse<String> refused = fixture.request("DELETE", PATH_CREDENTIALS + "/" + ref, null,
        token);

    assertProblem(refused, HttpStatus.UNAUTHORIZED,
        new KeyChangeError.FreshProofRequired(fixture.accountService.removalProof()).code());
    assertEquals(MFA_CHALLENGE, refused.headers().firstValue("WWW-Authenticate").orElseThrow());
    assertEquals(2, stored("alice").size());

    fixture.stepUp(token, second);
    HttpResponse<String> removed = fixture.request("DELETE", PATH_CREDENTIALS + "/" + ref, null,
        token);

    assertEquals(HttpStatus.OK.code(), removed.statusCode(), removed.body());
    @SuppressWarnings("unchecked")
    Map<String, Object> key = (Map<String, Object>) json(removed).get("removed");
    assertEquals(ref, key.get(AccountEndpoints.FIELD_KEY_REF));
    assertEquals(1, fixture.keyRefsOf("alice").size());
    assertFalse(fixture.keyRefsOf("alice").contains(ref));
    SecurityKeyRemoved audited = fixture.audit.single(SecurityKeyRemoved.class);
    assertEquals("alice", audited.subjectId());
    assertEquals(ref, audited.keyRef());
    assertTrue(fixture.changes.contains("alice:"
        + CredentialChangeListener.Cause.SECURITY_KEY_REMOVED));
  }

  @Test
  @DisplayName("409 for the last key that meets a requirement; any other key goes at once")
  void remove_refusesTheLastRequiredKey() {
    fixture.grant("alice", EDITOR);
    String token = fixture.session("alice");
    fixture.stepUp(token, first);
    List<String> refs = fixture.keyRefsOf("alice");

    HttpResponse<String> firstRemoved = fixture.request("DELETE",
        PATH_CREDENTIALS + "/" + refs.get(1), null, token);
    assertEquals(HttpStatus.OK.code(), firstRemoved.statusCode(), firstRemoved.body());

    HttpResponse<String> refused = fixture.request("DELETE",
        PATH_CREDENTIALS + "/" + refs.getFirst(), null, token);

    assertProblem(refused, HttpStatus.CONFLICT, new KeyChangeError.LastRequiredKey(1, 1).code());
    assertEquals(List.of(refs.getFirst()), fixture.keyRefsOf("alice"));
    assertEquals(1, fixture.audit.all(SecurityKeyRemoved.class).size());
  }

  @Test
  @DisplayName("the methods: GET lists, PATCH and DELETE take a key; anything else is 405 with Allow")
  void methods_areChecked() {
    String token = fixture.session("alice");
    String ref = fixture.keyRefsOf("alice").getFirst();

    HttpResponse<String> post = fixture.request("POST", PATH_CREDENTIALS, "{}", token);
    assertProblem(post, HttpStatus.METHOD_NOT_ALLOWED, WebAuthnRestHandler.CODE_METHOD_NOT_ALLOWED);
    assertEquals("GET", post.headers().firstValue("Allow").orElseThrow());

    HttpResponse<String> put = fixture.request("PUT", PATH_CREDENTIALS + "/" + ref, "{}", token);
    assertProblem(put, HttpStatus.METHOD_NOT_ALLOWED, WebAuthnRestHandler.CODE_METHOD_NOT_ALLOWED);
    assertEquals("DELETE, PATCH", put.headers().firstValue("Allow").orElseThrow());

    assertProblem(fixture.request("GET", PATH_CREDENTIALS + "/" + ref + "/more", null, token),
        HttpStatus.NOT_FOUND, WebAuthnRestHandler.CODE_NOT_FOUND);
    assertProblem(fixture.request("PATCH", PATH_CREDENTIALS + "/" + ref, null, token),
        HttpStatus.UNSUPPORTED_MEDIA_TYPE, WebAuthnRestHandler.CODE_UNSUPPORTED_MEDIA_TYPE);
  }

  @Test
  @DisplayName("a DELETE from another origin is refused by the origin guard before anything runs")
  void remove_fromAnotherOrigin_isRefused() {
    String token = fixture.session("alice");
    fixture.stepUp(token, first);
    String ref = fixture.keyRefsOf("alice").getFirst();

    HttpResponse<String> forged = fixture.send("DELETE",
        WebAuthnRestHandler.DEFAULT_MOUNT_PATH + PATH_CREDENTIALS + "/" + ref, null,
        Map.of("Origin", "https://attacker.example", "Authorization", "Bearer " + token));

    assertEquals(HttpStatus.FORBIDDEN.code(), forged.statusCode(), forged.body());
    assertEquals(2, stored("alice").size());
  }

  @Test
  @DisplayName("without key management or recovery codes configured, the endpoints do not exist")
  void notConfigured_isNotFound() throws Exception {
    try (RestFixture plain = new RestFixture()) {
      String token = plain.session("alice");
      assertProblem(plain.request("GET", PATH_CREDENTIALS, null, token), HttpStatus.NOT_FOUND,
          WebAuthnRestHandler.CODE_NOT_FOUND);
      assertProblem(plain.request("GET", PATH_RECOVERY_CODES, null, token),
          HttpStatus.NOT_FOUND, WebAuthnRestHandler.CODE_NOT_FOUND);
    }
  }
}
