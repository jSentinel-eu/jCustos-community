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
import eu.jsentinel.jcustos.audit.EnrolmentLinkIssued;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SecurityKeysReset;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyAdministrationError;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.EDITOR;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ADMIN;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ADMIN_ENROLMENT_LINK;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ADMIN_RESET;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ENROLMENT;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_RECOVERY_CODES;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10b acceptance, administration over REST (Architecture-WebAuthn 4.5, 5.6, 5.8, 7.2): only a
 * subject with {@value SecurityKeyAdministration#PERMISSION} reaches it; every change needs the
 * administrator's fresh key and a reason, never concerns the administrator's own keys, and the
 * last required key goes only with a reset ({@code 409}); the reset and the enrolment link answer
 * the link once, and the link works for the holder. Real HTTP on the loopback interface, the
 * real authorisation filter, real services and stores, emulated authenticators. No mocks.
 */
@DisplayName("S10b - administration over loopback HTTP")
class WebAuthnRestAdministrationHttpTest {

  private static final String REASON = "{\"reason\":\"key reported lost (ticket 4711)\"}";

  private RestFixture fixture;
  private EmulatedBrowser rootKey;
  private EmulatedBrowser aliceKey;

  @BeforeEach
  void start() throws Exception {
    fixture = RestFixture.withManagement();
    fixture.sessions.administrators.add("root");
    rootKey = newKey();
    fixture.register("root", rootKey);
    aliceKey = newKey();
    fixture.register("alice", aliceKey);
    fixture.register("alice", newKey());
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  /** A session of root confirmed with root's key. */
  private String confirmedRoot() {
    String token = fixture.session("root");
    fixture.stepUp(token, rootKey);
    return token;
  }

  private static String forUser(String path, String user) {
    return path + "?" + WebAuthnRestHandler.PARAM_USER + "=" + user;
  }

  @Test
  @DisplayName("the secured element carries @RequiresPermission(admin:security-keys)")
  void securedElement_carriesThePermission() {
    RequiresPermission permission = WebAuthnRestHandler.AdministrationAccess.class
        .getAnnotation(RequiresPermission.class);
    assertNotNull(permission);
    assertEquals(List.of(SecurityKeyAdministration.PERMISSION), List.of(permission.value()));
  }

  @Test
  @DisplayName("without the permission 403, without a subject 401 - and nothing is read or changed")
  void permission_isRequired() {
    String bob = fixture.session("bob");
    fixture.register("bob", newKey());

    HttpResponse<String> forbidden = fixture.request("GET", forUser(PATH_ADMIN, "alice"), null,
        bob);
    assertEquals(HttpStatus.FORBIDDEN.code(), forbidden.statusCode(), forbidden.body());
    assertFalse(forbidden.body().contains("kref-"));
    assertEquals(HttpStatus.FORBIDDEN.code(), fixture.request("POST",
        forUser(PATH_ADMIN_RESET, "alice"), REASON, bob).statusCode());
    assertEquals(HttpStatus.UNAUTHORIZED.code(), fixture.request("GET",
        forUser(PATH_ADMIN, "alice"), null, null).statusCode());

    assertEquals(2, fixture.keyRefsOf("alice").size());
  }

  @Test
  @DisplayName("GET shows an account's keys and standing without a fresh proof; user is required once")
  void overview_showsTheAccount() {
    String root = fixture.session("root", 3600);

    HttpResponse<String> overview = fixture.request("GET", forUser(PATH_ADMIN, "alice"), null,
        root);

    assertEquals(HttpStatus.OK.code(), overview.statusCode(), overview.body());
    assertEquals("alice", json(overview).get("subjectId"));
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> keys =
        (List<Map<String, Object>>) json(overview).get(AccountEndpoints.FIELD_KEYS);
    assertEquals(fixture.keyRefsOf("alice"),
        keys.stream().map(key -> key.get(AccountEndpoints.FIELD_KEY_REF)).toList());

    assertProblem(fixture.request("GET", PATH_ADMIN, null, root), HttpStatus.BAD_REQUEST,
        WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.request("GET", PATH_ADMIN + "?user=alice&user=bob", null, root),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.request("GET", PATH_ADMIN + "?user=a%07b", null, root),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
  }

  @Test
  @DisplayName("DELETE needs the administrator's fresh key (401 StepUp HARDWARE) and a reason")
  void remove_needsFreshKeyAndReason() {
    String root = fixture.session("root");
    String ref = fixture.keyRefsOf("alice").getFirst();

    HttpResponse<String> refused = fixture.request("DELETE",
        forUser(PATH_ADMIN + "/" + ref, "alice"), REASON, root);

    assertProblem(refused, HttpStatus.UNAUTHORIZED, KeyAdministrationError.FRESH_PROOF_REQUIRED);
    assertEquals("StepUp method=\"HARDWARE\"",
        refused.headers().firstValue("WWW-Authenticate").orElseThrow());
    assertEquals(2, fixture.keyRefsOf("alice").size());

    fixture.stepUp(root, rootKey);
    assertProblem(fixture.request("DELETE", forUser(PATH_ADMIN + "/" + ref, "alice"), "{}", root),
        HttpStatus.BAD_REQUEST, WebAuthnRestHandler.CODE_INVALID_REQUEST);
    assertProblem(fixture.request("DELETE", forUser(PATH_ADMIN + "/" + ref, "alice"),
        "{\"reason\":\"   \"}", root), HttpStatus.BAD_REQUEST,
        WebAuthnRestHandler.CODE_INVALID_REQUEST);

    HttpResponse<String> removed = fixture.request("DELETE",
        forUser(PATH_ADMIN + "/" + ref, "alice"), REASON, root);

    assertEquals(HttpStatus.OK.code(), removed.statusCode(), removed.body());
    assertFalse(fixture.keyRefsOf("alice").contains(ref));
    SecurityKeyRemoved audited = fixture.audit.single(SecurityKeyRemoved.class);
    assertEquals("alice", audited.subjectId());
    assertEquals("root", audited.actor());
    assertEquals("key reported lost (ticket 4711)", audited.reason());
  }

  @Test
  @DisplayName("409 for the last required key: only the reset takes it")
  void remove_refusesTheLastRequiredKey() {
    fixture.grant("alice", EDITOR);
    String root = confirmedRoot();
    List<String> refs = fixture.keyRefsOf("alice");
    assertEquals(HttpStatus.OK.code(), fixture.request("DELETE",
        forUser(PATH_ADMIN + "/" + refs.get(1), "alice"), REASON, root).statusCode());

    HttpResponse<String> refused = fixture.request("DELETE",
        forUser(PATH_ADMIN + "/" + refs.getFirst(), "alice"), REASON, root);

    assertProblem(refused, HttpStatus.CONFLICT, KeyAdministrationError.LAST_REQUIRED_KEY);
    assertEquals(List.of(refs.getFirst()), fixture.keyRefsOf("alice"));
  }

  @Test
  @DisplayName("four-eyes rule: the own keys are refused with 403; an unknown key is 404")
  void ownKeysAndUnknownKeys() {
    String root = confirmedRoot();
    String ownRef = fixture.keyRefsOf("root").getFirst();

    assertProblem(fixture.request("DELETE", forUser(PATH_ADMIN + "/" + ownRef, "root"), REASON,
        root), HttpStatus.FORBIDDEN, KeyAdministrationError.SELF_ACTION_REFUSED);
    assertProblem(fixture.request("POST", forUser(PATH_ADMIN_RESET, "root"), REASON, root),
        HttpStatus.FORBIDDEN, KeyAdministrationError.SELF_ACTION_REFUSED);
    assertEquals(1, fixture.keyRefsOf("root").size());

    assertProblem(fixture.request("DELETE", forUser(PATH_ADMIN + "/" + ownRef, "alice"), REASON,
        root), HttpStatus.NOT_FOUND, KeyAdministrationError.KEY_NOT_FOUND);
  }

  @Test
  @DisplayName("reset: all keys and recovery codes go, the link is answered once and redeems")
  void reset_answersTheLinkOnce() {
    String alice = fixture.session("alice");
    fixture.stepUp(alice, aliceKey);
    assertEquals(HttpStatus.CREATED.code(),
        fixture.post(PATH_RECOVERY_CODES, "{}", alice).statusCode());
    String root = confirmedRoot();

    HttpResponse<String> reset = fixture.request("POST", forUser(PATH_ADMIN_RESET, "alice"),
        REASON, root);

    assertEquals(HttpStatus.OK.code(), reset.statusCode(), reset.body());
    assertEquals("no-store", reset.headers().firstValue("Cache-Control").orElseThrow());
    Map<String, Object> body = json(reset);
    assertEquals(2L, body.get("removedKeys"));
    assertEquals(10L, body.get("retiredRecoveryCodes"));
    @SuppressWarnings("unchecked")
    Map<String, Object> link = (Map<String, Object>) body.get("enrolmentLink");
    String token = (String) link.get(WebAuthnRestHandler.FIELD_TOKEN);
    assertNotNull(link.get(WebAuthnRestHandler.FIELD_EXPIRES_AT));
    assertTrue(fixture.keyRefsOf("alice").isEmpty());
    assertEquals(0, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("alice")));
    SecurityKeysReset audited = fixture.audit.single(SecurityKeysReset.class);
    assertEquals("root", audited.actor());
    assertFalse(fixture.audit.single(EnrolmentLinkIssued.class).toString().contains(token));

    HttpResponse<String> redeemed = fixture.post(PATH_ENROLMENT,
        "{\"token\":\"" + token + "\"}", null);
    assertEquals(HttpStatus.OK.code(), redeemed.statusCode(), redeemed.body());
    assertEquals("alice", json(redeemed).get("subjectId"));
  }

  @Test
  @DisplayName("an enrolment link on its own: 201, the newest link retires the older one")
  void enrolmentLink_isIssued() {
    String root = confirmedRoot();

    HttpResponse<String> first = fixture.request("POST",
        forUser(PATH_ADMIN_ENROLMENT_LINK, "dave"), REASON, root);
    HttpResponse<String> second = fixture.request("POST",
        forUser(PATH_ADMIN_ENROLMENT_LINK, "dave"), REASON, root);

    assertEquals(HttpStatus.CREATED.code(), first.statusCode(), first.body());
    assertEquals(HttpStatus.CREATED.code(), second.statusCode(), second.body());
    @SuppressWarnings("unchecked")
    String older = (String) ((Map<String, Object>) json(first).get("enrolmentLink"))
        .get(WebAuthnRestHandler.FIELD_TOKEN);
    @SuppressWarnings("unchecked")
    String newer = (String) ((Map<String, Object>) json(second).get("enrolmentLink"))
        .get(WebAuthnRestHandler.FIELD_TOKEN);
    assertEquals(HttpStatus.FORBIDDEN.code(), fixture.post(PATH_ENROLMENT,
        "{\"token\":\"" + older + "\"}", null).statusCode());
    assertEquals(HttpStatus.OK.code(), fixture.post(PATH_ENROLMENT,
        "{\"token\":\"" + newer + "\"}", null).statusCode());
    assertEquals(2, fixture.audit.all(EnrolmentLinkIssued.class).size());
  }

  @Test
  @DisplayName("the methods of the administration; without it configured the endpoints do not exist")
  void methodsAndConfiguration() throws Exception {
    String root = fixture.session("root");
    HttpResponse<String> getReset = fixture.request("GET", forUser(PATH_ADMIN_RESET, "alice"),
        null, root);
    assertProblem(getReset, HttpStatus.METHOD_NOT_ALLOWED,
        WebAuthnRestHandler.CODE_METHOD_NOT_ALLOWED);
    assertEquals("DELETE, POST", getReset.headers().firstValue("Allow").orElseThrow());
    assertProblem(fixture.request("POST", forUser(PATH_ADMIN, "alice"), "{}", root),
        HttpStatus.METHOD_NOT_ALLOWED, WebAuthnRestHandler.CODE_METHOD_NOT_ALLOWED);

    try (RestFixture plain = new RestFixture()) {
      plain.sessions.administrators.add("root");
      assertProblem(plain.request("GET", forUser(PATH_ADMIN, "alice"), null,
          plain.session("root")), HttpStatus.NOT_FOUND, WebAuthnRestHandler.CODE_NOT_FOUND);
    }
  }
}
