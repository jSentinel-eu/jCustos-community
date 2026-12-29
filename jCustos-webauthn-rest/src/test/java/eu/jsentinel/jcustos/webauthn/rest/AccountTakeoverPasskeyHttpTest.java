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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.answer;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ceremonyId;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.publicKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_ADMIN_RESET;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION_OPTIONS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_RECOVERY_CODES;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC169 (CWE-613): the steps of the playbook {@code account-takeover.md} over HTTP. An attacker
 * who signed in with a leaked password registers a discoverable passkey; the status gate refuses
 * it only while the account is blocked, and once the account is active again - after the reset
 * link of step 4 - the passkey signs it in without any password. Step 3a, the administrative
 * reset of the keys by a second administrator with a fresh proof, removes it together with the
 * recovery codes. The fixture's sign-in gate stands for the credential status
 * ({@code COMPROMISED} blocks, {@code ACTIVE} admits); real ceremony service, administration,
 * recovery-code service and a JDK HTTP server on the loopback interface, no mocks.
 */
@DisplayName("SC169 — an attacker's passkey outlives the status change; step 3a removes it")
class AccountTakeoverPasskeyHttpTest {

  private static final String INCIDENT = "{\"reason\":\"INC-42 account takeover\"}";

  private RestFixture fixture;
  private EmulatedBrowser rootKey;
  private EmulatedBrowser attackerKey;

  @BeforeEach
  void theAttackerRegisteredAPasskey() throws Exception {
    fixture = RestFixture.withManagement();
    fixture.sessions.administrators.add("root");
    rootKey = newKey();
    fixture.register("root", rootKey);
    attackerKey = newKey();
    fixture.register("alice", attackerKey);
    String attacker = fixture.session("alice");
    fixture.stepUp(attacker, attackerKey);
    assertEquals(HttpStatus.CREATED.code(),
        fixture.post(PATH_RECOVERY_CODES, "{}", attacker).statusCode());
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  private void markCompromised() {
    fixture.lockedAccounts.add("alice");
  }

  private void restoreThroughTheResetLink() {
    fixture.lockedAccounts.remove("alice");
  }

  /** A passwordless sign-in with {@code key}: options without an interim token, then the answer. */
  private HttpResponse<String> passwordlessSignIn(EmulatedBrowser key) {
    HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS, "{}", null);
    assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
    return fixture.post(PATH_AUTHENTICATION, answer(ceremonyId(options), key.get(publicKey(options))),
        null);
  }

  /** Step 3a: root, with a fresh key proof, resets the keys of alice. */
  private void resetKeysOfAlice() {
    String root = fixture.session("root");
    fixture.stepUp(root, rootKey);
    HttpResponse<String> reset = fixture.request("POST",
        PATH_ADMIN_RESET + "?" + WebAuthnRestHandler.PARAM_USER + "=alice", INCIDENT, root);
    assertEquals(HttpStatus.OK.code(), reset.statusCode(), reset.body());
  }

  @Test
  @DisplayName("without step 3a the attacker's passkey signs the restored account in again")
  void withoutStep3a_thePasskeyIsAWayBack() {
    markCompromised();
    assertEquals(HttpStatus.UNAUTHORIZED.code(), passwordlessSignIn(attackerKey).statusCode(),
        "the status gate refuses the key while the account is compromised");

    restoreThroughTheResetLink();
    HttpResponse<String> back = passwordlessSignIn(attackerKey);
    assertEquals(HttpStatus.OK.code(), back.statusCode(), back.body());
    assertEquals("alice", json(back).get("subjectId"),
        "the gap step 3a closes: the attacker is signed in without the new password");
  }

  @Test
  @DisplayName("step 3a after the restore: the passkey and the recovery codes are gone")
  void step3a_removesThePasskeyAndTheRecoveryCodes() {
    markCompromised();
    restoreThroughTheResetLink();
    assertEquals(HttpStatus.OK.code(), passwordlessSignIn(attackerKey).statusCode());

    resetKeysOfAlice();

    assertEquals(HttpStatus.UNAUTHORIZED.code(), passwordlessSignIn(attackerKey).statusCode());
    assertEquals(0, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("alice")));
    assertTrue(fixture.keyRefsOf("alice").isEmpty());
  }

  @Test
  @DisplayName("in the playbook's order (3a before the restore) the passkey never signs in after COMPROMISED")
  void playbookOrder_noSignInAfterCompromised() {
    markCompromised();
    assertEquals(HttpStatus.UNAUTHORIZED.code(), passwordlessSignIn(attackerKey).statusCode());
    resetKeysOfAlice();
    assertEquals(HttpStatus.UNAUTHORIZED.code(), passwordlessSignIn(attackerKey).statusCode());

    restoreThroughTheResetLink();
    assertEquals(HttpStatus.UNAUTHORIZED.code(), passwordlessSignIn(attackerKey).statusCode());
    assertEquals(0, fixture.recoveryCodes.remaining(TenantId.DEFAULT, SubjectId.of("alice")));
  }
}
