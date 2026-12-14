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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.vaadin.flow.component.dependency.JsModule;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4b - the contract between the JavaScript module and the server side of the bridge: the
 * module is where {@link JsModule} says, defines the two calls the bridge makes, and answers
 * only with the strings {@link WebAuthnClientOutcome#parse(String)} understands. And the
 * reduction of every refusal to one message (Architecture 6.7).
 */
@DisplayName("S4b - WebAuthn bridge contract and messages")
class WebAuthnBridgeContractTest {

  private static String module() throws IOException {
    String path = "META-INF/resources/frontend/"
        + WebAuthnBridge.class.getAnnotation(JsModule.class).value().substring(2);
    try (InputStream in = WebAuthnBridge.class.getClassLoader().getResourceAsStream(path)) {
      assertNotNull(in, "the JavaScript module ships at " + path);
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  @Test
  @DisplayName("the module defines create and get on window.jcustosWebAuthn and answers in the parsed vocabulary")
  void moduleMatchesTheServerSide() throws IOException {
    String module = module();
    assertTrue(module.contains("window.jcustosWebAuthn = {"));
    assertTrue(module.contains("create(optionsJson)"));
    assertTrue(module.contains("get(optionsJson)"));
    assertTrue(WebAuthnBridge.CREATE_EXPRESSION.contains("window.jcustosWebAuthn.create($0)"));
    assertTrue(WebAuthnBridge.GET_EXPRESSION.contains("window.jcustosWebAuthn.get($0)"));
    assertTrue(module.contains("const OK = '" + WebAuthnClientOutcome.OK_PREFIX + "'"));
    assertTrue(module.contains("const ERROR = '" + WebAuthnClientOutcome.ERROR_PREFIX + "'"));
    for (String token : new String[] {"cancelled", "invalid-state", "unsupported",
        "insecure-context", "failed"}) {
      assertTrue(module.contains("ERROR + '" + token + "'"), "the module answers " + token);
    }
    // the module checks the secure context and uses the Level 3 JSON helpers where present
    assertTrue(module.contains("window.isSecureContext"));
    assertTrue(module.contains("parseRequestOptionsFromJSON"));
    assertTrue(module.contains("parseCreationOptionsFromJSON"));
    assertTrue(module.contains("toJSON()"));
    assertFalse(module.contains("console.log"), "nothing of a ceremony is logged in the browser");
  }

  @ParameterizedTest(name = "{0} -> {1}")
  @CsvSource({
      "error:cancelled, Cancelled",
      "error:invalid-state, AlreadyRegistered",
      "error:unsupported, Unsupported",
      "error:insecure-context, InsecureContext",
      "error:failed, Failed",
      "error:something-new, Failed",
      "ok:, Failed",
      "ok:   , Failed",
      "nonsense, Failed",
      "'ok:{\"id\":\"x\"}', Credential"
  })
  @DisplayName("the answers of the module")
  void parse(String answer, String expected) {
    assertEquals(expected, WebAuthnClientOutcome.parse(answer).getClass().getSimpleName());
  }

  @Test
  @DisplayName("no answer and an oversized answer are failures; a credential never prints its JSON")
  void limits() {
    assertInstanceOf(WebAuthnClientOutcome.Failed.class, WebAuthnClientOutcome.parse(null));
    String huge = WebAuthnClientOutcome.OK_PREFIX + "x".repeat(WebAuthnClientOutcome.MAX_ANSWER_LENGTH);
    assertEquals(new WebAuthnClientOutcome.Failed("too-large"), WebAuthnClientOutcome.parse(huge));
    WebAuthnClientOutcome.Credential credential =
        new WebAuthnClientOutcome.Credential("{\"id\":\"secret-key-id\"}");
    assertFalse(credential.toString().contains("secret-key-id"));
    assertThrows(IllegalArgumentException.class, () -> new WebAuthnClientOutcome.Credential(" "));
  }

  @Test
  @DisplayName("every refused assertion is one message; lock, outage and expiry have their own")
  void messages() {
    assertEquals(SecurityKeyMessages.REJECTED, SecurityKeyMessages.of(new CeremonyError.SignatureInvalid()));
    assertEquals(SecurityKeyMessages.REJECTED, SecurityKeyMessages.of(new CeremonyError.CredentialUnknown()));
    assertEquals(SecurityKeyMessages.REJECTED,
        SecurityKeyMessages.of(new CeremonyError.CredentialNotUsable(KeyStatus.REVOKED)));
    assertEquals(SecurityKeyMessages.REJECTED, SecurityKeyMessages.of(new CeremonyError.AccountRefused()));
    assertEquals(SecurityKeyMessages.THROTTLED,
        SecurityKeyMessages.of(new CeremonyError.Throttled(Duration.ofMinutes(1))));
    assertEquals(SecurityKeyMessages.UNAVAILABLE, SecurityKeyMessages.of(new CeremonyError.Unavailable()));
    assertEquals(SecurityKeyMessages.EXPIRED, SecurityKeyMessages.of(new CeremonyError.ChallengeExpired()));
    assertEquals(SecurityKeyMessages.EXPIRED, SecurityKeyMessages.of(new CeremonyError.BindingMismatch()));

    assertTrue(SecurityKeyMessages.countsAsFailedFactor(new CeremonyError.SignatureInvalid()));
    assertFalse(SecurityKeyMessages.countsAsFailedFactor(new CeremonyError.AccountRefused()));
    assertFalse(SecurityKeyMessages.countsAsFailedFactor(new CeremonyError.Unavailable()));
    assertFalse(SecurityKeyMessages.countsAsFailedFactor(
        new CeremonyError.Throttled(Duration.ofMinutes(1))));
    assertFalse(SecurityKeyMessages.countsAsFailedFactor(new CeremonyError.ChallengeExpired()));

    assertEquals(SecurityKeyMessages.CANCELLED,
        SecurityKeyMessages.of(new WebAuthnClientOutcome.Cancelled()));
    assertEquals(SecurityKeyMessages.ALREADY_REGISTERED,
        SecurityKeyMessages.of(new WebAuthnClientOutcome.AlreadyRegistered()));
    assertEquals(SecurityKeyMessages.REJECTED,
        SecurityKeyMessages.of(new WebAuthnClientOutcome.Failed("x")));
  }

  @Test
  @DisplayName("the ceremonies need a service, a tenant and an origin")
  void ceremoniesValidate() {
    SecurityKeyFixture fixture = new SecurityKeyFixture();
    assertThrows(IllegalArgumentException.class,
        () -> SecurityKeyCeremonies.of(fixture.service, " "));
    assertThrows(NullPointerException.class, () -> SecurityKeyCeremonies.of(null, "https://x"));
    // outside a Vaadin request there is no binding
    assertEquals(SecurityKeyCeremonies.NO_SESSION,
        fixture.ceremonies.binding("scope").fold(ignored -> null, code -> code));
  }
}
