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

import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.AuthenticatorAssertionResponse;
import com.webauthn4j.data.AuthenticatorAttestationResponse;
import com.webauthn4j.data.PublicKeyCredential;
import com.webauthn4j.data.PublicKeyCredentialCreationOptions;
import com.webauthn4j.data.PublicKeyCredentialRequestOptions;
import com.webauthn4j.data.client.ClientDataType;
import com.webauthn4j.data.client.CollectedClientData;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.extension.client.AuthenticationExtensionClientOutput;
import com.webauthn4j.data.extension.client.RegistrationExtensionClientOutput;
import com.webauthn4j.test.authenticator.u2f.FIDOU2FAuthenticator;
import com.webauthn4j.test.authenticator.u2f.FIDOU2FAuthenticatorAdaptor;
import com.webauthn4j.test.authenticator.webauthn.WebAuthnAuthenticatorAdaptor;
import com.webauthn4j.test.authenticator.webauthn.WebAuthnModelAuthenticator;
import com.webauthn4j.test.client.ClientPlatform;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.function.Consumer;

/**
 * A browser with one authenticator, built from the webauthn4j-test emulators: it takes the
 * options JSON jCustos produces, runs {@code navigator.credentials.create()} / {@code get()}
 * against a model authenticator that really generates keys and signs, and returns the
 * {@code PublicKeyCredential} as the JSON a browser would post. No mocks: every signature
 * and attestation in the tests is cryptographically real.
 *
 * <p>Copied from the tests of jCustos-webauthn (S1). The {@code tamper} hooks change the options
 * before the authenticator sees them, the way
 * a manipulated client would.</p>
 */
final class EmulatedBrowser {

  private final ObjectConverter converter = new ObjectConverter();
  private final WebAuthnModelAuthenticator authenticator;
  private final ClientPlatform platform;

  EmulatedBrowser(String origin, WebAuthnModelAuthenticator authenticator) {
    this.authenticator = authenticator;
    this.platform = new ClientPlatform(new Origin(origin), new WebAuthnAuthenticatorAdaptor(authenticator));
  }

  /** A browser with a FIDO U2F (CTAP1) key, which the client wraps into the WebAuthn format. */
  EmulatedBrowser(String origin, FIDOU2FAuthenticator u2f) {
    this.authenticator = null;
    this.platform = new ClientPlatform(new Origin(origin), new FIDOU2FAuthenticatorAdaptor(u2f));
  }

  WebAuthnModelAuthenticator authenticator() {
    if (authenticator == null) {
      throw new IllegalStateException("a U2F browser has no WebAuthn model authenticator");
    }
    return authenticator;
  }

  String create(CeremonyOptions options) {
    return create(options, node -> { });
  }

  /** {@code create()} with the options JSON the bridge received (S4c). */
  String create(String optionsJson) {
    return create(new CeremonyOptions(
        eu.jsentinel.jcustos.credential.webauthn.CeremonyId.random(new java.security.SecureRandom()),
        optionsJson, java.time.Instant.now().plusSeconds(60)));
  }

  String create(CeremonyOptions options, Consumer<ObjectNode> tamper) {
    PublicKeyCredentialCreationOptions parsed =
        converter.getJsonMapper().readValue(tampered(options, tamper), PublicKeyCredentialCreationOptions.class);
    PublicKeyCredential<AuthenticatorAttestationResponse, RegistrationExtensionClientOutput> credential =
        platform.create(parsed);
    return converter.getJsonMapper().writeValueAsString(credential);
  }

  String get(CeremonyOptions options) {
    return get(options, node -> { });
  }

  /** {@code get()} with the options JSON the bridge received. */
  String get(String optionsJson) {
    return converter.getJsonMapper().writeValueAsString(platform.get(
        converter.getJsonMapper().readValue(optionsJson, PublicKeyCredentialRequestOptions.class)));
  }

  /** As {@link #getWithBrokenSignature(CeremonyOptions)}, with the options JSON the bridge received. */
  String getWithBrokenSignature(String optionsJson) {
    return getWithBrokenSignature(new CeremonyOptions(
        eu.jsentinel.jcustos.credential.webauthn.CeremonyId.random(new java.security.SecureRandom()),
        optionsJson, java.time.Instant.now().plusSeconds(60)));
  }

  String get(CeremonyOptions options, Consumer<ObjectNode> tamper) {
    PublicKeyCredentialRequestOptions parsed = requestOptions(options, tamper);
    return converter.getJsonMapper().writeValueAsString(platform.get(parsed));
  }

  /** {@code get()} with client data the test writes itself, for example with {@code crossOrigin}. */
  String get(CeremonyOptions options, CollectedClientData clientData) {
    PublicKeyCredentialRequestOptions parsed = requestOptions(options, node -> { });
    return converter.getJsonMapper().writeValueAsString(platform.get(parsed, clientData));
  }

  /** {@code get()} whose signature is changed in one bit after the authenticator signed. */
  String getWithBrokenSignature(CeremonyOptions options) {
    PublicKeyCredential<AuthenticatorAssertionResponse, AuthenticationExtensionClientOutput> genuine =
        platform.get(requestOptions(options, node -> { }));
    AuthenticatorAssertionResponse response = genuine.getResponse();
    byte[] signature = response.getSignature();
    signature[signature.length - 1] ^= 0x01;
    PublicKeyCredential<AuthenticatorAssertionResponse, AuthenticationExtensionClientOutput> forged =
        new PublicKeyCredential<>(genuine.getRawId(),
            new AuthenticatorAssertionResponse(response.getClientDataJSON(), response.getAuthenticatorData(),
                signature, response.getUserHandle()),
            genuine.getClientExtensionResults());
    return converter.getJsonMapper().writeValueAsString(forged);
  }

  CollectedClientData clientData(CeremonyOptions options, String origin, Boolean crossOrigin, String topOrigin) {
    PublicKeyCredentialRequestOptions parsed = requestOptions(options, node -> { });
    return new CollectedClientData(ClientDataType.WEBAUTHN_GET, parsed.getChallenge(), new Origin(origin),
        crossOrigin, topOrigin == null ? null : new Origin(topOrigin), null);
  }

  JsonNode tree(CeremonyOptions options) {
    return converter.getJsonMapper().readTree(options.publicKeyOptionsJson());
  }

  private PublicKeyCredentialRequestOptions requestOptions(CeremonyOptions options, Consumer<ObjectNode> tamper) {
    return converter.getJsonMapper().readValue(tampered(options, tamper), PublicKeyCredentialRequestOptions.class);
  }

  private String tampered(CeremonyOptions options, Consumer<ObjectNode> tamper) {
    ObjectNode node = (ObjectNode) converter.getJsonMapper().readTree(options.publicKeyOptionsJson());
    tamper.accept(node);
    return converter.getJsonMapper().writeValueAsString(node);
  }
}
