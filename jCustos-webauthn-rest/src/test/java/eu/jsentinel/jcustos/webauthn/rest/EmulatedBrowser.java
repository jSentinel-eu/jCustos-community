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

import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.AuthenticatorAssertionResponse;
import com.webauthn4j.data.AuthenticatorAttestationResponse;
import com.webauthn4j.data.PublicKeyCredential;
import com.webauthn4j.data.PublicKeyCredentialCreationOptions;
import com.webauthn4j.data.PublicKeyCredentialRequestOptions;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.extension.client.AuthenticationExtensionClientOutput;
import com.webauthn4j.data.extension.client.RegistrationExtensionClientOutput;
import com.webauthn4j.test.authenticator.webauthn.WebAuthnAuthenticatorAdaptor;
import com.webauthn4j.test.authenticator.webauthn.WebAuthnModelAuthenticator;
import com.webauthn4j.test.client.ClientPlatform;

/**
 * A browser with one authenticator, built from the webauthn4j-test emulators: it takes the
 * {@code publicKey} options the REST endpoints answer, runs {@code navigator.credentials.create()}
 * / {@code get()} against a model authenticator that really generates keys and signs, and returns
 * the {@code PublicKeyCredential} as the JSON a browser would post. No mocks: every signature and
 * attestation in the tests is cryptographically real.
 *
 * <p>Adapted from the tests of jCustos-webauthn (S1) and jCustos-webauthn-vaadin (S4b).</p>
 */
final class EmulatedBrowser {

  private final ObjectConverter converter = new ObjectConverter();
  private final ClientPlatform platform;

  EmulatedBrowser(String origin, WebAuthnModelAuthenticator authenticator) {
    this.platform = new ClientPlatform(new Origin(origin),
        new WebAuthnAuthenticatorAdaptor(authenticator));
  }

  /** {@code create()} with the options JSON the registration options carried. */
  String create(String optionsJson) {
    PublicKeyCredentialCreationOptions parsed = converter.getJsonMapper()
        .readValue(optionsJson, PublicKeyCredentialCreationOptions.class);
    PublicKeyCredential<AuthenticatorAttestationResponse, RegistrationExtensionClientOutput>
        credential = platform.create(parsed);
    return converter.getJsonMapper().writeValueAsString(credential);
  }

  /** {@code get()} with the options JSON a sign-in or step-up carried. */
  String get(String optionsJson) {
    return converter.getJsonMapper().writeValueAsString(platform.get(requestOptions(optionsJson)));
  }

  /** {@code get()} whose signature is changed in one bit after the authenticator signed. */
  String getWithBrokenSignature(String optionsJson) {
    PublicKeyCredential<AuthenticatorAssertionResponse, AuthenticationExtensionClientOutput>
        genuine = platform.get(requestOptions(optionsJson));
    AuthenticatorAssertionResponse response = genuine.getResponse();
    byte[] signature = response.getSignature();
    signature[signature.length - 1] ^= 0x01;
    PublicKeyCredential<AuthenticatorAssertionResponse, AuthenticationExtensionClientOutput> forged =
        new PublicKeyCredential<>(genuine.getRawId(),
            new AuthenticatorAssertionResponse(response.getClientDataJSON(),
                response.getAuthenticatorData(), signature, response.getUserHandle()),
            genuine.getClientExtensionResults());
    return converter.getJsonMapper().writeValueAsString(forged);
  }

  private PublicKeyCredentialRequestOptions requestOptions(String optionsJson) {
    return converter.getJsonMapper().readValue(optionsJson,
        PublicKeyCredentialRequestOptions.class);
  }
}
