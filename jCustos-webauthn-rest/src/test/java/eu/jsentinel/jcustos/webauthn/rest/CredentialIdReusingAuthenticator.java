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

import com.webauthn4j.converter.AuthenticatorDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput;
import com.webauthn4j.test.authenticator.webauthn.AttestationStatementRequest;
import com.webauthn4j.test.authenticator.webauthn.MakeCredentialRequest;
import com.webauthn4j.test.authenticator.webauthn.MakeCredentialResponse;
import com.webauthn4j.test.authenticator.webauthn.PackedAuthenticator;
import com.webauthn4j.test.client.RegistrationEmulationOption;

import java.nio.ByteBuffer;
import java.util.List;

/**
 * A misbehaving packed authenticator: it ignores {@code excludeCredentials} and answers a
 * registration with a credential ID that is already registered. The attestation is signed
 * over the rewritten authenticator data, so the response is cryptographically genuine and
 * only the server-side duplicate check can refuse it. Copied from the tests of
 * jCustos-webauthn (S1), whose test classes are not published.
 */
final class CredentialIdReusingAuthenticator extends PackedAuthenticator {

  private final AuthenticatorDataConverter converter = new AuthenticatorDataConverter(new ObjectConverter());
  private final byte[] reusedCredentialId;

  CredentialIdReusingAuthenticator(AAGUID aaguid, byte[] reusedCredentialId) {
    super(aaguid);
    this.reusedCredentialId = reusedCredentialId.clone();
  }

  @Override
  public MakeCredentialResponse makeCredential(MakeCredentialRequest request, RegistrationEmulationOption option) {
    request.setExcludeCredentialDescriptorList(List.of());
    MakeCredentialResponse response = super.makeCredential(request, option);
    AuthenticatorData<RegistrationExtensionAuthenticatorOutput> original =
        response.getAttestationObject().getAuthenticatorData();
    AttestedCredentialData fresh = original.getAttestedCredentialData();
    AuthenticatorData<RegistrationExtensionAuthenticatorOutput> rewritten = new AuthenticatorData<>(
        original.getRpIdHash(), original.getFlags(), original.getSignCount(),
        new AttestedCredentialData(fresh.getAaguid(), reusedCredentialId, fresh.getCOSEKey()),
        original.getExtensions());
    byte[] authenticatorData = converter.convert(rewritten);
    byte[] signedData = ByteBuffer.allocate(authenticatorData.length + request.getHash().length)
        .put(authenticatorData).put(request.getHash()).array();
    response.setAttestationObject(new AttestationObject(rewritten,
        createAttestationStatement(new AttestationStatementRequest(signedData, null, request.getHash()), option)));
    return response;
  }
}
