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
package eu.jsentinel.jcustos.webauthn;

import com.webauthn4j.converter.AuthenticatorDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput;
import com.webauthn4j.test.authenticator.webauthn.AttestationStatementRequest;
import com.webauthn4j.test.authenticator.webauthn.MakeCredentialRequest;
import com.webauthn4j.test.authenticator.webauthn.MakeCredentialResponse;
import com.webauthn4j.test.authenticator.webauthn.PackedAuthenticator;
import com.webauthn4j.test.client.RegistrationEmulationOption;

import java.nio.ByteBuffer;

/**
 * The packed model authenticator of webauthn4j-test, turned into a synchronised passkey: it
 * sets the backup-eligible and backup-state flags (BE, BS) and signs the attestation over the
 * changed authenticator data, so the response is genuine for such a passkey. The emulator
 * itself has no switch for these flags.
 */
final class SyncedPasskeyAuthenticator extends PackedAuthenticator {

  private final AuthenticatorDataConverter converter = new AuthenticatorDataConverter(new ObjectConverter());

  SyncedPasskeyAuthenticator(AAGUID aaguid) {
    super(aaguid);
  }

  @Override
  public MakeCredentialResponse makeCredential(MakeCredentialRequest request, RegistrationEmulationOption option) {
    MakeCredentialResponse response = super.makeCredential(request, option);
    AuthenticatorData<RegistrationExtensionAuthenticatorOutput> original =
        response.getAttestationObject().getAuthenticatorData();
    byte flags = (byte) (original.getFlags() | AuthenticatorData.BIT_BE | AuthenticatorData.BIT_BS);
    AuthenticatorData<RegistrationExtensionAuthenticatorOutput> synced = new AuthenticatorData<>(
        original.getRpIdHash(), flags, original.getSignCount(), original.getAttestedCredentialData(),
        original.getExtensions());
    byte[] authenticatorData = converter.convert(synced);
    byte[] signedData = ByteBuffer.allocate(authenticatorData.length + request.getHash().length)
        .put(authenticatorData).put(request.getHash()).array();
    response.setAttestationObject(new AttestationObject(synced,
        createAttestationStatement(new AttestationStatementRequest(signedData, null, request.getHash()), option)));
    return response;
  }
}
