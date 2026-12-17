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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;

import java.util.List;
import java.util.Objects;

/**
 * Everything the creation options of a new key are written from. Since RF12 only
 * {@link DefaultWebAuthnCeremonyService} uses it, after it has checked the precondition of
 * Architecture 5.1 (a fresh proof in the session, {@link FreshProofCheck}); the record starts
 * no ceremony by itself.
 *
 * @param bindingKey          the session id or sign-in transaction the ceremony belongs to;
 *                            only its SHA-256 digest is kept
 * @param userHandle          the account's handle at this relying party
 * @param userName            account name shown by the authenticator (WebAuthn {@code user.name})
 * @param displayName         display name shown by the authenticator
 * @param acceptedKeys        which keys are accepted; attested hardware that asks for the FIDO
 *                            Metadata Service is refused until that check is implemented
 * @param userVerification    UV requirement
 * @param discoverable        whether a discoverable credential (resident key) is required, as
 *                            needed for passwordless sign-in; otherwise it is preferred
 * @param existingCredentials keys already registered for the account; sent as
 *                            {@code excludeCredentials} and refused as duplicates
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RegistrationStart(String bindingKey,
                                UserHandle userHandle,
                                String userName,
                                String displayName,
                                AcceptedKeyClass acceptedKeys,
                                UserVerification userVerification,
                                boolean discoverable,
                                List<SecurityKeyCredential> existingCredentials) {

  public RegistrationStart {
    Objects.requireNonNull(bindingKey, "bindingKey must not be null");
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(userName, "userName must not be null");
    Objects.requireNonNull(displayName, "displayName must not be null");
    Objects.requireNonNull(acceptedKeys, "acceptedKeys must not be null");
    Objects.requireNonNull(userVerification, "userVerification must not be null");
    Objects.requireNonNull(existingCredentials, "existingCredentials must not be null");
    if (bindingKey.isBlank()) {
      throw new IllegalArgumentException("bindingKey must not be blank");
    }
    if (userName.isBlank()) {
      throw new IllegalArgumentException("userName must not be blank");
    }
    if (acceptedKeys instanceof AcceptedKeyClass.AttestedHardware hardware
        && hardware.consultMetadataService()) {
      // fail closed: the FIDO Metadata Service check is a later work package (open point 13);
      // a rule that asks for it must not be served by a ceremony that silently skips it
      throw new IllegalArgumentException("webauthn/mds-not-available: the key class asks for "
          + "the FIDO Metadata Service, which this module does not consult yet");
    }
    existingCredentials = List.copyOf(existingCredentials);
  }

  @Override
  public String toString() {
    return "RegistrationStart[userHandle=" + userHandle + ", acceptedKeys=" + acceptedKeys
        + ", userVerification=" + userVerification + ", discoverable=" + discoverable
        + ", existingCredentials=" + existingCredentials.size() + "]";
  }
}
