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

import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The view of a consumed ceremony that {@link WebAuthnCeremonies} verifies a response against
 * (Architecture 3.5): the challenge and everything it is bound to. Built by
 * {@link DefaultWebAuthnCeremonyService} from the record of the ceremony store, which has
 * already checked single use, expiry and binding. Never leaves the module.
 *
 * @param kind          what the challenge was issued for
 * @param challenge     32 random bytes
 * @param bindingDigest SHA-256 of the session or transaction key
 * @param origin        the configured origin of the ceremony's binding in its canonical form -
 *                      the only origin a browser response may be signed on (SC052, CWE-346)
 * @param expiresAt     end of validity
 * @param userHandle    the account, absent for passwordless sign-in
 * @param acceptedKeys  key class of a registration; {@code null} for an assertion
 * @param userVerification UV requirement
 * @param credentialIds excluded keys (registration) or allowed keys (second factor)
 */
record PendingCeremony(CeremonyKind kind,
                       byte[] challenge,
                       byte[] bindingDigest,
                       String origin,
                       Instant expiresAt,
                       Optional<UserHandle> userHandle,
                       AcceptedKeyClass acceptedKeys,
                       UserVerification userVerification,
                       Set<CredentialId> credentialIds) {

  PendingCeremony {
    Objects.requireNonNull(kind, "kind must not be null");
    Objects.requireNonNull(challenge, "challenge must not be null");
    Objects.requireNonNull(bindingDigest, "bindingDigest must not be null");
    Objects.requireNonNull(origin, "origin must not be null");
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(userVerification, "userVerification must not be null");
    Objects.requireNonNull(credentialIds, "credentialIds must not be null");
    if (kind == CeremonyKind.REGISTRATION) {
      Objects.requireNonNull(acceptedKeys, "a registration needs the accepted key class");
    }
    challenge = challenge.clone();
    bindingDigest = bindingDigest.clone();
    credentialIds = Set.copyOf(credentialIds);
  }

  @Override
  public byte[] challenge() {
    return challenge.clone();
  }

  /** A fresh copy of the binding digest, like {@link #challenge()} (CWE-495, SC050). */
  @Override
  public byte[] bindingDigest() {
    return bindingDigest.clone();
  }

  @Override
  public String toString() {
    return "PendingCeremony[kind=" + kind + ", expiresAt=" + expiresAt + "]";
  }
}
