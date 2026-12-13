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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.audit.SecurityKeyRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;

/**
 * The result of a successful {@link WebAuthnCeremonyService#finishAuthentication}
 * (Architecture 4.1): which account the key proved, with which key, and the facts the
 * assurance needs. The service has already stored the new signature counter.
 *
 * <p>Deviation from the sketch in Architecture 4.1: the key is named by its
 * {@link CredentialId} (the sketch had a {@code CredentialRef}), and {@code deviceBound} is
 * added so that {@link #toProof()} can build the {@link AuthenticationProof} without another
 * store lookup.</p>
 *
 * @param tenant       the tenant; non-null
 * @param subject      the account the key belongs to; for a passwordless sign-in the account
 *                     the key named; non-null
 * @param key          the key that signed; non-null
 * @param kind         {@link CeremonyKind#SECOND_FACTOR}, {@link CeremonyKind#PASSWORDLESS} or
 *                     {@link CeremonyKind#STEP_UP}
 * @param userVerified whether the authenticator verified the user (PIN, biometrics)
 * @param deviceBound  whether the key is device-bound (backup-eligible flag BE = 0)
 * @param at           when the assertion was verified; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record VerifiedAssertion(TenantId tenant, SubjectId subject, CredentialId key,
                                CeremonyKind kind, boolean userVerified, boolean deviceBound,
                                Instant at) {

  /**
   * Validates the components.
   *
   * @param tenant       the tenant
   * @param subject      the account
   * @param key          the key
   * @param kind         the sign-in kind
   * @param userVerified the UV flag
   * @param deviceBound  BE = 0
   * @param at           the verification time
   */
  public VerifiedAssertion {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(kind, "kind must not be null");
    Objects.requireNonNull(at, "at must not be null");
    if (kind.isRegistration()) {
      throw new IllegalArgumentException("an assertion is never a registration");
    }
  }

  /**
   * The proof this assertion adds to the session's assurance.
   *
   * @return a {@link eu.jsentinel.jcustos.authentication.assurance.ProofMethod#SECURITY_KEY}
   *         proof at {@link #at()}
   */
  public AuthenticationProof toProof() {
    return deviceBound
        ? AuthenticationProof.deviceBoundKey(at, userVerified)
        : AuthenticationProof.syncedPasskey(at, userVerified);
  }

  @Override
  public String toString() {
    return "VerifiedAssertion[tenant=" + tenant.value() + ", subject=" + subject.value()
        + ", key=" + SecurityKeyRef.of(key.bytes()) + ", kind=" + kind + ", userVerified="
        + userVerified + ", deviceBound=" + deviceBound + ", at=" + at + "]";
  }
}
