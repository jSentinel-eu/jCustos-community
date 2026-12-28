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
package eu.jsentinel.jcustos.credential.webauthn.store;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * What a new ceremony is bound to besides its binding (Architecture 6.5): kind, RP ID, account,
 * user-verification requirement, accepted key class and key list.
 * {@link WebAuthnCeremonyStore#open} turns it into a {@link CeremonyRecord} with a fresh
 * challenge; the record checks the combination.
 *
 * @param kind             what the ceremony is for; non-null
 * @param rpId             the RP ID; non-blank
 * @param subject          the account; absent for a passwordless sign-in only
 * @param userHandle       the account's {@code user.id}, when known
 * @param userVerification the UV requirement; non-null
 * @param acceptedKeys     the accepted key class; for a registration only
 * @param credentialIds    the excluded keys (registration) or allowed keys (sign-in)
 * @param removalEpoch     for a registration, the {@link WebAuthnCredentialStore#removalEpoch()}
 *                         read when it started (SC048, since 00.87.00); {@code 0} otherwise
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CeremonySpec(CeremonyKind kind,
                           String rpId,
                           Optional<SubjectId> subject,
                           Optional<UserHandle> userHandle,
                           UserVerification userVerification,
                           Optional<AcceptedKeyClass> acceptedKeys,
                           Set<CredentialId> credentialIds,
                           long removalEpoch) {

  /** Validates the components and copies the key list. */
  public CeremonySpec {
    Objects.requireNonNull(kind, "kind must not be null");
    Objects.requireNonNull(rpId, "rpId must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(userVerification, "userVerification must not be null");
    Objects.requireNonNull(acceptedKeys, "acceptedKeys must not be null");
    Objects.requireNonNull(credentialIds, "credentialIds must not be null");
    credentialIds = Set.copyOf(credentialIds);
  }

  /**
   * The specification without a removal epoch ({@code 0}).
   *
   * @param kind             what the ceremony is for; non-null
   * @param rpId             the RP ID; non-blank
   * @param subject          the account; absent for a passwordless sign-in only
   * @param userHandle       the account's {@code user.id}, when known
   * @param userVerification the UV requirement; non-null
   * @param acceptedKeys     the accepted key class; for a registration only
   * @param credentialIds    the excluded keys (registration) or allowed keys (sign-in)
   */
  public CeremonySpec(CeremonyKind kind, String rpId, Optional<SubjectId> subject,
                      Optional<UserHandle> userHandle, UserVerification userVerification,
                      Optional<AcceptedKeyClass> acceptedKeys, Set<CredentialId> credentialIds) {
    this(kind, rpId, subject, userHandle, userVerification, acceptedKeys, credentialIds, 0L);
  }

  /**
   * The specification with the removal epoch of the key store, read when the registration
   * started (SC048).
   *
   * @param epoch the {@link WebAuthnCredentialStore#removalEpoch()}
   * @return the specification with {@code epoch}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public CeremonySpec withRemovalEpoch(long epoch) {
    return new CeremonySpec(kind, rpId, subject, userHandle, userVerification, acceptedKeys,
        credentialIds, epoch);
  }

  /**
   * A registration or an enrolment.
   *
   * @param kind             {@link CeremonyKind#REGISTRATION} or {@link CeremonyKind#ENROLMENT}
   * @param rpId             the RP ID
   * @param subject          the account
   * @param userHandle       the account's {@code user.id}
   * @param userVerification the UV requirement
   * @param acceptedKeys     the accepted key class
   * @param excluded         the account's registered keys, excluded from the new registration
   * @return the specification
   */
  public static CeremonySpec registration(CeremonyKind kind, String rpId, SubjectId subject,
                                          UserHandle userHandle,
                                          UserVerification userVerification,
                                          AcceptedKeyClass acceptedKeys,
                                          Set<CredentialId> excluded) {
    return new CeremonySpec(kind, rpId, Optional.of(subject), Optional.of(userHandle),
        userVerification, Optional.of(acceptedKeys), excluded);
  }

  /**
   * A second factor or a step-up for a known account.
   *
   * @param kind             {@link CeremonyKind#SECOND_FACTOR} or {@link CeremonyKind#STEP_UP}
   * @param rpId             the RP ID
   * @param subject          the account
   * @param userHandle       the account's {@code user.id}
   * @param userVerification the UV requirement
   * @param allowed          the account's usable keys
   * @return the specification
   */
  public static CeremonySpec signIn(CeremonyKind kind, String rpId, SubjectId subject,
                                    UserHandle userHandle, UserVerification userVerification,
                                    Set<CredentialId> allowed) {
    return new CeremonySpec(kind, rpId, Optional.of(subject), Optional.of(userHandle),
        userVerification, Optional.empty(), allowed);
  }

  /**
   * A passwordless sign-in: no account, no key list, user verification required.
   *
   * @param rpId the RP ID
   * @return the specification
   */
  public static CeremonySpec passwordless(String rpId) {
    return new CeremonySpec(CeremonyKind.PASSWORDLESS, rpId, Optional.empty(), Optional.empty(),
        UserVerification.REQUIRED, Optional.empty(), Set.of());
  }
}
