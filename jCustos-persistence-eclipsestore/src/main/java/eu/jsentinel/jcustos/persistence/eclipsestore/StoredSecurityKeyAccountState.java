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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * A {@link SecurityKeyAccountState} as it is stored in {@code Tables.securityKeyAccountStates}
 * (00.86.00, S7). Plain components only, like {@link StoredWebAuthnCredential}: the mode by its
 * constant name, absent values as {@code null}.
 *
 * <p>A stored type: its name and its components are part of the stored format. The user handle
 * is copied on the way in and out; {@link #toString()} does not show it.</p>
 *
 * @param tenant                 the tenant value
 * @param subject                the subject value
 * @param rpId                   the RP ID
 * @param userHandle             the account's user handle
 * @param preferredMode          the name of the {@link SecurityKeyMode} constant, or
 *                               {@code null}
 * @param passwordSignInDisabled the password sign-in is switched off
 * @param requirementSince       since when a requirement applies, or {@code null}
 * @param enrolmentDeadline      the end of the enrolment period, or {@code null}
 * @param recoveryGeneration     the generation of the recovery codes
 * @param version                the version for compare-and-set
 */
record StoredSecurityKeyAccountState(String tenant, String subject, String rpId,
                                     byte[] userHandle, String preferredMode,
                                     boolean passwordSignInDisabled, Instant requirementSince,
                                     Instant enrolmentDeadline, long recoveryGeneration,
                                     long version) {

  /** Copies the user handle. */
  StoredSecurityKeyAccountState {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(rpId, "rpId");
    userHandle = Objects.requireNonNull(userHandle, "userHandle").clone();
  }

  /**
   * The stored form of a state.
   *
   * @param state the state; non-null
   * @return the stored form
   */
  static StoredSecurityKeyAccountState of(SecurityKeyAccountState state) {
    return new StoredSecurityKeyAccountState(state.tenant().value(), state.subject().value(),
        state.rpId(), state.userHandle().bytes(),
        state.preferredMode().map(Enum::name).orElse(null), state.passwordSignInDisabled(),
        state.requirementSince().orElse(null), state.enrolmentDeadline().orElse(null),
        state.recoveryGeneration(), state.version());
  }

  /**
   * The state of the store interface, validated again by the core constructors.
   *
   * @return the state
   */
  SecurityKeyAccountState toState() {
    return new SecurityKeyAccountState(new TenantId(tenant), new SubjectId(subject), rpId,
        new UserHandle(userHandle), Optional.ofNullable(preferredMode).map(SecurityKeyMode::valueOf),
        passwordSignInDisabled, Optional.ofNullable(requirementSince),
        Optional.ofNullable(enrolmentDeadline), recoveryGeneration, version);
  }

  @Override
  public byte[] userHandle() {
    return userHandle.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof StoredSecurityKeyAccountState that && toState().equals(that.toState());
  }

  @Override
  public int hashCode() {
    return toState().hashCode();
  }

  @Override
  public String toString() {
    return "StoredSecurityKeyAccountState[tenant=" + tenant + ", subject=" + subject + ", rpId="
        + rpId + ", passwordSignInDisabled=" + passwordSignInDisabled + ", recoveryGeneration="
        + recoveryGeneration + ", version=" + version + "]";
  }
}
