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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The security-key state of one account at one RP ID (Architecture 3.3 of 00.86.00): the
 * account's fixed WebAuthn {@code user.id}, the holder's choice of mode, whether the password
 * sign-in is switched off, the requirement and its enrolment deadline, and the generation of
 * the recovery codes.
 *
 * <p>The status the policy derives from it ({@code NotRequired}, {@code Satisfied},
 * {@code EnrolmentPending} …) is not stored; {@code SecurityKeyPolicyEvaluator.statusOf}
 * computes it. The account status (locked, disabled …) stays at the password record
 * (Architecture 3.4).</p>
 *
 * <p>Immutable; every {@code with…} method returns a copy with the {@linkplain #version()
 * version} increased by one, which a {@link SecurityKeyAccountStateStore} stores by
 * compare-and-set.</p>
 *
 * @param tenant                 the account's tenant; non-null
 * @param subject                the account; non-null
 * @param rpId                   the RP ID; non-blank
 * @param userHandle             the account's {@code user.id} at the RP, fixed for the life of
 *                               the state; non-null
 * @param preferredMode          the mode the holder chose where the rule allows
 *                               {@link SecurityKeyMode#EITHER}
 * @param passwordSignInDisabled the password sign-in is switched off (passwordless operation)
 * @param requirementSince       since when a requirement rule applies to the account
 * @param enrolmentDeadline      the end of the period for the first or a replacement key;
 *                               only together with {@code requirementSince}
 * @param recoveryGeneration     the current generation of the recovery codes; at least 0
 * @param version                version for compare-and-set; at least 0
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyAccountState(TenantId tenant,
                                      SubjectId subject,
                                      String rpId,
                                      UserHandle userHandle,
                                      Optional<SecurityKeyMode> preferredMode,
                                      boolean passwordSignInDisabled,
                                      Optional<Instant> requirementSince,
                                      Optional<Instant> enrolmentDeadline,
                                      long recoveryGeneration,
                                      long version) {

  /**
   * Validates the components.
   *
   * @throws IllegalArgumentException for a deadline without a requirement, or a negative
   *                                  generation or version
   */
  public SecurityKeyAccountState {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    rpId = WebAuthnCredentialRecord.requireRpId(rpId);
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(preferredMode, "preferredMode must not be null");
    Objects.requireNonNull(requirementSince, "requirementSince must not be null");
    Objects.requireNonNull(enrolmentDeadline, "enrolmentDeadline must not be null");
    if (enrolmentDeadline.isPresent() && requirementSince.isEmpty()) {
      throw new IllegalArgumentException("an enrolment deadline needs a requirement");
    }
    if (recoveryGeneration < 0) {
      throw new IllegalArgumentException("recoveryGeneration must be >= 0");
    }
    if (version < 0) {
      throw new IllegalArgumentException("version must be >= 0");
    }
  }

  /**
   * The first state of an account: no preference, password sign-in on, no requirement,
   * generation 0, version 0.
   *
   * @param tenant     the tenant; non-null
   * @param subject    the account; non-null
   * @param rpId       the RP ID; non-blank
   * @param userHandle the account's new {@code user.id}, typically
   *                   {@link UserHandle#random(java.security.SecureRandom)}; non-null
   * @return the state
   */
  public static SecurityKeyAccountState initial(TenantId tenant, SubjectId subject, String rpId,
                                                UserHandle userHandle) {
    return new SecurityKeyAccountState(tenant, subject, rpId, userHandle, Optional.empty(), false,
        Optional.empty(), Optional.empty(), 0L, 0L);
  }

  /**
   * The copy with the holder's mode.
   *
   * @param mode the mode, or empty to follow the rule's default; non-null
   * @return the copy, version increased by one
   */
  public SecurityKeyAccountState withPreferredMode(Optional<SecurityKeyMode> mode) {
    return new SecurityKeyAccountState(tenant, subject, rpId, userHandle, mode,
        passwordSignInDisabled, requirementSince, enrolmentDeadline, recoveryGeneration,
        version + 1);
  }

  /**
   * The copy with the password sign-in switched off or on again.
   *
   * @param disabled {@code true} for passwordless operation
   * @return the copy, version increased by one
   */
  public SecurityKeyAccountState withPasswordSignInDisabled(boolean disabled) {
    return new SecurityKeyAccountState(tenant, subject, rpId, userHandle, preferredMode, disabled,
        requirementSince, enrolmentDeadline, recoveryGeneration, version + 1);
  }

  /**
   * The copy with a requirement since {@code since} and its enrolment deadline.
   *
   * @param since    since when the requirement applies; non-null
   * @param deadline the end of the enrolment period; non-null, not before {@code since}
   * @return the copy, version increased by one
   */
  public SecurityKeyAccountState withRequirement(Instant since, Instant deadline) {
    Objects.requireNonNull(since, "since must not be null");
    Objects.requireNonNull(deadline, "deadline must not be null");
    if (deadline.isBefore(since)) {
      throw new IllegalArgumentException("the deadline must not be before the requirement");
    }
    return new SecurityKeyAccountState(tenant, subject, rpId, userHandle, preferredMode,
        passwordSignInDisabled, Optional.of(since), Optional.of(deadline), recoveryGeneration,
        version + 1);
  }

  /**
   * The copy without a requirement - the account no longer holds a role with one.
   *
   * @return the copy, version increased by one
   */
  public SecurityKeyAccountState withoutRequirement() {
    return new SecurityKeyAccountState(tenant, subject, rpId, userHandle, preferredMode,
        passwordSignInDisabled, Optional.empty(), Optional.empty(), recoveryGeneration,
        version + 1);
  }

  /**
   * The copy with the next generation of recovery codes; a new generation invalidates every
   * older one (Architecture 3.2).
   *
   * @return the copy with the generation and the version each increased by one
   */
  public SecurityKeyAccountState withNextRecoveryGeneration() {
    return new SecurityKeyAccountState(tenant, subject, rpId, userHandle, preferredMode,
        passwordSignInDisabled, requirementSince, enrolmentDeadline, recoveryGeneration + 1,
        version + 1);
  }

  /**
   * Whether {@code other} belongs to the same account at the same RP with the same user
   * handle.
   *
   * @param other the state to compare with; non-null
   * @return {@code true} when tenant, subject, RP ID and user handle are equal
   */
  public boolean sameAccount(SecurityKeyAccountState other) {
    Objects.requireNonNull(other, "other must not be null");
    return tenant.equals(other.tenant) && subject.equals(other.subject)
        && rpId.equals(other.rpId) && userHandle.equals(other.userHandle);
  }

  /**
   * The check every {@link SecurityKeyAccountStateStore} applies to a compare-and-set: same
   * account and user handle, version increased by exactly one, recovery generation not lower.
   *
   * @param expected the state the caller read; non-null
   * @param updated  the state the caller wants stored; non-null
   * @throws IllegalArgumentException when {@code updated} is no successor of {@code expected}
   */
  public static void requireSuccessor(SecurityKeyAccountState expected,
                                      SecurityKeyAccountState updated) {
    Objects.requireNonNull(expected, "expected must not be null");
    Objects.requireNonNull(updated, "updated must not be null");
    if (!expected.sameAccount(updated)) {
      throw new IllegalArgumentException("an update must keep the account and its user handle");
    }
    if (updated.version != expected.version + 1) {
      throw new IllegalArgumentException("an update must increase the version by exactly one");
    }
    if (updated.recoveryGeneration < expected.recoveryGeneration) {
      throw new IllegalArgumentException("the recovery generation never goes backwards");
    }
  }
}
