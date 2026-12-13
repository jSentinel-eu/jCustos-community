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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;
import java.util.SequencedMap;

/**
 * An account does not meet the security-key rule of its roles: the role is withheld or the
 * sign-in refused (Architecture 5.3, 5.5, 5.6).
 *
 * <p>Audit level: Warning. Part of the security-key, TOTP and federation records of 00.86.00
 * that share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no
 * raw credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param role the role concerned, or {@code null} when the combination of roles is at fault
 * @param reason why the rule is not met; non-null
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyRequirementUnmet(
    Instant timestamp,
    String subjectId,
    String role,
    Reason reason,
    String sessionRef
) implements MultiFactorAuditEvent {

  /**
   * Why the {@link SecurityKeyRequirementUnmet} event was recorded.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** The enrolment period is running and no key is registered yet. */
    ENROLMENT_PENDING,
    /** Fewer keys than the rule's minimum are registered. */
    UNDER_PROVISIONED,
    /** The enrolment period has ended without the keys the rule needs. */
    ENROLMENT_OVERDUE,
    /** The rule does not allow the sign-in mode used, for example a passwordless sign-in. */
    MODE_NOT_ALLOWED,
    /** The rules of the account's roles cannot be merged; the sign-in fails closed. */
    POLICY_CONFLICT,
    /**
     * The account holds what the rule demands, but the session has not proved it - for example
     * a session that signed in with the password before the keys were registered. The role stays
     * withheld until a step-up or a new sign-in with an accepted factor (Architecture 5.5).
     */
    PROOF_MISSING
  }

  /** Validates the record components. */
  public SecurityKeyRequirementUnmet {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    role = AuditValues.blankToNull(role);
    Objects.requireNonNull(reason, "reason must not be null");
    sessionRef = AuditValues.sessionRef(sessionRef);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("role", role)
        .put("reason", reason)
        .put("sessionRef", sessionRef)
        .build();
  }
}
