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
 * A TOTP enrolment was refused (TOTP concept A.4), or a change to an active TOTP credential:
 * its removal by the holder, or its reset by an administrator (T3 of 00.86.00). For a refused
 * reset the subject is the account concerned and the session is the administrator's.
 *
 * <p>Audit level: Warning. Part of the security-key, TOTP and federation records of 00.86.00
 * that share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no
 * raw credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param reason why the enrolment was refused; non-null
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @param refusals refusals the event stands for (bounded audit, CWE-779); at least one
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpEnrolmentRejected(
    Instant timestamp,
    String subjectId,
    Reason reason,
    String sessionRef,
    int refusals
) implements MultiFactorAuditEvent {

  /**
   * Why the {@link TotpEnrolmentRejected} event was recorded.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** The presented code or enrolment token cannot be read. */
    MALFORMED,
    /** The confirmation code does not match the new secret. */
    CODE_INVALID,
    /** No pending enrolment has the presented token. */
    ENROLMENT_UNKNOWN,
    /** The pending enrolment expired. */
    ENROLMENT_EXPIRED,
    /** The pending enrolment was completed before (replay signal). */
    ENROLMENT_ALREADY_USED,
    /** The session holds no fresh proof (step-up) to start an enrolment or to remove TOTP. */
    FRESH_PROOF_MISSING,
    /**
     * The rule of the account accepts no TOTP, for example a role with a hardware
     * requirement.
     */
    NOT_ALLOWED,
    /** The attempt limit of the TOTP path refused the attempt. */
    THROTTLED,
    /**
     * The sign-in gate refused the account during the confirmation: locked, disabled or
     * compromised (T3 of 00.86.00).
     */
    ACCOUNT_REFUSED,
    /**
     * The holder may not remove the credential: the rule of the account still demands it
     * (T3 of 00.86.00).
     */
    REMOVAL_REFUSED,
    /**
     * An administrator tried to reset their own TOTP credential; the four-eyes rule refused it
     * (T3 of 00.86.00).
     */
    RESET_SELF_REFUSED,
    /**
     * The administrator's session holds no fresh proof (step-up) for the reset (T3 of
     * 00.86.00).
     */
    RESET_FRESH_PROOF_MISSING,
    /**
     * The enrolment token was consumed with a correct code, but an administrator's reset or a
     * removal by the holder ran before the credential was activated; the enrolment is void and
     * the credential is not activated (RF09 of 00.86.00).
     */
    REMOVED_DURING_CONFIRMATION,
    /**
     * The first enrolment of an account whose required rule's enrolment period has ended (or
     * none was recorded) without a second factor: after the period a password alone no longer
     * enrols one; an administrator restores the access (SC004, Architecture 5.1).
     *
     * @since 00.87.00
     */
    ENROLMENT_OVERDUE
  }

  /** Validates the record components. */
  public TotpEnrolmentRejected {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    Objects.requireNonNull(reason, "reason must not be null");
    sessionRef = AuditValues.sessionRef(sessionRef);
    AuditValues.requireAtLeast(refusals, 1, "refusals");
  }

  /**
   * A single refusal.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param reason see the record description
   * @param sessionRef see the record description
   */
  public TotpEnrolmentRejected(
      Instant timestamp,
      String subjectId,
      Reason reason,
      String sessionRef) {
    this(timestamp, subjectId, reason, sessionRef, 1);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("reason", reason)
        .put("sessionRef", sessionRef)
        .put("refusals", refusals)
        .build();
  }
}
