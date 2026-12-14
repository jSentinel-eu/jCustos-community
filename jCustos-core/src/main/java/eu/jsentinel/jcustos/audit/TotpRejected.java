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
 * A TOTP code was refused; the adapter shows a generic answer (TOTP concept A.5).
 *
 * <p>Audit level: Warning. Part of the security-key, TOTP and federation records of 00.86.00
 * that share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no
 * raw credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param use what the proof was meant for; {@code SECOND_FACTOR} or {@code STEP_UP}
 * @param reason why the code was refused; non-null
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @param refusals refusals the event stands for (bounded audit, CWE-779); at least one
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpRejected(
    Instant timestamp,
    String subjectId,
    ProofUse use,
    Reason reason,
    String sessionRef,
    int refusals
) implements MultiFactorAuditEvent {

  /**
   * Why the {@link TotpRejected} event was recorded.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** The presented code cannot be read. */
    MALFORMED,
    /** The code matches no time step of the window. */
    WRONG_CODE,
    /** The code matches a time step that was accepted before; counts as a failure. */
    REPLAY,
    /** The attempt limit of the TOTP path or the account status refused the attempt. */
    LOCKED,
    /** The account has no active TOTP credential. */
    NOT_ENROLLED,
    /**
     * The rule of the account accepts no TOTP, for example a role with a hardware requirement
     * granted after the enrolment; counts as a failure (T3 of 00.86.00).
     */
    NOT_ALLOWED
  }

  /** Validates the record components. */
  public TotpRejected {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    AuditValues.requireNotPasswordless(use, "use");
    Objects.requireNonNull(reason, "reason must not be null");
    sessionRef = AuditValues.sessionRef(sessionRef);
    AuditValues.requireAtLeast(refusals, 1, "refusals");
  }

  /**
   * A single refusal.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param use see the record description
   * @param reason see the record description
   * @param sessionRef see the record description
   */
  public TotpRejected(
      Instant timestamp,
      String subjectId,
      ProofUse use,
      Reason reason,
      String sessionRef) {
    this(timestamp, subjectId, use, reason, sessionRef, 1);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("use", use)
        .put("reason", reason)
        .put("sessionRef", sessionRef)
        .put("refusals", refusals)
        .build();
  }
}
