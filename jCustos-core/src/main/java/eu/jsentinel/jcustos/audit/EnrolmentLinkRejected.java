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
 * A presented enrolment link was refused (Architecture 5.8).
 *
 * <p>Audit level: Warning. Part of the security-key, TOTP and federation records of 00.86.00
 * that share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no
 * raw credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned, or {@code null} when it could not be determined; a
 *                  blank value is stored as {@code null}
 * @param selector the selector of the link once it could be read, or {@code null}
 * @param reason why the link was refused; non-null
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @param refusals refusals the event stands for (bounded audit, CWE-779); at least one
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EnrolmentLinkRejected(
    Instant timestamp,
    String subjectId,
    String selector,
    Reason reason,
    String sessionRef,
    int refusals
) implements MultiFactorAuditEvent {

  /**
   * Why the {@link EnrolmentLinkRejected} event was recorded.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** The presented link cannot be read. */
    MALFORMED,
    /** No link has the presented selector, or the secret does not match. */
    UNKNOWN,
    /** The link expired. */
    EXPIRED,
    /** The link was redeemed before (replay signal). */
    ALREADY_USED,
    /** A newer link of the account displaced it. */
    RETIRED,
    /**
     * The account has a usable password and the password presented with the link was wrong
     * (open point 10).
     */
    PASSWORD_MISMATCH,
    /** The attempt limit of the enrolment-link path refused the attempt. */
    THROTTLED,
    /**
     * The account may not sign in - locked, disabled or compromised - so its link is refused
     * (the sign-in gate of every path but the password, Architecture 5.9).
     */
    ACCOUNT_REFUSED
  }

  /** Validates the record components. */
  public EnrolmentLinkRejected {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.blankToNull(subjectId);
    selector = AuditValues.blankToNull(selector);
    Objects.requireNonNull(reason, "reason must not be null");
    sessionRef = AuditValues.sessionRef(sessionRef);
    AuditValues.requireAtLeast(refusals, 1, "refusals");
  }

  /**
   * A single refusal.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param selector see the record description
   * @param reason see the record description
   * @param sessionRef see the record description
   */
  public EnrolmentLinkRejected(
      Instant timestamp,
      String subjectId,
      String selector,
      Reason reason,
      String sessionRef) {
    this(timestamp, subjectId, selector, reason, sessionRef, 1);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("selector", selector)
        .put("reason", reason)
        .put("sessionRef", sessionRef)
        .put("refusals", refusals)
        .build();
  }
}
