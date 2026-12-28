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
 * An emergency access attempt was refused (Architecture 8).
 *
 * <p>Audit level: Alarm. Part of the security-key, TOTP and federation records of 00.86.00 that
 * share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no raw
 * credential id and no plain token.</p>
 *
 * <p>A refusal of the host command ({@code jcustos-admin emergency-enrolment}) runs outside any
 * web session or request, so it has neither a {@code sessionRef} nor a correlation id. As in
 * {@link EmergencyAccessIssued}, the {@code host} takes their place: the attempt counter and the
 * lock-out are kept per tenant and host, and the host is what ties the refusals of one node to
 * each other and to its lock-out. Beside it the record names the account the operator asked
 * for ({@code requestedAccount}) - on every refusal of the host command, also before the PUK is
 * checked and when no such account exists. It is the operator's claim, not a resolved account;
 * {@code subjectId} keeps naming a resolved account only (SC066, since 00.87.00). Refusals of
 * the redemption in the web path carry their {@code sessionRef} and neither of the two.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the resolved account concerned, or {@code null} when no account was resolved
 *                  (yet); a blank value is stored as {@code null}
 * @param reason why the attempt was refused; non-null
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @param refusals refusals the event stands for (bounded audit, CWE-779); at least one
 * @param tenant the tenant the attempt was made in, or {@code null} for a record made before
 *               00.87.00; a blank value is stored as {@code null} (SC011, since 00.87.00)
 * @param host the host the host command ran on, or {@code null} for a refusal outside the host
 *             command; it takes the place of the correlation id, as in
 *             {@link EmergencyAccessIssued}; a blank value is stored as {@code null} (SC066,
 *             since 00.87.00)
 * @param requestedAccount the account name the operator gave, as a claim of the operator, not a
 *                         resolved account; control and format characters are replaced and the
 *                         value is cut to {@value LogFieldScrubber#MAX_BOUNDED_LENGTH}
 *                         characters; {@code null} when none was given (SC066, since 00.87.00)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyAccessRejected(
    Instant timestamp,
    String subjectId,
    Reason reason,
    String sessionRef,
    int refusals,
    String tenant,
    String host,
    String requestedAccount
) implements MultiFactorAuditEvent {

  /**
   * Why the {@link EmergencyAccessRejected} event was recorded.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** The presented PUK or link cannot be read. */
    MALFORMED,
    /** The PUK does not match. */
    PUK_INVALID,
    /** The account holds no role with a hardware requirement and administration permission. */
    NOT_ELIGIBLE,
    /** The attempt limit of the host refused the attempt. */
    THROTTLED,
    /** No emergency link has the presented selector, or the secret does not match. */
    LINK_UNKNOWN,
    /** The emergency link expired. */
    LINK_EXPIRED,
    /** The emergency link was redeemed before (replay signal). */
    LINK_ALREADY_USED,
    /** The password presented with the emergency link is missing or does not match. */
    PASSWORD_INVALID,
    /** The sign-in gate refused the account of the emergency link (locked, disabled, ...). */
    ACCOUNT_REFUSED,
    /** The emergency link was replaced by a newer link of the same account. */
    LINK_RETIRED,
    /**
     * The PUK was correct and has been replaced, but the enrolment link could not be issued; the
     * replacement PUK was shown to the operator.
     */
    LINK_FAILED,
    /**
     * The PUK was correct, but whether it was replaced is unknown, because the store failed
     * while writing; the candidate PUK was shown to the operator beside the old one.
     */
    PUK_UNCERTAIN,
    /**
     * A store, the user store, the policy, the KDF, the key revocation or the session revocation
     * could not answer, or the redemption is not configured for emergency links; nothing was
     * issued or admitted (fail closed).
     */
    UNAVAILABLE,
    /**
     * The stored PUK hash cannot be verified under the current password pipeline (a pepper key
     * removed, an algorithm or provider missing, parameters above the policy's maximum, an
     * unreadable envelope); any PUK is refused, nothing was counted as a failure (SC003).
     *
     * @since 00.87.00
     */
    PUK_UNVERIFIABLE
  }

  /** Validates the record components. */
  public EmergencyAccessRejected {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.blankToNull(subjectId);
    Objects.requireNonNull(reason, "reason must not be null");
    sessionRef = AuditValues.sessionRef(sessionRef);
    AuditValues.requireAtLeast(refusals, 1, "refusals");
    tenant = AuditValues.blankToNull(tenant);
    // SC066: the same treatment as EmergencyAccessIssued, so both records carry the same host
    host = AuditValues.blankToNull(host);
    requestedAccount = AuditValues.optionalOperatorText(requestedAccount);
  }

  /**
   * Refusals without host and requested account, the form of 00.87.00 before SC066 - used by
   * the redemption in the web path, which has a {@code sessionRef} instead.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param reason see the record description
   * @param sessionRef see the record description
   * @param refusals see the record description
   * @param tenant see the record description
   * @since 00.87.00
   */
  public EmergencyAccessRejected(
      Instant timestamp,
      String subjectId,
      Reason reason,
      String sessionRef,
      int refusals,
      String tenant) {
    this(timestamp, subjectId, reason, sessionRef, refusals, tenant, null, null);
  }

  /**
   * Refusals without a tenant, the form up to 00.86.00.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param reason see the record description
   * @param sessionRef see the record description
   * @param refusals see the record description
   */
  public EmergencyAccessRejected(
      Instant timestamp,
      String subjectId,
      Reason reason,
      String sessionRef,
      int refusals) {
    this(timestamp, subjectId, reason, sessionRef, refusals, null, null, null);
  }

  /**
   * A single refusal without a tenant, the form up to 00.86.00.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param reason see the record description
   * @param sessionRef see the record description
   */
  public EmergencyAccessRejected(
      Instant timestamp,
      String subjectId,
      Reason reason,
      String sessionRef) {
    this(timestamp, subjectId, reason, sessionRef, 1, null, null, null);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("reason", reason)
        .put("sessionRef", sessionRef)
        .put("refusals", refusals)
        // SC066: absent outside the host command, so records without them keep their fields
        .put("host", host)
        .put("requestedAccount", requestedAccount)
        // SC011: last, so that the principal stays first and the former order is kept
        .put("tenant", tenant)
        .build();
  }
}
