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

import static java.util.Objects.requireNonNull;

/**
 * Emitted by {@code accountlifecycle.EmailVerificationService} for a refused request for a
 * verification link or a refused verification, with the structural reason (ER07-B, CWE-778,
 * CWE-223). Up to 00.85.00 these refusals were not audited, so trying guessed, expired, spent or
 * displaced links and flooding the request into the throttle left no trace.
 *
 * <p>The adapter answers every refusal with the same generic response (CWE-203, CWE-209); the
 * differentiated reason is recorded here. Bounded like {@link PasswordResetRejected} (CWE-779):
 * the service publishes at most one event per reason, subject and token and second, and
 * {@link #refusals()} records how many refusals the event stands for.</p>
 *
 * <p>Neither the plain token nor the address is carried; {@link #tokenHash()} is the
 * deterministic hash the store keeps.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId subject of the link once a stored record was found, the subject of the
 *                  request for a refused request; empty when the presented token names no
 *                  record and for the aggregate of keys beyond the bound of the throttle;
 *                  {@code null} is stored as the empty string
 * @param tokenHash hash of the link once a stored record was found; empty otherwise;
 *                  {@code null} is stored as the empty string
 * @param reason    why the request or the verification was refused; non-null
 * @param refusals  refusals the event stands for; at least one
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmailVerificationRejected(
    Instant timestamp,
    String subjectId,
    String tokenHash,
    Reason reason,
    int refusals
) implements AuditEvent {

  /**
   * Why a request for a verification link or a verification was refused.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** The throttle refused the request for a link. */
    THROTTLED,
    /** The token store is full of other open links; no link was issued. */
    CAPACITY_EXCEEDED,
    /** The presented token is blank or cannot be read. */
    MALFORMED_TOKEN,
    /** No link of this service's tenant has the presented token. */
    UNKNOWN_TOKEN,
    /** The link expired. */
    EXPIRED,
    /** The link was used before (replay signal). */
    ALREADY_USED,
    /**
     * The link was displaced by a newer link of the subject, retired by the verification with
     * another link of the subject, or retired by the application.
     */
    RETIRED,
    /**
     * The link confirms an address that is no longer the account's address, or the check of
     * the address failed; the link stays open (SC039, CWE-863, CWE-640).
     *
     * @since 00.87.00
     */
    ADDRESS_CHANGED
  }

  /** Validates the record components. */
  public EmailVerificationRejected {
    requireNonNull(timestamp, "timestamp must not be null");
    requireNonNull(reason, "reason must not be null");
    subjectId = subjectId == null ? "" : subjectId;
    tokenHash = tokenHash == null ? "" : tokenHash;
    if (refusals < 1) {
      throw new IllegalArgumentException("refusals must be >= 1, was " + refusals);
    }
  }

  /**
   * A single refusal.
   *
   * @param timestamp UTC creation time; non-null
   * @param subjectId subject; see the record description
   * @param tokenHash hash of the link; see the record description
   * @param reason    why the request or the verification was refused; non-null
   */
  public EmailVerificationRejected(Instant timestamp, String subjectId, String tokenHash,
                                   Reason reason) {
    this(timestamp, subjectId, tokenHash, reason, 1);
  }
}
