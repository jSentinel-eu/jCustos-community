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
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;

import java.time.Instant;

import static java.util.Objects.requireNonNull;

/**
 * Emitted by {@code PasswordChangeService} for every password change it refuses, with the
 * structural reason (SB23, CWE-778, CWE-223).
 *
 * <p>The adapter answers every refusal with the same generic response (CWE-203, CWE-209); the
 * differentiated reason is recorded here, so that guessing the current password through a stolen
 * session ({@link Reason#CURRENT_PASSWORD_REJECTED}) shows up in the audit trail. Up to 00.84.20
 * the service published nothing, although its result type promised that the reason stayed in
 * the audit trail.</p>
 *
 * <p>No password is carried - neither the current nor the proposed one. For
 * {@link Reason#NEW_PASSWORD_REJECTED} the event names the rule the proposed password broke
 * ({@link #violation()}); for every other reason that component is {@code null}.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId user name of the credential as the store names it; for
 *                  {@link Reason#NOT_FOUND} the user name of the request, scrubbed and cut to
 *                  {@link LogFieldScrubber#MAX_BOUNDED_LENGTH} characters
 *                  ({@link LogFieldScrubber#scrubAndBound(String)}); never {@code null},
 *                  {@code null} is stored as the empty string
 * @param reason    why the change was refused; non-null
 * @param violation the rule the proposed password broke for {@link Reason#NEW_PASSWORD_REJECTED},
 *                  otherwise {@code null}
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public record PasswordChangeRejected(
    Instant timestamp,
    String subjectId,
    Reason reason,
    PasswordInputViolation violation
) implements AuditEvent {

  /**
   * Why a password change was refused.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** No credential for the requested user name. */
    NOT_FOUND,
    /** The lifecycle status forbids a change (locked, compromised, disabled). */
    BLOCKED,
    /** The credential still holds a secret declared compromised; only a reset may replace it. */
    RESET_REQUIRED,
    /** The proposed password broke a rule; see {@link PasswordChangeRejected#violation()}. */
    NEW_PASSWORD_REJECTED,
    /** The supplied current password did not verify. */
    CURRENT_PASSWORD_REJECTED,
    /** A check could not be carried out - KDF limiter or compromised-password check. */
    UNAVAILABLE,
    /** The compare-and-swap on the stored hash lost against a concurrent change. */
    CONFLICT,
    /**
     * The abuse detection configured with {@code PasswordChangeService.withAbuseDetection}
     * refused the attempt before the current password was verified (SL046, CWE-307). The caller
     * receives the answer of a check that could not be carried out.
     *
     * @since 00.87.00
     */
    THROTTLED
  }

  /** Validates the record components. */
  public PasswordChangeRejected {
    requireNonNull(timestamp, "timestamp must not be null");
    requireNonNull(reason, "reason must not be null");
    subjectId = subjectId == null ? "" : subjectId;
    if (reason == Reason.NEW_PASSWORD_REJECTED) {
      requireNonNull(violation, "violation must not be null for NEW_PASSWORD_REJECTED");
    } else if (violation != null) {
      throw new IllegalArgumentException("violation is only allowed for NEW_PASSWORD_REJECTED");
    }
  }

  /**
   * A refusal for any reason but {@link Reason#NEW_PASSWORD_REJECTED}.
   *
   * @param timestamp UTC creation time; non-null
   * @param subjectId user name of the credential; see the record description
   * @param reason    why the change was refused; non-null, not {@code NEW_PASSWORD_REJECTED}
   */
  public PasswordChangeRejected(Instant timestamp, String subjectId, Reason reason) {
    this(timestamp, subjectId, reason, null);
  }
}
