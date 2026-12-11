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
 * Emitted by {@code credential.reset.PasswordResetService} for a refused reset request or a
 * failed consume of a reset link, with the structural reason (SB23, CWE-778, CWE-223).
 *
 * <p>The adapter answers every refusal with the same generic response (CWE-203, CWE-209); the
 * differentiated reason is recorded here. Up to 00.84.20 only the two successful steps
 * ({@link PasswordResetRequested}, {@link PasswordResetCompleted}) were published, so probing user
 * names, flooding the request endpoint into the throttle and trying guessed, expired or spent
 * links left no trace.</p>
 *
 * <p>Bounded (CWE-779): a reset request needs no authentication, so the service publishes at
 * most one event per reason, account and selector and second; {@link #refusals()} records how
 * many refusals the event stands for - those counted since the previous event of the same key,
 * including the one that publishes it. See {@code PasswordResetService} for when held-back counts
 * are published.</p>
 *
 * <p>Neither the verifier, the wire token nor any password is carried; {@link #selector()} is
 * the public half of the link only.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId user name of the credential as the store names it once a record was found;
 *                  for {@link Reason#UNKNOWN_USER} and a {@link Reason#THROTTLED} request the user
 *                  name of the request, scrubbed and cut to
 *                  {@link LogFieldScrubber#MAX_BOUNDED_LENGTH} characters; empty when the request
 *                  names no account (a malformed link, an unknown selector) and for the
 *                  aggregate of keys beyond the bound of the throttle; {@code null} is stored as
 *                  the empty string
 * @param selector  public selector of the link, scrubbed and bounded when no record carries it;
 *                  empty for a request that carries no link or a link that could not be parsed;
 *                  {@code null} is stored as the empty string
 * @param reason    why the request or the consume was refused; non-null
 * @param refusals  refusals the event stands for; at least one
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public record PasswordResetRejected(
    Instant timestamp,
    String subjectId,
    String selector,
    Reason reason,
    int refusals
) implements AuditEvent {

  /**
   * Why a reset request or the consume of a reset link was refused.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** The throttle refused the request. */
    THROTTLED,
    /** No credential for the requested user name. */
    UNKNOWN_USER,
    /** The credential is disabled; a reset link must not re-enable it. */
    ACCOUNT_DISABLED,
    /** The wire token could not be parsed. */
    MALFORMED_TOKEN,
    /** No link with this selector was issued. */
    UNKNOWN_SELECTOR,
    /** The link expired. */
    EXPIRED,
    /** The link is no longer open - consumed or retired. */
    NOT_ISSUED,
    /** The verifier did not match the stored digest. */
    VERIFIER_MISMATCH,
    /** The new password broke a rule of the input policy. */
    NEW_PASSWORD_REJECTED,
    /** The new password is the stored one (SB22). */
    SAME_AS_CURRENT,
    /** The compromised-password check listed the new password. */
    COMPROMISED_PASSWORD,
    /** A check could not be carried out - KDF limiter or compromised-password check. */
    UNAVAILABLE,
    /** The credential of the link no longer exists. */
    CREDENTIAL_MISSING,
    /** The credential is disabled or compromised and may not be reset through this link. */
    CREDENTIAL_STATE,
    /** A concurrent consume claimed the link first. */
    CLAIM_LOST,
    /** The compare-and-swap on the stored hash lost against a concurrent change. */
    UPDATE_CONFLICT,
    /**
     * The reset-token store is full of other open links and the account holds none it could
     * give up, so no link was issued (NB04-1, CWE-770). Until 00.85.00 the request failed with
     * an {@link IllegalStateException} carrying the store's capacity-exceeded code instead; the
     * caller now receives the same answer as for every other refusal (CWE-203).
     *
     * @since 00.85.00
     */
    CAPACITY_EXCEEDED
  }

  /** Validates the record components. */
  public PasswordResetRejected {
    requireNonNull(timestamp, "timestamp must not be null");
    requireNonNull(reason, "reason must not be null");
    subjectId = subjectId == null ? "" : subjectId;
    selector = selector == null ? "" : selector;
    if (refusals < 1) {
      throw new IllegalArgumentException("refusals must be >= 1, was " + refusals);
    }
  }

  /**
   * A single refusal.
   *
   * @param timestamp UTC creation time; non-null
   * @param subjectId user name; see the record description
   * @param selector  public selector of the link; see the record description
   * @param reason    why the request or the consume was refused; non-null
   */
  public PasswordResetRejected(Instant timestamp, String subjectId, String selector,
                               Reason reason) {
    this(timestamp, subjectId, selector, reason, 1);
  }
}
