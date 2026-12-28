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
import eu.jsentinel.jcustos.credential.store.CredentialStatus;

import java.time.Instant;
import java.util.Objects;

/**
 * One emergency mass status change ran under an operator-declared override (SL037, CWE-778).
 *
 * <p>{@code MassCredentialStatusChange.forceAllToStatus} publishes one
 * {@link CredentialStatusChanged} per credential it moved, carrying the incident id and the
 * reason code only, and then this summary once per run. The summary carries what the per-account
 * events do not: who authorised the run ({@code authorisedBy}), the declared window of the
 * override and the outcome counts. A review therefore attributes every mass change to an operator
 * and can tell a run inside the window from the reuse of an old override - since 00.87.00 a run
 * outside the window is refused before any status changes and publishes nothing.</p>
 *
 * <p>{@code authorisedBy} is the value the caller put into the override, not an authenticated
 * identity. The free-text components {@code incidentId} and {@code authorisedBy} are scrubbed of
 * line and field separators and cut to {@value LogFieldScrubber#MAX_BOUNDED_LENGTH} characters
 * ({@link LogFieldScrubber#scrubAndBound(String)}, CWE-117, CWE-779).</p>
 *
 * @param timestamp          UTC time of the run - the instant every
 *                           {@link CredentialStatusChanged} of the run carries; non-null
 * @param incidentId         the incident id of the override; non-blank, scrubbed and bounded
 * @param reason             the reason code of the override ({@code Reason.name()}); non-blank
 * @param authorisedBy       the operator subject id that authorised the override; non-blank,
 *                           scrubbed and bounded
 * @param effectiveFrom      start of the declared override window (inclusive); non-null
 * @param effectiveTo        end of the declared override window (exclusive); non-null
 * @param targetStatus       the status the run moved credentials to; non-null
 * @param changed            credentials moved to {@code targetStatus}
 * @param alreadyAtTarget    credentials already at {@code targetStatus}
 * @param notFound           usernames without a credential (or blank)
 * @param stale              credentials whose status changed concurrently
 * @param rotationRequired   credentials left alone because their compromised secret was not
 *                           replaced yet (JS-SEC-161)
 * @param auditFailures      per-credential events of the run the audit sink refused
 * @param revocationFailures changes after which revocation or reset-link retirement failed
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record CredentialMassStatusChanged(
    Instant timestamp,
    String incidentId,
    String reason,
    String authorisedBy,
    Instant effectiveFrom,
    Instant effectiveTo,
    CredentialStatus targetStatus,
    int changed,
    int alreadyAtTarget,
    int notFound,
    int stale,
    int rotationRequired,
    int auditFailures,
    int revocationFailures
) implements AuditEvent {

  /** Validates the components, scrubs and bounds the free-text ones. */
  public CredentialMassStatusChanged {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    incidentId = LogFieldScrubber.scrubAndBound(
        AuditValues.requireNonBlank(incidentId, "incidentId"));
    reason = LogFieldScrubber.scrubAndBound(AuditValues.requireNonBlank(reason, "reason"));
    authorisedBy = LogFieldScrubber.scrubAndBound(
        AuditValues.requireNonBlank(authorisedBy, "authorisedBy"));
    Objects.requireNonNull(effectiveFrom, "effectiveFrom must not be null");
    Objects.requireNonNull(effectiveTo, "effectiveTo must not be null");
    Objects.requireNonNull(targetStatus, "targetStatus must not be null");
    AuditValues.requireAtLeast(changed, 0, "changed");
    AuditValues.requireAtLeast(alreadyAtTarget, 0, "alreadyAtTarget");
    AuditValues.requireAtLeast(notFound, 0, "notFound");
    AuditValues.requireAtLeast(stale, 0, "stale");
    AuditValues.requireAtLeast(rotationRequired, 0, "rotationRequired");
    AuditValues.requireAtLeast(auditFailures, 0, "auditFailures");
    AuditValues.requireAtLeast(revocationFailures, 0, "revocationFailures");
  }
}
