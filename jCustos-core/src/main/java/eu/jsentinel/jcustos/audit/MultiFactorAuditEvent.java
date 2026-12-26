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

import java.util.SequencedMap;

/**
 * The audit records of 00.86.00 for security keys and passkeys (WebAuthn), TOTP, recovery
 * codes, enrolment links, emergency access, step-up and the OIDC bridge (Architecture 6.9,
 * TOTP and bridge concept A.6 and B.1), grouped under one sealed sub-type of
 * {@link AuditEvent}.
 *
 * <p>All records of the group arrive in the same version, so an exhaustive {@code switch} over
 * {@link AuditEvent} breaks once. It can handle the whole group with a single case
 * ({@code case MultiFactorAuditEvent e -> ...}), using {@link #subjectId()} and
 * {@link #auditFields()}, or list every record; both forms are exhaustive. Records that a later
 * version adds to this group break only a {@code switch} that lists the records one by one.</p>
 *
 * <p>No record of the group carries a secret, a plain token, a raw credential id (only its
 * {@link SecurityKeyRef}) or a raw session identifier (only its {@link SessionRef}).</p>
 *
 * <p>Every record names the session or sign-in transaction it was raised in through an optional
 * {@code sessionRef} component (Architecture 6.9), except {@link EmergencyAccessIssued}, which
 * the host command raises outside any session. The correlation id is not a component: like
 * every audit record, the record receives it from {@link AuditCorrelation} through its
 * {@link AuditEnvelope} and the {@code corr=} field of {@link LoggingAuditSink}.</p>
 *
 * <p>Every component is a {@link String}, an {@link java.time.Instant}, a primitive, an
 * enumeration or a nested record, so that the tamper-evident audit chain of the Enterprise
 * Edition can canonicalise each record; an AAGUID is therefore carried as canonical UUID text
 * and not as a {@link java.util.UUID}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface MultiFactorAuditEvent extends AuditEvent
    permits SecurityKeyRegistered, SecurityKeyRegistrationRejected, SecurityKeyRemoved,
            SecurityKeySignInSucceeded, SecurityKeySignInFailed,
            SecondFactorFailedAfterPassword, SecurityKeySignCountRegressed,
            SecurityKeyRequirementAdded, SecurityKeyRequirementUnmet,
            StepUpSatisfied,
            RecoveryCodesGenerated, RecoveryCodeUsed, RecoveryCodeRejected,
            SecurityKeysReset,
            EnrolmentLinkIssued, EnrolmentLinkRedeemed, EnrolmentLinkRejected,
            EmergencyAccessIssued, EmergencyAccessRedeemed, EmergencyAccessRejected,
            TotpEnrolled, TotpEnrolmentRejected, TotpVerified, TotpRejected, TotpReset,
            FederatedStepUpSubjectMismatch {

  /**
   * The account the event is about.
   *
   * @return the subject id, or {@code null} when it could not be determined (for example a
   *     refused passwordless sign-in with an unknown key)
   */
  String subjectId();

  /**
   * The fields of the event in a fixed order, as {@link LoggingAuditSink} writes them after
   * {@code type=}: the subject first (key {@code subject}), the timestamp left out, absent values
   * left out, enumerations by name. Keys are stable; values are not yet scrubbed for a log line.
   * The sink writes the timestamp itself, as {@code ts=} after these fields (SL006, since
   * 00.87.00).
   *
   * @return an unmodifiable, ordered view of the fields; never {@code null}
   */
  SequencedMap<String, String> auditFields();
}
