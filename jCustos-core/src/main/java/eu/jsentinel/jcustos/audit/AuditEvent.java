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

import java.time.Instant;

/**
 * Sealed root of the typed security audit event hierarchy.
 * <p>
 * Each subtype is an immutable {@code record} that carries only the fields
 * meaningful for its category — there is no shared map of free-form
 * attributes. Use pattern matching ({@code switch} on {@code AuditEvent})
 * to consume events.
 * <p>
 * Every variant carries a non-{@code null} {@link #timestamp() timestamp}
 * captured at the moment the event was created.
 * <p>
 * <strong>Implementers of an exhaustive {@code switch}:</strong> 00.86.00
 * adds the sealed group {@link MultiFactorAuditEvent} (security keys, TOTP,
 * recovery codes, enrolment links, emergency access, step-up, OIDC bridge).
 * One case for the group or one case per record keeps the {@code switch}
 * exhaustive. 00.87.00 adds {@link BootstrapStateReset} (ER38) and
 * {@link CompromisedPasswordCheckFailed} (SL034), {@link LogoutIncomplete} (SL057),
 * {@link BootstrapSetupRejected} (SL001), {@link BootstrapTokenDiscarded} (SL002),
 * {@link ApiKeyIssued} and {@link ApiKeyRevoked} (SL073) and {@link CredentialMassStatusChanged}
 * (SL037), which need a case of their own.
 *
 * @see AuditSink
 */
public sealed interface AuditEvent
    permits LoginSucceeded, LoginFailed, LogoutPerformed, LogoutIncomplete,
            AccessGranted, AccessDenied, ActionDenied,
            BruteForceLimitReached,
            SessionCreated, SessionExpired, SessionInvalidated, SessionStale,
            RoleAssigned, RoleRevoked,
            UserCreated, UserDeleted,
            BootstrapAdminCreated, BootstrapTokenRejected,
            BootstrapStateReset, BootstrapSetupRejected, BootstrapTokenDiscarded,
            PolicyEvaluated, StepUpChallenged,
            PasswordResetRequested, PasswordResetCompleted,
            PasswordResetRejected,
            PasswordChanged, PasswordChangeRejected,
            CompromisedPasswordCheckFailed,
            EmailVerificationRequested, EmailVerified,
            EmailVerificationRejected,
            ApiKeyUsed, ApiKeyDenied, ApiKeyIssued, ApiKeyRevoked, TokenRotated,
            RateLimitExceeded,
            CredentialVerificationSucceeded,
            CredentialVerificationFailed,
            CredentialRehashed,
            CredentialStatusChanged,
            CredentialMassStatusChanged,
            MultiFactorAuditEvent {

  /** The UTC instant at which this event was created. Never {@code null}. */
  Instant timestamp();
}
