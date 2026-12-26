/**
 * Copyright © 2026 Sven Ruppert (contact@sven-ruppert.com)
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
import eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;

import java.time.Instant;

import static java.util.Objects.requireNonNull;

/**
 * Emitted by {@code PasswordChangeService} and {@code PasswordResetService} for every
 * compromised-password check that gave no verdict on a new password (SL034, CWE-778, CWE-636).
 *
 * <p>Under {@link CheckFailurePolicy#ALLOW} - the policy of
 * {@code CompromisedPasswordPolicy.defaults()} - and {@link CheckFailurePolicy#WARN} the
 * password is accepted although it was never compared with the list; under
 * {@link CheckFailurePolicy#BLOCK} it is refused as "try again later". Up to 00.86.00 such a
 * change appeared in the audit trail like one that had been checked, so a checker that failed
 * for good - a blocked egress to the online service, an expired proxy credential, a rate limit
 * - stayed unnoticed for as long as it lasted.</p>
 *
 * <p>No password material is carried: neither the password, nor a hash or a hash prefix, nor
 * a response body. The tenant is not a component; a consumer reads it from
 * {@link AuditTenant#current()} where the host opened a scope.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId user name of the credential whose new password was checked, as the store
 *                  names it - or, for a change of an unknown account, the requested name
 *                  scrubbed and bounded; never {@code null}, {@code null} is stored as the
 *                  empty string
 * @param reason    why the check gave no verdict; non-null
 * @param policy    the failure policy that decided; non-null
 * @param checker   simple class name of the checker that gave no verdict - inside a composite
 *                  the first one that failed; non-null
 * @param accepted  whether the new password was let through without a verdict
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record CompromisedPasswordCheckFailed(
    Instant timestamp,
    String subjectId,
    CompromisedPasswordResult.FailureReason reason,
    CheckFailurePolicy policy,
    String checker,
    boolean accepted
) implements AuditEvent {

  /** Validates the record components. */
  public CompromisedPasswordCheckFailed {
    requireNonNull(timestamp, "timestamp must not be null");
    requireNonNull(reason, "reason must not be null");
    requireNonNull(policy, "policy must not be null");
    requireNonNull(checker, "checker must not be null");
    subjectId = subjectId == null ? "" : subjectId;
  }
}
