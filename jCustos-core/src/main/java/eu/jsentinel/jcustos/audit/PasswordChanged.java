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
 * Emitted by {@code PasswordChangeService} when a password change has replaced the stored
 * password (SB23, CWE-778).
 *
 * <p>Up to 00.84.20 a change left no audit trace at all; the only indirect one was a
 * {@link CredentialStatusChanged} when the credential had been {@code MUST_CHANGE}. A password
 * changed through a stolen session was therefore invisible in the audit trail. The event names
 * the account with the user name of the record the credential store returned, not with the
 * spelling of the request (JS-SEC-123, CWE-178), and carries no password material.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId user name of the changed credential, as the store names it; non-blank
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public record PasswordChanged(
    Instant timestamp,
    String subjectId
) implements AuditEvent {

  /** Validates the record components. */
  public PasswordChanged {
    requireNonNull(timestamp, "timestamp must not be null");
    if (subjectId == null || subjectId.isBlank()) {
      throw new IllegalArgumentException("subjectId must not be blank");
    }
  }
}
