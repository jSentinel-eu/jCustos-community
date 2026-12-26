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

/**
 * A set-up of the first administrator presented a <em>valid</em> bootstrap
 * token and was rejected all the same (SL001, CWE-778, CWE-223): the requested
 * user name is not allowed, the password failed the policy, or the password
 * could not be hashed or the administrator not be persisted.
 * <p>
 * Published by {@code InitialAdminBootstrapService}. Until 00.87.00 these
 * attempts left no audit event at all, so somebody holding the valid token
 * could probe the set-up endpoint without a trace until the attempt succeeded.
 * A rejected <em>token</em> is reported as {@link BootstrapTokenRejected}
 * instead (decision SL001-D1): this event means that the caller knows the
 * token and deserves the stronger alert.
 * <p>
 * Neither the user name nor the password is part of the event.
 *
 * @param timestamp     UTC creation time, never {@code null}
 * @param reason        one of {@link #REASON_INVALID_USERNAME},
 *                      {@link #REASON_PASSWORD_POLICY_VIOLATION} and
 *                      {@link #REASON_INTERNAL_ERROR}; never blank
 * @param clientAddress remote client address that submitted the set-up, or
 *                      {@code null} if not known
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record BootstrapSetupRejected(
    Instant timestamp,
    String reason,
    String clientAddress
) implements AuditEvent {

  /** The requested user name does not match the allowed pattern. */
  public static final String REASON_INVALID_USERNAME = "InvalidUsername";

  /** The password failed the configured password policy. */
  public static final String REASON_PASSWORD_POLICY_VIOLATION = "PasswordPolicyViolation";

  /** Hashing the password or persisting the administrator failed. */
  public static final String REASON_INTERNAL_ERROR = "InternalError";

  /** Validates the record components. */
  public BootstrapSetupRejected {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    reason = AuditValues.requireNonBlank(reason, "reason");
  }
}
