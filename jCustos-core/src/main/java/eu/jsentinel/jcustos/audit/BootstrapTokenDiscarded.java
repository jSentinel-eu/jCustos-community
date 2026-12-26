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
 * A bootstrap token was found and discarded without having been presented
 * (SL002, CWE-613, CWE-459, decision SL002-D1).
 * <p>
 * Published by {@code BootstrapStartup.initializeIfRequired} when the start
 * finds a stored token although no set-up is open any more - an administrator
 * exists, the completion has been recorded, or the mode is {@code DISABLED}.
 * Such a token outlived the set-up: invalidating it failed, the process ended
 * between creating the administrator and invalidating the token, or the
 * administrator was created by another route. Until 00.87.00 it stayed on
 * disk and became valid again once no administrator was left. The occurrence
 * deserves a look at how the set-up was completed.
 * <p>
 * The token value is never part of the event.
 *
 * @param timestamp UTC time the token was discarded, never {@code null}
 * @param reason    why it was discarded, currently always
 *                  {@link #REASON_STALE_AFTER_SETUP}; never blank
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record BootstrapTokenDiscarded(
    Instant timestamp,
    String reason
) implements AuditEvent {

  /** The token was still stored when the start found no open set-up. */
  public static final String REASON_STALE_AFTER_SETUP = "StaleAfterSetup";

  /** Validates the record components. */
  public BootstrapTokenDiscarded {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    reason = AuditValues.requireNonBlank(reason, "reason");
  }
}
