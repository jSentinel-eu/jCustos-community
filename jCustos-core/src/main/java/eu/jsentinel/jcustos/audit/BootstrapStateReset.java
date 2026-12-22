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
 * The durable bootstrap state of a tenant was reset, which re-opens the
 * set-up of the initial administrator for that tenant (ER38, decision
 * ER38-D3). Published by
 * {@code StoreBackedBootstrapStateService.reset()}; expected only as a
 * deliberate operator step, for example during recovery. Any other occurrence
 * deserves an alert: whoever presents the next bootstrap token can create an
 * administrator.
 *
 * @param timestamp     UTC time of the reset, never {@code null}
 * @param tenant        identifier of the tenant whose state was reset,
 *                      never blank
 * @param recordRemoved {@code true} when a recorded state was removed,
 *                      {@code false} when none existed
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record BootstrapStateReset(
    Instant timestamp,
    String tenant,
    boolean recordRemoved
) implements AuditEvent {

  /** Validates the record components. */
  public BootstrapStateReset {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    tenant = AuditValues.requireNonBlank(tenant, "tenant");
  }
}
