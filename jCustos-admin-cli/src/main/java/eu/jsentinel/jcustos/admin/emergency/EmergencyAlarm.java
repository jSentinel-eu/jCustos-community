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
package eu.jsentinel.jcustos.admin.emergency;

import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

/**
 * Raises the alarm of the emergency access beyond the audit trail (Architecture-WebAuthn 8.2
 * of 00.86.00): for example a notice to every other administrator, a page to the on-call team
 * or a webhook. The audit records themselves already reach every audit sink of the tenant's
 * audit service - the one {@link EmergencyAccessBackend#audit(TenantId)} returns for the tenant
 * the command acts in - the integrity chain included, and carry the tenant in their field
 * {@code tenant} (SC011). They become {@code CRITICAL} events of the event bus once the host runs a bus
 * and has installed the audit-to-bus bridge of {@code jCustos-events}
 * ({@code MultiFactorAuditBusBridge.install(bus)}, or {@code installResolving(...)} with
 * several tenants, with {@code jcustos.events.bus.enabled=true}; the command publishes inside
 * the {@code AuditTenant} scope of its tenant, SC022);
 * without that bridge they reach no bus subscriber. This hook is for the channels the
 * application adds.
 *
 * <p>The host command raises the alarm for every {@code EmergencyAccessIssued} and every
 * {@code EmergencyAccessRejected}. The records carry no secret - no PUK and no link token -
 * so they may be forwarded as they are. Since 00.87.00 (SC066) a refusal of the host command
 * names the host it ran on ({@code host}) and the account name the operator gave
 * ({@code requestedAccount}, a claim, not a resolved account; a name that reads as a PUK is
 * recorded as {@code <puk-shaped>}), so that the refusals of one node can be tied to each
 * other and to its attempt counter and lock-out. An alarm that throws is logged and does not
 * change the outcome of the command.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface EmergencyAlarm {

  /**
   * @param tenant the tenant of the emergency access; non-null
   * @param record the audit record; non-null
   */
  void raise(TenantId tenant, MultiFactorAuditEvent record);

  /**
   * @return an alarm that raises nothing beyond the audit trail
   */
  static EmergencyAlarm none() {
    return (tenant, record) -> { };
  }
}
