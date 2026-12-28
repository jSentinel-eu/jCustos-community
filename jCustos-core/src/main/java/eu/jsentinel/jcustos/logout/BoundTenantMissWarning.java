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
package eu.jsentinel.jcustos.logout;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

/**
 * SL055: the rate-limited warning of a tenant-scoped query that meets registrations of the same
 * subject id under the tenant the registry is bound to. Those registrations were most likely
 * made through the methods without a tenant on behalf of another tenant; they are neither ended
 * nor listed for the requested tenant. The warning carries both tenants and no subject id - it
 * is personal data. Not part of the supported API.
 */
final class BoundTenantMissWarning {

  private final RateLimitedWarning warnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /**
   * Reports the case, at most once per {@link SafeAuditPublisher#WARNING_INTERVAL}.
   *
   * @param registry  the reporting registry
   * @param requested the tenant the call addressed
   * @param bound     the tenant the registry is bound to
   * @param found     the number of sessions found for the requested tenant
   * @param left      the number of sessions of the subject id under the bound tenant
   */
  void report(SubjectSessionRegistry registry, TenantId requested, TenantId bound,
              int found, int left) {
    warnings.occurred(count -> HasLogger.staticLogger().warn("{}: {} was asked for the sessions"
            + " of a subject in tenant {} and found {}, while {} session(s) of the same subject"
            + " id are registered under its own tenant {}; those are not ended or listed for"
            + " tenant {}. Register sessions with register(tenant, subject, session) for a"
            + " tenant other than {} ({} occurrence(s) so far)",
        InMemorySubjectSessionRegistry.REGISTERED_UNDER_BOUND_TENANT,
        registry.getClass().getSimpleName(), requested.value(), found, left, bound.value(),
        requested.value(), bound.value(), count));
  }

  /** The number of occurrences so far, logged or not. */
  long occurrences() {
    return warnings.occurrences();
  }
}
