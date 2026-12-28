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

import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptLimit;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;

import java.time.Clock;
import java.util.Optional;

/**
 * What the host command needs of the application (00.86.00, S12): the same configuration and
 * the same data store the application runs with. The application implements it and registers
 * an {@link EmergencyAccessBackendFactory} that opens it.
 *
 * <p><strong>Data store.</strong> The command runs in a process of its own. The PUK and
 * counters ({@link #emergencyAccessStore()}, for example a {@code FileEmergencyAccessStore} in
 * the data directory) and the enrolment links ({@link #enrolmentLinks()}) must therefore be
 * persistent stores the application reads too. A store that only one process may open - an
 * embedded Eclipse Store storage, for example - is opened by the command while the application
 * is stopped; the link then waits for the restart, within its 30 minutes.</p>
 *
 * <p>{@link #close()} releases what {@link EmergencyAccessBackendFactory#open()} opened; the
 * command calls it once it has finished.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface EmergencyAccessBackend extends AutoCloseable {

  /** @return the tenant the command acts in unless {@code --tenant} names another */
  default TenantId defaultTenant() {
    return TenantId.DEFAULT;
  }

  /** @return the RP ID of the instance the links register keys for; non-blank */
  String rpId();

  /** @return the PUK and the attempt counters, persistent */
  EmergencyAccessStore emergencyAccessStore();

  /** @return the enrolment links the application redeems, persistent */
  EnrolmentLinkStore enrolmentLinks();

  /** @return the application's accounts with their effective roles and permissions */
  EmergencyAccountLookup accounts();

  /** @return the security-key policy of the application */
  SecurityKeyPolicyEvaluator securityKeyPolicy();

  /**
   * @return the password pipeline the PUK is hashed with - Argon2id with
   *     {@code jCustos-crypto-bc} is recommended; see {@link EmergencyPukHasher}
   */
  PasswordHashingService pukHashing();

  /**
   * The one audit service of the application. Enough for an application with a single tenant;
   * an application that binds its audit path per tenant overrides {@link #audit(TenantId)} as
   * well (SC011).
   *
   * @return the audit service of the application, with all its sinks
   */
  JCustosAuditService audit();

  /**
   * The audit service of the tenant the command acts in - the one given with {@code --tenant},
   * otherwise {@link #defaultTenant()}. The command resolves it for every audit record. By
   * default it is {@link #audit()}, which suits an application with a single tenant. A
   * multi-tenant application returns the tenant's own service - its
   * {@code StoreBackedJCustosAuditService}, its audit-to-bus bridge or its audit chain - and
   * never another tenant's; otherwise the emergency access of one tenant lands in the audit
   * trail of another (SC011). The records carry the tenant in their field {@code tenant} either
   * way. A service that cannot be resolved (an exception, {@code null}) is logged as
   * {@code emergency/audit-unresolved}; the alarm is raised all the same.
   *
   * @param tenant the tenant the command acts in; non-null
   * @return the audit service of that tenant, with all its sinks; non-null
   * @since 00.87.00
   */
  default JCustosAuditService audit(TenantId tenant) {
    return audit();
  }

  /** @return the alarm beyond the audit trail; none by default */
  default EmergencyAlarm alarm() {
    return EmergencyAlarm.none();
  }

  /** @return the attempt limit per host; {@link EmergencyAttemptLimit#DEFAULT} by default */
  default EmergencyAttemptLimit attemptLimit() {
    return EmergencyAttemptLimit.DEFAULT;
  }

  /** @return the time source; the UTC system clock by default */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * The URL the administrator opens to redeem a link - usually the route of the
   * {@code EnrolmentLinkView} with the token in the fragment,
   * {@code https://login.example.org/enrolment#token=<URL-encoded token>}, as
   * {@code EnrolmentLinkView.linkUrl(routeUrl, token)} of {@code jCustos-webauthn-vaadin} builds
   * it. A browser sends the fragment neither in the request line nor in a {@code Referer}. A
   * token in the query ({@code ?token=}, the form until 00.86.00) reaches the access logs of
   * every proxy and container on the way (SC090); the command line warns about such a URL.
   *
   * @param token the plain link token
   * @return the URL; empty to show the bare token
   */
  default Optional<String> enrolmentUrlOf(String token) {
    return Optional.empty();
  }

  /** Releases what was opened; does nothing by default. */
  @Override
  default void close() {
  }
}
