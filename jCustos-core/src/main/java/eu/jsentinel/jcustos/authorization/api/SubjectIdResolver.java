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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

/**
 * Maps an application's typed subject {@code U} to the
 * adapter-neutral {@link SubjectId} (and optionally to a
 * {@link TenantId}).
 * <p>
 * The framework's adapter code (Vaadin login flow, REST filters,
 * audit emit-sites) sometimes has a {@code U} value and needs to
 * derive its {@link SubjectId} — which is application-specific
 * (e.g. {@code User#username()}, {@code Account#id()}). This SPI
 * is the single hook: applications register an implementation via
 * {@code META-INF/services/eu.jsentinel.jcustos.authorization.api.SubjectIdResolver}
 * (or programmatically via
 * {@link JCustosServiceResolver#setSubjectIdResolver}) so the
 * framework can construct {@link SubjectId} from {@code U}
 * without guessing.
 *
 * <p>Used by {@code security-vaadin}'s {@code LoginView} after a
 * successful login to capture the {@code JCustosVersion}
 * snapshot into {@code VaadinJCustosVersionContext}. Without a
 * resolver, the capture is silently skipped — the
 * {@code JCustosVersionEnforcerListener} simply finds no snapshot
 * and lets every request through.
 *
 * @param <U> application user type
 */
@FunctionalInterface
public interface SubjectIdResolver<U> {

  /**
   * Returns the {@link SubjectId} for {@code subject}.
   *
   * @param subject typed user; never {@code null}
   * @return stable subject id, never {@code null}
   */
  SubjectId resolve(U subject);

  /**
   * Returns the {@link TenantId} for {@code subject}. Defaults to
   * {@link TenantId#DEFAULT} so single-tenant applications don't
   * have to override.
   * <p>
   * Multi-tenant applications must override this method (SB69): a resolver
   * written as a lambda answers {@code DEFAULT} for every subject. Since
   * 00.85.00 {@code JCustosPolicies.sameTenant(..)} treats {@code DEFAULT} as
   * a tenant that could not be established and denies; only
   * {@code JCustosPolicies.sameTenantAllowingDefault(..)}, meant for
   * single-tenant installations, accepts it. A tenant identifier taken from a
   * claim or a request is built with {@link TenantId#ofExternal(String)}.
   * <p>
   * An answer other than {@code DEFAULT} is authoritative (SC062, CWE-639):
   * since 00.87.00 {@code sameTenant(..)} denies when the subject-tenant access
   * attribute ({@code JCustosPolicies.SUBJECT_TENANT_KEY}) names another
   * tenant, with the reason
   * {@code "subject tenant attribute contradicts the resolved subject tenant"}.
   * An application that lets a person act in one of several tenants answers
   * the active tenant of the session here, after checking the membership.
   * <p>
   * Never return {@code null} (SC057, CWE-754): the consumers treat it as a tenant that cannot
   * be determined and refuse. Since 00.87.00 that includes the security-version drift check -
   * with a {@code JCustosVersionStore} registered, every Vaadin login of a subject whose tenant
   * is {@code null} is refused, and {@code JCustosVersionEnforcer} reports such a session as
   * stale; until then the snapshot was taken under {@code DEFAULT}, the version of another
   * account.
   *
   * @param subject typed user; never {@code null}
   * @return tenant scope, never {@code null}
   */
  default TenantId tenantFor(U subject) {
    return TenantId.DEFAULT;
  }
}
