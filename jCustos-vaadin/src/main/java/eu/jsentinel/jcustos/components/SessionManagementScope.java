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
package eu.jsentinel.jcustos.components;

import com.vaadin.flow.function.SerializableSupplier;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.io.Serializable;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Which sessions a {@link SessionManagementView} lists and may revoke (SC019, CWE-639,
 * CWE-668).
 *
 * <p>{@link #currentTenant()} - the default of every constructor of the view - limits the view
 * to the tenant of the signed-in administrator, as {@link VaadinAuthenticationAssurance#boundSubject()}
 * resolves it through the registered {@code SubjectIdResolver}: the grid reads
 * {@code SessionStore.findByTenant}, and a revoke is refused unless the <em>stored</em> record
 * belongs to that tenant. When no tenant can be resolved - nobody is signed in, or the resolver
 * answers {@code null} or throws - the grid stays empty and every revoke is refused (fail
 * closed). In a single-tenant application every record and every administrator carry
 * {@link TenantId#DEFAULT}, so nothing visible changes.
 *
 * <p>{@link #allTenants()} is the explicit choice of an operator view that manages the sessions
 * of every tenant, as every view did until 00.86.00. {@link #of(SerializableSupplier)} takes the
 * tenant from the application's own lookup instead of the bound subject.
 *
 * <p>The {@link LockoutManagementView} takes the same scope (SC013): with a tenant scope its grid
 * lists the lockouts of that tenant and its Unlock handler refuses a lockout of another tenant,
 * so that both administration views of the Vaadin adapter follow one tenant rule. The lockout
 * view applies one rule more: under {@link #currentTenant()} and {@link #of(SerializableSupplier)}
 * it treats {@link TenantId#DEFAULT} - the tenant the {@code SubjectIdResolver} names for a user
 * it does not map - as unknown, as {@code JCustosPolicies.sameTenant} does (SB69), because over
 * a policy that keeps one counter for all tenants the default tenant reaches the address lockouts
 * of every tenant. {@link #currentTenantAllowingDefault()} is the explicit single-tenant scope
 * that accepts it, the counterpart of {@code JCustosPolicies.sameTenantAllowingDefault}. The
 * {@link SessionManagementView} accepts the default tenant under both (decision SC019-D1);
 * {@link #allowsDefaultTenant()} tells the scopes apart.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SessionManagementScope implements Serializable {

  private static final long serialVersionUID = 1L;

  private static final SessionManagementScope CURRENT_TENANT =
      new SessionManagementScope(false, false, SessionManagementScope::tenantOfBoundSubject);
  private static final SessionManagementScope CURRENT_TENANT_ALLOWING_DEFAULT =
      new SessionManagementScope(false, true, SessionManagementScope::tenantOfBoundSubject);
  private static final SessionManagementScope ALL_TENANTS =
      new SessionManagementScope(true, false, Optional::empty);

  private final boolean allTenants;
  private final boolean allowsDefaultTenant;
  private final SerializableSupplier<Optional<TenantId>> tenant;

  private SessionManagementScope(boolean allTenants, boolean allowsDefaultTenant,
                                 SerializableSupplier<Optional<TenantId>> tenant) {
    this.allTenants = allTenants;
    this.allowsDefaultTenant = allowsDefaultTenant;
    this.tenant = tenant;
  }

  /**
   * The tenant of the signed-in administrator; the default of the view.
   *
   * @return the scope
   */
  public static SessionManagementScope currentTenant() {
    return CURRENT_TENANT;
  }

  /**
   * The tenant of the signed-in administrator, {@link TenantId#DEFAULT} included: the explicit
   * single-tenant scope of the {@link LockoutManagementView} (SC013), which under
   * {@link #currentTenant()} treats the default tenant as unknown. Never use it in a multi-tenant
   * application, where every unmapped administrator resolves to the default tenant.
   *
   * @return the scope
   * @since 00.87.00
   */
  public static SessionManagementScope currentTenantAllowingDefault() {
    return CURRENT_TENANT_ALLOWING_DEFAULT;
  }

  /**
   * Every tenant: the view lists {@code SessionStore.findAll()} and revokes any record. Only for
   * an operator who manages every tenant.
   *
   * @return the scope
   */
  public static SessionManagementScope allTenants() {
    return ALL_TENANTS;
  }

  /**
   * The tenant the application's own lookup names, asked on every refresh and every revoke. An
   * empty answer, a {@code null} or an exception count as "no tenant": the grid stays empty and
   * revokes are refused.
   *
   * @param tenant the lookup; non-null
   * @return the scope
   */
  public static SessionManagementScope of(SerializableSupplier<Optional<TenantId>> tenant) {
    return new SessionManagementScope(false, false,
        requireNonNull(tenant, "tenant must not be null"));
  }

  /** @return {@code true} for {@link #allTenants()} */
  public boolean isAllTenants() {
    return allTenants;
  }

  /**
   * @return {@code true} for {@link #currentTenantAllowingDefault()}, the only scope in which the
   *     {@link LockoutManagementView} accepts {@link TenantId#DEFAULT} as the administrator's
   *     tenant (SC013)
   * @since 00.87.00
   */
  public boolean allowsDefaultTenant() {
    return allowsDefaultTenant;
  }

  /**
   * The tenant the view is limited to, as it stands now.
   *
   * @return the tenant; empty for {@link #allTenants()} and when no tenant can be resolved
   */
  public Optional<TenantId> tenant() {
    if (allTenants) {
      return Optional.empty();
    }
    try {
      Optional<TenantId> resolved = tenant.get();
      return resolved == null ? Optional.empty() : resolved;
    } catch (RuntimeException unresolvable) {
      return Optional.empty();
    }
  }

  private static Optional<TenantId> tenantOfBoundSubject() {
    return VaadinAuthenticationAssurance.boundSubject()
        .map(VaadinAuthenticationAssurance.BoundSubject::tenant);
  }

  private Object readResolve() {
    if (allTenants) {
      return ALL_TENANTS;
    }
    return allowsDefaultTenant ? CURRENT_TENANT_ALLOWING_DEFAULT : this;
  }

  @Override
  public String toString() {
    if (allTenants) {
      return "SessionManagementScope[allTenants]";
    }
    return allowsDefaultTenant
        ? "SessionManagementScope[tenant, default allowed]"
        : "SessionManagementScope[tenant]";
  }
}
