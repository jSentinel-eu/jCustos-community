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
package eu.jsentinel.jcustos.rest;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Optional;
import java.util.function.Function;

import static java.util.Objects.requireNonNull;

/**
 * Names the tenant of the caller of a REST request (SC013, CWE-639, CWE-668).
 *
 * <p>A {@link RestSubjectResolver} yields a {@link eu.jsentinel.jcustos.authorization.api.JCustosSubject},
 * which carries no tenant. An adapter that must keep an administrator to the administrator's own
 * tenant - {@link RestLockoutAdministrationHandler} - asks this resolver instead. A multi-tenant
 * application feeds it from its typed user, as {@link SubjectIdResolver#tenantFor} names the
 * tenant elsewhere: {@link #of(Function, SubjectIdResolver)}.
 *
 * <p>An empty answer, {@code null} or an exception counts as "no tenant": the adapter refuses
 * (fail closed). So does {@link TenantId#DEFAULT}: it is the tenant
 * {@link SubjectIdResolver#tenantFor} names for a user it does not map, and the adapter treats
 * it as unknown, as {@code JCustosPolicies.sameTenant} does (SB69). A single-tenant installation
 * chooses the adapter's explicit single-tenant scope instead.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface RestTenantResolver {

  /**
   * The tenant of the caller of {@code request}.
   *
   * @param request the request; non-null
   * @return the tenant, or empty when it cannot be established
   */
  Optional<TenantId> resolveTenant(RestRequest request);

  /**
   * A resolver that names {@link TenantId#DEFAULT} for every request - the tenant of a
   * single-tenant installation. Handed to the tenant-resolver constructor of
   * {@link RestLockoutAdministrationHandler} it refuses every caller, since that scope treats
   * the default tenant as unknown; the two-argument constructor is the single-tenant scope.
   *
   * @return the resolver
   */
  static RestTenantResolver defaultTenant() {
    return request -> Optional.of(TenantId.DEFAULT);
  }

  /**
   * A resolver that looks up the application's typed user of the request and asks
   * {@code subjects} for its tenant.
   *
   * @param user     the typed user of the request, or {@code null} when there is none; non-null
   * @param subjects the application's subject id resolver; non-null
   * @param <U>      the application's user type
   * @return the resolver
   */
  static <U> RestTenantResolver of(Function<RestRequest, U> user, SubjectIdResolver<U> subjects) {
    requireNonNull(user, "user must not be null");
    requireNonNull(subjects, "subjects must not be null");
    return request -> Optional.ofNullable(user.apply(request)).map(subjects::tenantFor);
  }
}
