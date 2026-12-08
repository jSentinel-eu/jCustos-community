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
package eu.jsentinel.jcustos.policy.spi;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.policy.api.ResourceRef;

import static java.util.Objects.requireNonNull;

/**
 * Outcome of {@link ResourceResolverRegistry#resolveTenant(ResourceRef)}:
 * what the stored resource says about its own tenant.
 *
 * <p>SB16 (CWE-639, CWE-863): the tenant of a {@link ResourceRef} is a claim
 * made by whoever built the reference - usually the router, from a subdomain,
 * a header or the tenant of the signed-in subject - before the resource was
 * loaded. Only the resolver knows the tenant the resource is stored under.
 * The four cases keep "the resolver says so" apart from "nobody could tell":
 * <ul>
 *   <li>{@link Stored} - the resource exists and its resolver declared the
 *   tenant it is stored under through {@link ResourceResolver#tenantOf(Object)}.</li>
 *   <li>{@link NotFound} - a resolver is registered for the type, but it does
 *   not know the reference (or failed while looking it up). A tenant check
 *   denies.</li>
 *   <li>{@link NotDeclared} - the resource exists, but its resolver does not
 *   implement {@link ResourceResolver#tenantOf(Object)}.</li>
 *   <li>{@link NoResolver} - no resolver is registered for the resource type,
 *   or the registry cannot answer the question at all.</li>
 * </ul>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public sealed interface StoredTenant
    permits StoredTenant.Stored, StoredTenant.NotFound, StoredTenant.NotDeclared,
    StoredTenant.NoResolver {

  /**
   * The resource exists and is stored under {@code tenant}.
   *
   * @param tenant the tenant the resolver declared for the stored resource
   * @since 00.84.30
   */
  record Stored(TenantId tenant) implements StoredTenant {

    /**
     * Validates the component.
     *
     * @param tenant the stored tenant; never {@code null}
     */
    public Stored {
      requireNonNull(tenant, "tenant must not be null");
    }
  }

  /**
   * A resolver is registered for the resource type, but it does not know the
   * referenced resource in the referenced tenant.
   *
   * @since 00.84.30
   */
  record NotFound() implements StoredTenant {
  }

  /**
   * The resource exists, but its resolver does not declare a stored tenant.
   *
   * @since 00.84.30
   */
  record NotDeclared() implements StoredTenant {
  }

  /**
   * No resolver is registered for the resource type.
   *
   * @since 00.84.30
   */
  record NoResolver() implements StoredTenant {
  }

  /**
   * Shorthand for {@code new Stored(tenant)}.
   *
   * @param tenant the stored tenant; never {@code null}
   * @return the {@link Stored} outcome
   */
  static StoredTenant stored(TenantId tenant) {
    return new Stored(tenant);
  }

  /**
   * Shorthand for {@code new NotFound()}.
   *
   * @return the {@link NotFound} outcome
   */
  static StoredTenant notFound() {
    return new NotFound();
  }

  /**
   * Shorthand for {@code new NotDeclared()}.
   *
   * @return the {@link NotDeclared} outcome
   */
  static StoredTenant notDeclared() {
    return new NotDeclared();
  }

  /**
   * Shorthand for {@code new NoResolver()}.
   *
   * @return the {@link NoResolver} outcome
   */
  static StoredTenant noResolver() {
    return new NoResolver();
  }
}
