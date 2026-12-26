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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.policy.api.ResourceRef;

import java.util.Map;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Lookup of {@link ResourceResolver}s by resource type and one-shot
 * {@link #resolveAttributes(ResourceRef)} pipeline for policy
 * predicates.
 * <p>
 * Discovered via {@code java.util.ServiceLoader}; consuming
 * applications register a default implementation in
 * {@code META-INF/services/eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry}.
 * If no implementation is registered, the {@code JCustosServiceResolver}
 * supplies an in-memory default into which individual
 * {@link ResourceResolver}s are registered programmatically at
 * startup.
 *
 * <p>Implementations should be thread-safe: resolver registration
 * typically happens at startup, resolution runs on every protected
 * access.
 */
@ExperimentalJCustosApi
public interface ResourceResolverRegistry {

  /**
   * Registers a resolver.
   *
   * <p>A second resolver for a {@link ResourceResolver#resourceType()} already registered
   * should be refused - with {@link IllegalStateException}, the resolver registered first
   * staying in force - not replace the first one silently (SL024, CWE-694). The in-memory
   * default refuses; the DX bootstrap reports a collision as
   * {@code policies/duplicate-resource-resolver} before it registers. Until 00.87.00 this
   * contract prescribed the replacement.
   *
   * @param resolver non-{@code null} resolver
   */
  void register(ResourceResolver<?> resolver);

  /**
   * Looks up a resolver by resource type.
   *
   * @param resourceType non-blank resource type
   * @return resolver, or empty if none is registered
   */
  Optional<ResourceResolver<?>> find(String resourceType);

  /**
   * Resolves the given reference and returns the resolver's attribute
   * map. Returns empty when no resolver is registered for the
   * resource type, or when the resolver itself returns empty for the
   * reference. Never throws on unknown types or ids, nor when the resolver
   * itself throws (ER32: implementations return empty then).
   *
   * <p>SC010 (CWE-636): empty attributes make resource predicates answer
   * {@code false}, which denies inside {@code allowIf(..)} but lets the
   * request pass inside {@code denyIf(..)}. {@code @RequiresPolicy} therefore
   * refuses a reference that a registered resolver does not resolve before the
   * policy runs ({@code eu.jsentinel.jcustos.policy.api.ResourceResolution});
   * a policy evaluated directly adds {@code PolicyBuilder.denyIfUnresolved()}.
   *
   * <p>SB16 (CWE-639): implementations resolve through
   * {@link ResourceResolver#resolve(ResourceRef)}, so the resolver sees the
   * tenant of the reference, and return empty when the resolver declares a
   * stored tenant ({@link ResourceResolver#tenantOf(Object)}) that differs
   * from {@link ResourceRef#tenant()}: such a reference does not denote the
   * resource.
   *
   * @param ref non-{@code null} reference
   * @return attribute map, or empty
   */
  Optional<Map<String, Object>> resolveAttributes(ResourceRef ref);

  /**
   * Asks the resolver of the reference's type for the tenant the referenced
   * resource is stored under (SB16, CWE-639, CWE-863).
   *
   * <p>The default works on every registry that answers {@link #find(String)}:
   * it resolves through {@link ResourceResolver#resolve(ResourceRef)} and
   * reads {@link ResourceResolver#tenantOf(Object)}. A resolver that throws
   * or answers {@code null} counts as {@link StoredTenant.NotFound}, so a
   * tenant check denies rather than falls back to the claimed tenant. The
   * WARN line for a throwing resolver names the failure by its class only and
   * carries the resource type and id scrubbed of line and field separators
   * and bounded ({@link LogFieldScrubber#scrubAndBound(String)}; RF02,
   * CWE-532, CWE-117).
   *
   * @param ref non-{@code null} reference
   * @return {@link StoredTenant.Stored} with the stored tenant,
   * {@link StoredTenant.NotFound} when the resolver does not know the
   * reference, {@link StoredTenant.NotDeclared} when the resolver does not
   * declare tenants, {@link StoredTenant.NoResolver} when no resolver is
   * registered for the type
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default StoredTenant resolveTenant(ResourceRef ref) {
    requireNonNull(ref, "ref must not be null");
    Optional<ResourceResolver<?>> resolver = find(ref.resourceType());
    if (resolver == null || resolver.isEmpty()) {
      return StoredTenant.noResolver();
    }
    return storedTenantOf(resolver.get(), ref);
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static StoredTenant storedTenantOf(ResourceResolver resolver, ResourceRef ref) {
    try {
      Optional<Object> resource = resolver.resolve(ref);
      if (resource == null || resource.isEmpty()) {
        return StoredTenant.notFound();
      }
      Optional<TenantId> tenant = resolver.tenantOf(resource.get());
      return tenant == null || tenant.isEmpty()
          ? StoredTenant.notDeclared()
          : StoredTenant.stored(tenant.get());
    } catch (RuntimeException failure) {
      // SB16: an unanswerable tenant question must deny, never fall back to the claim (cf. ER32)
      // RF02 (CWE-532, CWE-117): the resolver's message may quote a JDBC URL or credentials, and
      // the id usually comes from the request - class name only, identifiers scrubbed
      HasLogger.staticLogger().warn("ResourceResolver for type '{}' failed to resolve the stored "
              + "tenant of resource '{}' ({}); treating it as not found",
          LogFieldScrubber.scrubAndBound(ref.resourceType()),
          LogFieldScrubber.scrubAndBound(ref.resourceId()), failure.getClass().getName());
      return StoredTenant.notFound();
    }
  }
}
