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
package eu.jsentinel.jcustos.policy.impl;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import static java.util.Objects.requireNonNull;

/**
 * Thread-safe in-memory {@link ResourceResolverRegistry} backed by a
 * {@link ConcurrentHashMap}. Resolvers are keyed by their
 * {@link ResourceResolver#resourceType()}; re-registering replaces
 * the previous entry.
 *
 * <p>This is the default implementation returned by
 * {@code JCustosServiceResolver.resourceResolverRegistry()} when no
 * SPI override is registered. Applications register their domain
 * resolvers into the cached instance at startup.
 *
 * <p>SB16 (CWE-639): resolution goes through
 * {@link ResourceResolver#resolve(ResourceRef)}, so a resolver sees the tenant
 * of the reference, and a reference whose tenant contradicts the tenant the
 * resolver declares for the stored resource
 * ({@link ResourceResolver#tenantOf(Object)}) resolves to nothing.
 * {@link #resolveTenant(ResourceRef)} is the inherited default of
 * {@link ResourceResolverRegistry}.
 */
@ExperimentalJCustosApi
public final class InMemoryResourceResolverRegistry implements ResourceResolverRegistry {

  private final ConcurrentMap<String, ResourceResolver<?>> resolvers = new ConcurrentHashMap<>();

  /** Creates an empty registry. */
  public InMemoryResourceResolverRegistry() {
  }

  @Override
  public void register(ResourceResolver<?> resolver) {
    requireNonNull(resolver, "resolver must not be null");
    String type = resolver.resourceType();
    if (type == null || type.isBlank()) {
      throw new IllegalArgumentException(
          "resolver.resourceType() must not be blank: " + resolver.getClass().getName());
    }
    resolvers.put(type, resolver);
  }

  @Override
  public Optional<ResourceResolver<?>> find(String resourceType) {
    if (resourceType == null) {
      return Optional.empty();
    }
    return Optional.ofNullable(resolvers.get(resourceType));
  }

  @Override
  public Optional<Map<String, Object>> resolveAttributes(ResourceRef ref) {
    requireNonNull(ref, "ref must not be null");
    ResourceResolver<?> resolver = resolvers.get(ref.resourceType());
    if (resolver == null) {
      return Optional.empty();
    }
    return resolveAttributesOf(resolver, ref);
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static Optional<Map<String, Object>> resolveAttributesOf(
      ResourceResolver resolver, ResourceRef ref) {
    // SB16: the resolver gets the whole reference, tenant included
    Optional<Object> resource = resolver.resolve(ref);
    if (resource == null || resource.isEmpty()) {
      return Optional.empty();
    }
    Optional<TenantId> stored = resolver.tenantOf(resource.get());
    if (stored != null && stored.isPresent() && !stored.get().equals(ref.tenant())) {
      // SB16 (CWE-639): the reference claims another tenant than the resource is stored under -
      // it does not denote this resource, so no predicate may reason about its attributes
      return Optional.empty();
    }
    Map<String, Object> attributes = resolver.attributes(resource.get());
    if (attributes == null) {
      return Optional.of(Map.of());
    }
    return Optional.of(Map.copyOf(attributes));
  }
}
