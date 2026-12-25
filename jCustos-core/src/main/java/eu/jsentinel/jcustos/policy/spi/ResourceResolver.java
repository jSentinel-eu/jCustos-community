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

import java.util.Map;
import java.util.Optional;

/**
 * Application-provided adapter that materialises a
 * {@link ResourceRef} into a domain object and exposes the attributes
 * a policy might want to reason about (owner id, status, …).
 * <p>
 * Each resolver covers a single {@link #resourceType() resource type}.
 * The application registers all its resolvers with a
 * {@link ResourceResolverRegistry} at startup — typically inside a
 * {@code VaadinServiceInitListener} or equivalent bootstrap hook —
 * after which {@code ResourcePredicates} can consult the registry
 * from inside a policy evaluation.
 *
 * <p><strong>Multi-tenant applications (SB16, CWE-639).</strong> The tenant
 * of a {@link ResourceRef} is a claim: the router or the application builds
 * the reference before the resource is loaded, so its tenant comes from the
 * request (subdomain, header, tenant of the signed-in subject). A resolver
 * that knows the tenant each resource is stored under should implement
 * {@link #tenantOf(Object)}; that makes the stored tenant the authoritative
 * source for {@code JCustosPolicies.sameTenant(..)} and for every resolution
 * through the registry: a reference whose tenant contradicts the stored one
 * no longer resolves. Since 00.87.00 (SC010) {@code @RequiresPolicy} and
 * {@code JCustosEnforcer.requirePolicy(.., ResourceRef)} refuse such a
 * reference before the policy runs. Elsewhere {@code ResourcePredicates}
 * answer {@code false} for it, which denies only inside {@code allowIf(..)}:
 * inside {@code denyIf(..)} the exclusion does not apply, so a policy that is
 * also evaluated directly adds {@code PolicyBuilder.denyIfUnresolved()}.
 * Resolvers whose ids are only unique within a tenant additionally override
 * {@link #resolve(ResourceRef)} and look the id up in {@code ref.tenant()}.
 *
 * <pre>
 * final class DocumentResolver implements ResourceResolver&lt;Document&gt; {
 *   public String resourceType() { return "document"; }
 *   public Optional&lt;Document&gt; resolve(String id) { return store.find(id); }
 *   public Optional&lt;TenantId&gt; tenantOf(Document doc) { return Optional.of(doc.tenant()); }
 *   public Map&lt;String, Object&gt; attributes(Document doc) { return Map.of("ownerId", doc.ownerId()); }
 * }
 * </pre>
 *
 * <p>Since 00.87.00 (SC010) one {@code @RequiresPolicy} decision resolves
 * the reference once - the stored tenant, then the attributes - and every
 * predicate of the policy reads that result
 * ({@code PolicyContext.resourceResolution()}). A policy evaluated directly
 * with a hand-built context resolves on demand, once per predicate;
 * resolvers backed by a remote store should cache.
 *
 * @param <T> the domain type for this resolver
 */
@ExperimentalJCustosApi
public interface ResourceResolver<T> {

  /**
   * Stable, non-blank resource type identifier (e.g. {@code "document"}).
   * Must match the {@link ResourceRef#resourceType()} of every reference
   * this resolver should handle.
   *
   * @return resource type
   */
  String resourceType();

  /**
   * Loads the domain object for the given resource id, or returns empty
   * if no such resource exists. Resolvers <strong>should not throw</strong>
   * for unknown ids — return {@code Optional.empty()} so policies can
   * deny gracefully.
   *
   * @param id resource id; never {@code null} or blank
   * @return domain object, or empty
   */
  Optional<T> resolve(String id);

  /**
   * Loads the domain object a full reference points at, tenant included.
   * The registry resolves through this method.
   *
   * <p>The default ignores the tenant and delegates to
   * {@link #resolve(String)} - right for globally unique ids. Resolvers whose
   * ids are unique only within a tenant override it and look the id up in
   * {@link ResourceRef#tenant()}; otherwise they may load the resource of a
   * foreign tenant that happens to share the id (SB16, CWE-639). Like
   * {@link #resolve(String)} it should return {@code Optional.empty()} rather
   * than throw for unknown references.
   *
   * @param ref non-{@code null} reference
   * @return domain object, or empty
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default Optional<T> resolve(ResourceRef ref) {
    return resolve(ref.resourceId());
  }

  /**
   * The tenant the resolved resource is stored under.
   *
   * <p>The default returns empty: the resolver makes no statement, and the
   * tenant of the {@link ResourceRef} stays an unverified claim. Implementing
   * this method makes the stored tenant authoritative (SB16): the registry
   * no longer resolves a reference whose tenant differs from the stored
   * one, and {@code JCustosPolicies.sameTenant(..)} compares the subject's
   * tenant with the stored tenant instead of the claimed one.
   *
   * @param resource non-{@code null} resolved domain object
   * @return stored tenant, or empty when the resolver does not know it
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default Optional<TenantId> tenantOf(T resource) {
    return Optional.empty();
  }

  /**
   * Extracts the predicate-relevant attributes of a resolved resource
   * (e.g. {@code ownerId}, {@code status}). The returned map is
   * read-only — callers must not mutate it. Implementations should
   * include only fields that are safe to expose to policy code.
   *
   * @param resource non-{@code null} resolved domain object
   * @return read-only attribute map
   */
  Map<String, Object> attributes(T resource);
}
