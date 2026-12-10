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
package eu.jsentinel.jcustos.policy.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

/**
 * Stable reference to a concrete protected resource — the domain
 * object an admission rule wants to reason about (a document, a user,
 * a project, …).
 * <p>
 * {@code ResourceRef} is orthogonal to
 * {@link eu.jsentinel.jcustos.authorization.navigation.AccessContext#resourceType()
 * AccessContext.resourceType}, which describes the adapter-level
 * surface (REST endpoint, Vaadin view) rather than the domain entity.
 * Adapters set a {@code ResourceRef} into the inbound
 * {@code AccessContext} attributes under the key
 * {@link #ATTRIBUTE_KEY}; {@code RequiresPolicyEvaluator} promotes it
 * into the {@code PolicyContext} so {@code ResourcePredicates} can
 * read it.
 *
 * <p>A {@link TenantId} component carries the tenant scope of the
 * resource. Single-tenant applications never need to pass it: the
 * two-argument convenience constructor implicitly uses
 * {@link TenantId#DEFAULT}, so {@code new ResourceRef("document", "42")}
 * keeps working without changes.
 *
 * <p><strong>The tenant is a claim (SB16, CWE-639).</strong> A reference is
 * built before the resource is loaded, so its tenant usually comes from the
 * request - a subdomain, a header, the tenant of the signed-in subject. It
 * says which tenant the caller <em>means</em>, not which tenant the resource
 * belongs to. Only a {@code ResourceResolver} that implements
 * {@code tenantOf(resource)} turns it into a checked fact: the registry then
 * refuses a reference whose tenant contradicts the stored one, and
 * {@code JCustosPolicies.sameTenant(..)} compares against the stored tenant.
 *
 * <p><strong>{@link TenantId#DEFAULT} is meant for single-tenant
 * installations only (SB69).</strong> A {@code null} tenant and the
 * two-argument constructor both yield {@code DEFAULT}. Multi-tenant
 * applications always build the reference with a tenant; since 00.85.00
 * {@code JCustosPolicies.sameTenant(..)} denies a reference whose tenant is
 * {@code DEFAULT}, and only {@code sameTenantAllowingDefault(..)} matches it.
 *
 * <pre>
 * // router: the tenant of the request is only what the caller asks for
 * attributes.put(ResourceRef.ATTRIBUTE_KEY,
 *     new ResourceRef("document", idFromPath, tenantOfRequest));
 * // resolver: the stored tenant decides
 * public Optional&lt;TenantId&gt; tenantOf(Document doc) { return Optional.of(doc.tenant()); }
 * </pre>
 *
 * @param resourceType non-blank resource type (e.g. {@code "document"})
 * @param resourceId   non-blank resource identifier (e.g. {@code "42"})
 * @param tenant       tenant scope of the resource; {@code null} is
 *                     normalised to {@link TenantId#DEFAULT}, which
 *                     {@code sameTenant(..)} treats as unknown (SB69)
 */
@ExperimentalJCustosApi
public record ResourceRef(String resourceType, String resourceId, TenantId tenant) {

  /**
   * Key under which adapters / callers stash a {@code ResourceRef}
   * in {@code AccessContext.attributes()} so the
   * {@code RequiresPolicyEvaluator} can promote it into the
   * {@code PolicyContext}.
   */
  public static final String ATTRIBUTE_KEY = "resourceRef";

  /**
   * Validates the record components and substitutes
   * {@link TenantId#DEFAULT} for a {@code null} tenant.
   *
   * @param resourceType non-blank resource type
   * @param resourceId   non-blank resource identifier
   * @param tenant       tenant scope; {@code null} becomes {@link TenantId#DEFAULT},
   *                     the single-tenant fallback (SB69)
   */
  public ResourceRef {
    if (resourceType == null || resourceType.isBlank()) {
      throw new IllegalArgumentException("resourceType must not be blank");
    }
    if (resourceId == null || resourceId.isBlank()) {
      throw new IllegalArgumentException("resourceId must not be blank");
    }
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
  }

  /**
   * Convenience constructor for single-tenant call sites: implicitly
   * targets {@link TenantId#DEFAULT}.
   * <p>
   * Not for multi-tenant applications (SB69): {@code DEFAULT} stands for
   * "no tenant known", and {@code JCustosPolicies.sameTenant(..)} denies such
   * a reference since 00.85.00. Pass the tenant through
   * {@link #ResourceRef(String, String, TenantId)} instead.
   *
   * @param resourceType non-blank resource type
   * @param resourceId   non-blank resource identifier
   */
  public ResourceRef(String resourceType, String resourceId) {
    this(resourceType, resourceId, TenantId.DEFAULT);
  }
}
