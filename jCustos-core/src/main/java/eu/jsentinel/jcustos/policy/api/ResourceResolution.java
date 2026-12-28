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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.StoredTenant;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * What one resolution of the {@link ResourceRef} of a policy evaluation found (SC010, CWE-863,
 * CWE-639, CWE-636).
 *
 * <p>The tenant of a {@link ResourceRef} is a claim; a resolver that declares the tenant a
 * resource is stored under ({@code ResourceResolver.tenantOf(..)}) makes a reference with a
 * contradicting tenant resolve to nothing (SB16). A resource predicate then answers
 * {@code false} - which denies inside {@code allowIf(..)}, but lets the request pass inside
 * {@code denyIf(..)}. This type keeps "resolved" apart from "not resolved" so the caller can
 * refuse the second case instead of reasoning about empty attributes:
 * <ul>
 *   <li>{@link Resolved} - the reference denotes a resource; its attributes and what the
 *   resolver says about its stored tenant.</li>
 *   <li>{@link Unresolved} - the reference denotes nothing: its tenant contradicts the stored
 *   one ({@link #REASON_TENANT_MISMATCH}), the resolver does not know it or failed
 *   ({@link #REASON_NOT_FOUND}), or no resolver answers for its type
 *   ({@link #REASON_NO_RESOLVER}).</li>
 *   <li>{@link NoReference} - the evaluation carries no reference at all.</li>
 * </ul>
 *
 * <p>{@code RequiresPolicyEvaluator} - and with it {@code @RequiresPolicy} and
 * {@code JCustosEnforcer.requirePolicy(.., ResourceRef)} - resolves the reference once per
 * decision with {@link #of(ResourceRef)}, refuses an {@link Unresolved} reference other than
 * {@link #REASON_NO_RESOLVER} before the policy runs, and hands the result to the policy under
 * {@link #ATTRIBUTE_KEY} in the access attributes. {@link PolicyContext#resourceResolution()}
 * reads it there, so {@link ResourcePredicates}, {@code JCustosPolicies.sameTenant(..)} and
 * {@link PolicyBuilder#denyIfUnresolved()} see the same answer within one evaluation (decision
 * SC010-D1, option b).
 *
 * <p>None of the reasons names the stored tenant: a decision, an audit event or a response that
 * carried it would tell a caller the tenant of an id.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public sealed interface ResourceResolution
    permits ResourceResolution.Resolved, ResourceResolution.Unresolved,
    ResourceResolution.NoReference {

  /**
   * Key under which {@code RequiresPolicyEvaluator} hands the resolution of the evaluation's
   * {@link ResourceRef} to the policy in {@code AccessContext.attributes()}. A value the caller
   * put under this key is replaced by the evaluator; it counts only while it belongs to the
   * reference of the {@link PolicyContext} ({@link #refersTo(ResourceRef)}).
   *
   * @since 00.87.00
   */
  String ATTRIBUTE_KEY = "jcustos.resourceResolution";

  /**
   * Reason of an {@link Unresolved} reference whose tenant contradicts the tenant its resolver
   * declares for the stored resource.
   *
   * @since 00.87.00
   */
  String REASON_TENANT_MISMATCH = "resource-tenant-mismatch";

  /**
   * Reason of an {@link Unresolved} reference the registered resolver does not know, could not
   * answer for (it threw), or whose attributes could not be read.
   *
   * @since 00.87.00
   */
  String REASON_NOT_FOUND = "resource-not-found";

  /**
   * Reason of an {@link Unresolved} reference whose type no registered resolver answers for.
   *
   * @since 00.87.00
   */
  String REASON_NO_RESOLVER = "resource-no-resolver";

  /**
   * What the resolver says about the tenant the resource is stored under, as
   * {@link ResourceResolverRegistry#resolveTenant(ResourceRef)} answered it during this
   * resolution; {@link StoredTenant.NoResolver} for {@link NoReference}.
   *
   * @return the stored-tenant outcome; never {@code null}
   */
  StoredTenant storedTenant();

  /**
   * Whether this resolution belongs to {@code ref}.
   *
   * @param ref the reference to compare with; may be {@code null}
   * @return {@code true} when this is a {@link Resolved} or {@link Unresolved} outcome of a
   * reference equal to {@code ref}
   */
  default boolean refersTo(ResourceRef ref) {
    return switch (this) {
      case Resolved resolved -> resolved.ref().equals(ref);
      case Unresolved unresolved -> unresolved.ref().equals(ref);
      case NoReference ignored -> false;
    };
  }

  /**
   * The reference denotes a resource.
   *
   * @param ref          the resolved reference
   * @param attributes   the resolver's attributes of the resource (read-only; a resolver's
   *                     {@code null} values are kept)
   * @param storedTenant {@link StoredTenant.Stored} with a tenant equal to the reference's,
   *                     {@link StoredTenant.NotDeclared} or {@link StoredTenant.NoResolver}
   * @since 00.87.00
   */
  record Resolved(ResourceRef ref, Map<String, Object> attributes, StoredTenant storedTenant)
      implements ResourceResolution {

    /**
     * Validates the components and takes a read-only copy of the attributes.
     *
     * @param ref          the resolved reference; non-null
     * @param attributes   the attributes; non-null
     * @param storedTenant the stored-tenant outcome; non-null
     */
    public Resolved {
      requireNonNull(ref, "ref must not be null");
      requireNonNull(storedTenant, "storedTenant must not be null");
      attributes = Collections.unmodifiableMap(
          new HashMap<>(requireNonNull(attributes, "attributes must not be null")));
    }

    /**
     * The stored tenant when the resolver declared one.
     *
     * @return the stored tenant, or empty
     */
    public Optional<TenantId> tenant() {
      return storedTenant instanceof StoredTenant.Stored stored
          ? Optional.of(stored.tenant())
          : Optional.empty();
    }
  }

  /**
   * The reference denotes nothing a policy may reason about.
   *
   * @param ref          the reference that did not resolve
   * @param storedTenant the stored-tenant outcome of the resolution
   * @param reason       {@link #REASON_TENANT_MISMATCH}, {@link #REASON_NOT_FOUND} or
   *                     {@link #REASON_NO_RESOLVER}
   * @since 00.87.00
   */
  record Unresolved(ResourceRef ref, StoredTenant storedTenant, String reason)
      implements ResourceResolution {

    /**
     * Validates the components.
     *
     * @param ref          the reference; non-null
     * @param storedTenant the stored-tenant outcome; non-null
     * @param reason       the reason; non-blank
     */
    public Unresolved {
      requireNonNull(ref, "ref must not be null");
      requireNonNull(storedTenant, "storedTenant must not be null");
      if (reason == null || reason.isBlank()) {
        throw new IllegalArgumentException("reason must not be blank");
      }
    }
  }

  /**
   * The evaluation carries no {@link ResourceRef}.
   *
   * @since 00.87.00
   */
  record NoReference() implements ResourceResolution {

    @Override
    public StoredTenant storedTenant() {
      return StoredTenant.noResolver();
    }
  }

  /**
   * Shorthand for {@code new NoReference()}.
   *
   * @return the {@link NoReference} outcome
   */
  static ResourceResolution noReference() {
    return new NoReference();
  }

  /**
   * Resolves {@code ref} through the registry of
   * {@link JCustosServiceResolver#resourceResolverRegistry()}; see
   * {@link #of(ResourceRef, ResourceResolverRegistry)}.
   *
   * @param ref non-{@code null} reference
   * @return the resolution; never {@code null}, never throws for a failing registry
   */
  static ResourceResolution of(ResourceRef ref) {
    requireNonNull(ref, "ref must not be null");
    ResourceResolverRegistry registry;
    try {
      registry = JCustosServiceResolver.resourceResolverRegistry();
    } catch (RuntimeException unavailable) {
      // a registry that cannot be reached cannot vouch for the reference - fail closed
      HasLogger.staticLogger().warn("The resource resolver registry is unavailable ({}); "
              + "resource of type '{}' treated as not found",
          unavailable.getClass().getName(), LogFieldScrubber.scrubAndBound(ref.resourceType()));
      return new Unresolved(ref, StoredTenant.notFound(), REASON_NOT_FOUND);
    }
    return of(ref, registry);
  }

  /**
   * Resolves {@code ref} once: first its stored tenant
   * ({@link ResourceResolverRegistry#resolveTenant(ResourceRef)}), then - only when the stored
   * tenant does not contradict the reference and the resolver knows it - its attributes
   * ({@link ResourceResolverRegistry#resolveAttributes(ResourceRef)}).
   *
   * <p>Fails closed: a registry that throws or answers {@code null} counts as "not found"; a
   * reference that passed the tenant check but whose attributes cannot be read is
   * {@link Unresolved} with {@link #REASON_NOT_FOUND} (cf. ER32) - also when the registry
   * answered "no resolver" for the tenant question and then threw for the attributes (SC064). The WARN line of a failure
   * names its class only and carries the request-supplied resource id and type scrubbed of line
   * and field separators and bounded ({@link LogFieldScrubber#scrubAndBound(String)}; RF02,
   * CWE-532, CWE-117).
   *
   * @param ref      non-{@code null} reference
   * @param registry the registry to ask; {@code null} counts as no resolver
   * @return the resolution; never {@code null}
   */
  static ResourceResolution of(ResourceRef ref, ResourceResolverRegistry registry) {
    requireNonNull(ref, "ref must not be null");
    if (registry == null) {
      return new Unresolved(ref, StoredTenant.noResolver(), REASON_NO_RESOLVER);
    }
    StoredTenant stored = storedTenantOf(ref, registry);
    switch (stored) {
      case StoredTenant.Stored s when !s.tenant().equals(ref.tenant()) -> {
        // SB16/SC010 (CWE-639): the reference claims another tenant than the resource is
        // stored under - it does not denote this resource
        return new Unresolved(ref, stored, REASON_TENANT_MISMATCH);
      }
      case StoredTenant.NotFound ignored -> {
        return new Unresolved(ref, stored, REASON_NOT_FOUND);
      }
      default -> {
        // Stored (matching), NotDeclared, NoResolver: the attributes decide
      }
    }
    Result<Optional<Map<String, Object>>, String> lookup = attributesOf(ref, registry);
    if (lookup.isFailure()) {
      // SC064 (CWE-636, CWE-755): a registry that failed - or broke its contract with null -
      // cannot vouch for the reference, even when it answered "no resolver" for the tenant: an
      // application registry may keep its resolvers out of find(..). Not found, never the
      // reference of a type without a resolver, which reaches the policy without attributes.
      return new Unresolved(ref, stored, REASON_NOT_FOUND);
    }
    Optional<Map<String, Object>> attributes = lookup.getOrThrow();
    if (attributes.isEmpty()) {
      return new Unresolved(ref, stored, stored instanceof StoredTenant.NoResolver
          ? REASON_NO_RESOLVER
          : REASON_NOT_FOUND);
    }
    Map<String, Object> resolved = attributes.get();
    return new Resolved(ref, resolved == null ? Map.of() : resolved, stored);
  }

  private static StoredTenant storedTenantOf(ResourceRef ref, ResourceResolverRegistry registry) {
    try {
      StoredTenant stored = registry.resolveTenant(ref);
      return stored == null ? StoredTenant.notFound() : stored;
    } catch (RuntimeException failure) {
      // an unanswerable tenant question must deny, never fall back to the claim
      HasLogger.staticLogger().warn("The stored tenant of resource '{}' of type '{}' could not "
              + "be resolved ({}); treating it as not found",
          LogFieldScrubber.scrubAndBound(ref.resourceId()),
          LogFieldScrubber.scrubAndBound(ref.resourceType()), failure.getClass().getName());
      return StoredTenant.notFound();
    }
  }

  /**
   * The registry's answer for the attributes of {@code ref}; a failure when the registry threw or
   * answered {@code null}, so the caller can tell a failing registry from a resource it does not
   * know (SC064).
   */
  private static Result<Optional<Map<String, Object>>, String> attributesOf(
      ResourceRef ref, ResourceResolverRegistry registry) {
    try {
      Optional<Map<String, Object>> attributes = registry.resolveAttributes(ref);
      return attributes == null
          ? Result.failure(REASON_NOT_FOUND)
          : Result.success(attributes);
    } catch (RuntimeException failure) {
      // c129/x06 (CWE-636): a failing resolver must not leave a deny rule without attributes
      HasLogger.staticLogger().warn("The attributes of resource '{}' of type '{}' could not be "
              + "resolved ({}); treating it as not found",
          LogFieldScrubber.scrubAndBound(ref.resourceId()),
          LogFieldScrubber.scrubAndBound(ref.resourceType()), failure.getClass().getName());
      return Result.failure(REASON_NOT_FOUND);
    }
  }
}
