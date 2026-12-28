/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.policy.api;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.policy.spi.StoredTenant;

import java.time.Clock;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Pre-built policies for the most common access-control patterns.
 *
 * <p>Every factory method returns a fully-constructed {@link Policy}
 * ready to register with a {@code PolicyRegistry} or to pass into
 * {@code .policies(p -> p.register(...))} on the fluent bootstrap.
 *
 * <p>The patterns covered here are deliberately conservative — they
 * cover the 80 % of common cases without inventing new semantics.
 * Anything more sophisticated should be assembled directly via the
 * {@link Policy#named(String)} DSL.
 *
 * @since 00.74.00
 */
public final class JCustosPolicies {

  private JCustosPolicies() {
    throw new AssertionError("no instances");
  }

  /**
   * The classic "owner-or-admin" pattern: an admin role passes,
   * otherwise the subject must own the resource (the resource
   * resolver's owner attribute equals the subject id).
   *
   * <p>An admin role is held directly or through the registered role hierarchy
   * ({@link SubjectPredicates#hasAnyRole}, SL025): a subject whose role implies one of
   * {@code adminRoles} passes, as it passes {@code @RequiresRole}.
   *
   * <p>The name is derived from {@code resourceType} alone. Two calls for the same resource
   * type - with other admin roles or another owner attribute - yield the same name, and the
   * policy registry refuses the second registration (SL024). Use
   * {@link #namedOwnerOrAdmin(String, String, String, String...)} to name such a policy.
   *
   * @param resourceType   resource-type name as registered with the
   *                       {@code ResourceResolverRegistry}
   * @param ownerAttribute attribute key returned by the
   *                       {@code ResourceResolver} that holds the
   *                       owner id
   * @param adminRoles     one or more admin role names that always pass
   * @return ready-to-register policy named
   *         {@code "<resourceType>.owner-or-admin"}
   */
  public static Policy ownerOrAdmin(String resourceType,
                                    String ownerAttribute,
                                    String... adminRoles) {
    Objects.requireNonNull(resourceType, "resourceType");
    return namedOwnerOrAdmin(resourceType + ".owner-or-admin", resourceType, ownerAttribute,
        adminRoles);
  }

  /**
   * {@link #ownerOrAdmin(String, String, String...)} under a name of the caller's choice, for
   * a second owner-or-admin policy of the same resource type (SL024). A method of its own, not
   * an overload: with a varargs overload one more {@code String} parameter long, an existing
   * call {@code ownerOrAdmin("document", "ownerId", "ROLE_SUPPORT")} would silently bind to it.
   *
   * @param policyName     non-blank policy name
   * @param resourceType   resource-type name as registered with the
   *                       {@code ResourceResolverRegistry}
   * @param ownerAttribute attribute key returned by the
   *                       {@code ResourceResolver} that holds the
   *                       owner id
   * @param adminRoles     one or more admin role names that always pass;
   *                       {@code ROLE_ADMIN} when none is given
   * @return ready-to-register policy named {@code policyName}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Policy namedOwnerOrAdmin(String policyName,
                                         String resourceType,
                                         String ownerAttribute,
                                         String... adminRoles) {
    Objects.requireNonNull(policyName, "policyName");
    Objects.requireNonNull(resourceType, "resourceType");
    Objects.requireNonNull(ownerAttribute, "ownerAttribute");
    String[] roles = adminRoles == null || adminRoles.length == 0
        ? new String[]{"ROLE_ADMIN"}
        : adminRoles;
    return Policy.named(policyName)
        .allowIf(SubjectPredicates.hasAnyRole(roles))
        .orIf(ResourcePredicates.ownerMatchesSubject(resourceType, ownerAttribute))
        .deny("must be " + String.join("/", roles) + " or own the " + resourceType)
        .build();
  }

  /**
   * Time-of-day gate: access permitted only inside the
   * {@code [start, end)} window in the JVM-default timezone.
   * Useful for "business hours only" patterns.
   *
   * <p>JS-SEC-157: the gate looks at no subject, but it is not an anonymous
   * gate. {@code @RequiresPolicy} and {@code JCustosEnforcer.requirePolicy}
   * refuse a request without an authenticated subject before the window is
   * checked; wrap the policy in {@link #anonymous(Policy)} if anonymous
   * callers inside the window are intended.
   *
   * @param policyName non-blank policy name
   * @param start      inclusive lower bound (e.g. {@code 09:00})
   * @param end        exclusive upper bound (e.g. {@code 17:00})
   */
  public static Policy timeWindow(String policyName, LocalTime start, LocalTime end) {
    return timeWindow(policyName, start, end, ZoneId.systemDefault(), Clock.systemDefaultZone());
  }

  /**
   * Time-of-day gate with explicit timezone and clock.
   * Test-friendly: pass a fixed {@link Clock} to make the policy
   * deterministic.
   */
  public static Policy timeWindow(String policyName,
                                  LocalTime start,
                                  LocalTime end,
                                  ZoneId zone,
                                  Clock clock) {
    Objects.requireNonNull(policyName, "policyName");
    Objects.requireNonNull(start, "start");
    Objects.requireNonNull(end, "end");
    Objects.requireNonNull(zone, "zone");
    Objects.requireNonNull(clock, "clock");
    Predicate<PolicyContext> inWindow = ctx -> {
      LocalTime now = LocalTime.now(clock.withZone(zone));
      return !now.isBefore(start) && now.isBefore(end);
    };
    return Policy.named(policyName)
        .allowIf(inWindow)
        .deny("outside business hours [" + start + ", " + end + ") in " + zone)
        .build();
  }

  /** Default attribute key for the subject's tenant (see {@link #sameTenant(String)}). */
  public static final String SUBJECT_TENANT_KEY = "subjectTenantId";
  /**
   * Default attribute key for the resource's tenant when no {@link ResourceRef}
   * is present; {@code @RequiresPolicy} also puts the stored tenant of a
   * resolved {@link ResourceRef} under this key into
   * {@link PolicyContext#resourceAttributes()} (SB16).
   */
  public static final String RESOURCE_TENANT_KEY = "resourceTenantId";

  /**
   * Reason of the {@code Denied} decision of {@link #sameTenant(String)} and
   * its overloads when either side fell back to {@link TenantId#DEFAULT}
   * (SB69), so the cause shows in the audit trail.
   */
  static final String DEFAULT_TENANT_DENY_REASON =
      "tenant could not be established (DEFAULT)";
  /** Reason of the {@code Denied} decision when the two tenants differ or one is unknown. */
  static final String TENANT_MISMATCH_DENY_REASON =
      "subject and resource must share the same tenant";
  /**
   * Reason of the {@code Denied} decision of {@link #sameTenant(String)} and its overloads when
   * the subject-tenant access attribute names another tenant than the registered
   * {@link SubjectIdResolver#tenantFor(Object)} answers for the signed-in subject (SC062), so
   * the conflict shows in the audit trail ({@code PolicyEvaluated}).
   *
   * @since 00.87.00
   */
  static final String SUBJECT_TENANT_CONFLICT_DENY_REASON =
      "subject tenant attribute contradicts the resolved subject tenant";

  /**
   * How much evidence {@link #sameTenant(String, String, String, TenantEvidence)}
   * demands for the resource's tenant (SB16, CWE-639, CWE-863).
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public enum TenantEvidence {
    /**
     * The stored tenant decides wherever a resolver declares one; where none
     * does, the tenant the caller claims - {@link ResourceRef#tenant()}, or
     * the resource-tenant attribute of the access context - is accepted.
     * This is the behaviour of the overloads without this parameter.
     */
    CLAIMED_ALLOWED,
    /**
     * Only the stored tenant counts: the resolver of the {@link ResourceRef}
     * must declare it through
     * {@link eu.jsentinel.jcustos.policy.spi.ResourceResolver#tenantOf(Object)},
     * or - without a reference - it must be among the resolved
     * {@link PolicyContext#resourceAttributes()}. A tenant that only the
     * request claims denies.
     */
    STORED_REQUIRED
  }

  /**
   * Tenant-isolation pattern: the subject's tenant and the resource's
   * tenant must be equal; the policy denies when either side is unknown.
   * Same as {@link #sameTenant(String, String, String, TenantEvidence)} with
   * {@link TenantEvidence#CLAIMED_ALLOWED}.
   *
   * <p><strong>{@link TenantId#DEFAULT} counts as unknown (SB69, CWE-1188,
   * CWE-863).</strong> Every tenant-unaware call site falls back to
   * {@code DEFAULT}: a {@link SubjectIdResolver} that does not override
   * {@code tenantFor} - any lambda - and the two-argument
   * {@link ResourceRef#ResourceRef(String, String)}. Until 00.85.00 two such
   * fallbacks matched and admitted every subject of every tenant. Since
   * 00.85.00 the policy denies whenever the subject's or the resource's tenant
   * is {@code DEFAULT}, with the reason
   * {@code "tenant could not be established (DEFAULT)"}; a {@code String}
   * attribute with the reserved value {@code default} (see
   * {@link TenantId#isReserved(String)}) counts the same way. Single-tenant
   * applications, where {@code DEFAULT} is the one real tenant, register
   * {@link #sameTenantAllowingDefault(String, String, String)} instead.
   *
   * <p><strong>Where the two tenants come from (JS-SEC-069, SB16; CWE-639,
   * CWE-863).</strong> Until 00.84.00 both sides were read from the same
   * attribute map of the {@code AccessContext}, so a request only had to carry
   * <em>some</em> value under the key — and the one-argument variant compared
   * the key {@code tenantId} with itself, admitting everything. Until 00.84.30
   * the resource side was the tenant the {@link ResourceRef} claimed, which the
   * router usually takes from the request. Now:
   * <ul>
   *   <li><em>Resource side, with a {@link ResourceRef}:</em> the registry's
   *   resolver is asked for the tenant the resource is stored under
   *   ({@link eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry#resolveTenant(ResourceRef)}).
   *   A stored tenant decides, and a reference whose tenant contradicts it is
   *   denied; a reference the resolver does not know is denied. Only when no
   *   resolver is registered for the type, or the resolver does not implement
   *   {@code tenantOf}, does {@link ResourceRef#tenant()} count - as a
   *   <em>claimed</em> tenant, which the policy cannot verify.</li>
   *   <li><em>Resource side, without a {@link ResourceRef}:</em> the
   *   {@code resourceTenantKey} attribute, first among the resolved
   *   {@link PolicyContext#resourceAttributes()}, then among the access
   *   attributes (a claim).</li>
   *   <li><em>Subject side:</em> the {@code subjectTenantKey} access
   *   attribute when the adapter or application set one; otherwise the
   *   tenant of the current subject through the registered
   *   {@link SubjectIdResolver#tenantFor(Object)}. The attribute can only
   *   narrow the decision, never widen it (SC062, CWE-639, CWE-863): when the
   *   resolver answers a real tenant for the signed-in subject - neither
   *   {@link TenantId#DEFAULT} nor the reserved identifier - and the
   *   attribute names another one, the policy denies with the reason
   *   {@code "subject tenant attribute contradicts the resolved subject tenant"}.
   *   A resolver answering {@code DEFAULT} (a lambda, the DX bootstraps'
   *   default) counts as "tenant unknown", and the attribute decides as
   *   before.</li>
   * </ul>
   * The subject-tenant attribute must carry the tenant of the
   * <em>authenticated subject</em>, taken from a trusted source - the user
   * directory, the session, a verified token claim. A tenant taken from the
   * request - subdomain, header, path segment - is only a claim: it belongs
   * into the {@link ResourceRef}, where it is a claim about the resource,
   * never under {@code subjectTenantKey} unless the application has checked
   * that the subject is a member of that tenant. Multi-tenant applications
   * register a {@code ResourceResolver} that implements {@code tenantOf}, or
   * choose {@link TenantEvidence#STORED_REQUIRED} to deny whenever the stored
   * tenant is not known.
   *
   * <p>{@code @RequiresPolicy} resolves the attributes of a {@link ResourceRef}
   * in the access attributes (key {@link ResourceRef#ATTRIBUTE_KEY}); paths
   * without a resource - {@code JCustosEnforcer.requirePolicy} without a
   * {@code ResourceRef}, {@code PolicyVisibility}, {@code @SecureRoute} -
   * offer neither a reference nor resolved attributes, so this policy denies
   * there unless the access attributes claim a resource tenant.
   *
   * <p>Attribute values may be {@link TenantId} or {@code String}. The two
   * keys must differ — equal keys would compare an attribute with itself.
   *
   * @param policyName        non-blank policy name
   * @param subjectTenantKey  access-attribute key for the subject's tenant
   * @param resourceTenantKey attribute key for the resource's tenant when no
   *                          {@link ResourceRef} is present
   * @throws IllegalArgumentException when both keys are equal
   */
  public static Policy sameTenant(String policyName,
                                  String subjectTenantKey,
                                  String resourceTenantKey) {
    return sameTenant(policyName, subjectTenantKey, resourceTenantKey,
        TenantEvidence.CLAIMED_ALLOWED);
  }

  /**
   * Tenant-isolation pattern with an explicit demand on the evidence for the
   * resource's tenant (SB16). The sources are those of
   * {@link #sameTenant(String, String, String)}; with
   * {@link TenantEvidence#STORED_REQUIRED} the claimed sources drop out: a
   * {@link ResourceRef} whose resolver does not declare a stored tenant (or has
   * no resolver) denies, and without a reference only the resolved
   * {@link PolicyContext#resourceAttributes()} count, never the access
   * attributes. The subject side is the same in both cases: a subject-tenant
   * attribute that contradicts the resolver's real tenant for the signed-in
   * subject denies (SC062).
   *
   * <pre>
   * registry.register(JCustosPolicies.sameTenant("docs.same-tenant",
   *     JCustosPolicies.SUBJECT_TENANT_KEY, JCustosPolicies.RESOURCE_TENANT_KEY,
   *     JCustosPolicies.TenantEvidence.STORED_REQUIRED));
   * </pre>
   *
   * @param policyName        non-blank policy name
   * @param subjectTenantKey  access-attribute key for the subject's tenant
   * @param resourceTenantKey attribute key for the resource's tenant when no
   *                          {@link ResourceRef} is present
   * @param evidence          what counts as the resource's tenant
   * @return ready-to-register policy
   * @throws IllegalArgumentException when both keys are equal
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static Policy sameTenant(String policyName,
                                  String subjectTenantKey,
                                  String resourceTenantKey,
                                  TenantEvidence evidence) {
    return sameTenantPolicy(policyName, subjectTenantKey, resourceTenantKey, evidence, false);
  }

  /**
   * Single-tenant variant of {@link #sameTenant(String)}: like that policy,
   * but {@link TenantId#DEFAULT} on both sides counts as a match (SB69).
   * This is the behaviour {@code sameTenant} had until 00.85.00.
   *
   * <p>Register it only where {@code DEFAULT} is the one real tenant of the
   * installation. In a multi-tenant application it admits every subject whose
   * tenant could not be established to every resource described without a
   * tenant - use {@link #sameTenant(String)} there.
   *
   * <p>The check of the subject-tenant attribute against the registered
   * {@link SubjectIdResolver} applies here too (SC062): an attribute that
   * contradicts a real tenant the resolver answers denies.
   *
   * @param policyName non-blank policy name
   * @return ready-to-register policy
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static Policy sameTenantAllowingDefault(String policyName) {
    return sameTenantAllowingDefault(policyName, SUBJECT_TENANT_KEY, RESOURCE_TENANT_KEY);
  }

  /**
   * Single-tenant variant of {@link #sameTenant(String, String, String)} in
   * which {@link TenantId#DEFAULT} on both sides counts as a match (SB69);
   * see {@link #sameTenantAllowingDefault(String)}.
   *
   * @param policyName        non-blank policy name
   * @param subjectTenantKey  access-attribute key for the subject's tenant
   * @param resourceTenantKey attribute key for the resource's tenant when no
   *                          {@link ResourceRef} is present
   * @return ready-to-register policy
   * @throws IllegalArgumentException when both keys are equal
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static Policy sameTenantAllowingDefault(String policyName,
                                                 String subjectTenantKey,
                                                 String resourceTenantKey) {
    return sameTenantAllowingDefault(policyName, subjectTenantKey, resourceTenantKey,
        TenantEvidence.CLAIMED_ALLOWED);
  }

  /**
   * Single-tenant variant of
   * {@link #sameTenant(String, String, String, TenantEvidence)} in which
   * {@link TenantId#DEFAULT} on both sides counts as a match (SB69); see
   * {@link #sameTenantAllowingDefault(String)}.
   *
   * @param policyName        non-blank policy name
   * @param subjectTenantKey  access-attribute key for the subject's tenant
   * @param resourceTenantKey attribute key for the resource's tenant when no
   *                          {@link ResourceRef} is present
   * @param evidence          what counts as the resource's tenant
   * @return ready-to-register policy
   * @throws IllegalArgumentException when both keys are equal
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static Policy sameTenantAllowingDefault(String policyName,
                                                 String subjectTenantKey,
                                                 String resourceTenantKey,
                                                 TenantEvidence evidence) {
    return sameTenantPolicy(policyName, subjectTenantKey, resourceTenantKey, evidence, true);
  }

  private static Policy sameTenantPolicy(String policyName,
                                         String subjectTenantKey,
                                         String resourceTenantKey,
                                         TenantEvidence evidence,
                                         boolean defaultMatches) {
    Objects.requireNonNull(policyName, "policyName");
    Objects.requireNonNull(subjectTenantKey, "subjectTenantKey");
    Objects.requireNonNull(resourceTenantKey, "resourceTenantKey");
    Objects.requireNonNull(evidence, "evidence");
    if (subjectTenantKey.equals(resourceTenantKey)) {
      // JS-SEC-069 (CWE-863): the same key on both sides is a tautology, never a check.
      throw new IllegalArgumentException(
          "sameTenant: subjectTenantKey and resourceTenantKey must differ — comparing the "
              + "attribute '" + subjectTenantKey + "' with itself would admit every request");
    }
    Predicate<PolicyContext> sameTenant = ctx -> {
      Optional<TenantId> subjectTenant = subjectTenantOf(ctx, subjectTenantKey, defaultMatches);
      Optional<TenantId> resourceTenant =
          resourceTenantOf(ctx, resourceTenantKey, evidence, defaultMatches);
      // SB69 (CWE-1188): DEFAULT is the fallback of tenant-unaware call sites, not a tenant
      return subjectTenant.isPresent()
          && (defaultMatches || !subjectTenant.get().equals(TenantId.DEFAULT))
          && subjectTenant.equals(resourceTenant);
    };
    // SC062 (CWE-639, CWE-863): the attribute may narrow the subject side, never override the
    // registered resolver - first rule, for the strict and the single-tenant variant alike
    PolicyBuilder builder = Policy.named(policyName)
        .denyIf(ctx -> subjectTenantContradicts(ctx, subjectTenantKey, defaultMatches),
            SUBJECT_TENANT_CONFLICT_DENY_REASON);
    if (!defaultMatches) {
      builder = builder.denyIf(
          ctx -> fallsBackToDefault(ctx, subjectTenantKey, resourceTenantKey, evidence),
          DEFAULT_TENANT_DENY_REASON);
    }
    return builder
        .allowIf(sameTenant)
        .deny(TENANT_MISMATCH_DENY_REASON)
        .build();
  }

  /**
   * Convenience variant of {@link #sameTenant(String, String, String)}
   * with the keys {@link #SUBJECT_TENANT_KEY} and
   * {@link #RESOURCE_TENANT_KEY} and {@link TenantEvidence#CLAIMED_ALLOWED}:
   * the resource tenant is the stored tenant when the resolver of the
   * {@link ResourceRef} declares one, otherwise the tenant the reference
   * claims; the subject tenant comes from the registered
   * {@link SubjectIdResolver}; an explicit attribute takes its place only
   * where the resolver knows no real tenant, and one that contradicts the
   * resolver's real tenant denies (SC062). The attribute carries the tenant of
   * the authenticated subject from a trusted source, never a tenant the
   * request names. {@link TenantId#DEFAULT} on either side denies (SB69);
   * single-tenant applications use {@link #sameTenantAllowingDefault(String)}.
   */
  public static Policy sameTenant(String policyName) {
    return sameTenant(policyName, SUBJECT_TENANT_KEY, RESOURCE_TENANT_KEY);
  }

  /**
   * Whether the subject's or the resource's tenant is {@link TenantId#DEFAULT}
   * or the reserved identifier (SB69). Reads only attributes, the reference
   * and the current subject - never the resource resolver - so the policy
   * consults the resolver once per evaluation. A reference without a tenant
   * suffices: its stored tenant either equals {@code DEFAULT} or contradicts
   * the reference, and both deny. An explicit subject attribute with a real
   * tenant is not looked at here; the subject side is guarded in addition by
   * {@link #subjectTenantContradicts(PolicyContext, String, boolean)}, which
   * runs first (SC062).
   */
  private static boolean fallsBackToDefault(PolicyContext ctx, String subjectTenantKey,
                                            String resourceTenantKey, TenantEvidence evidence) {
    Object explicitSubject = ctx.accessContext().attributes().get(subjectTenantKey);
    if (isDefaultMarker(explicitSubject)) {
      return true;
    }
    if (tenantAttribute(explicitSubject, false).isEmpty()
        && currentSubjectTenant().map(TenantId.DEFAULT::equals).orElse(false)) {
      return true;
    }
    if (ctx.resourceRef().isPresent()) {
      return ctx.resourceRef().get().tenant().equals(TenantId.DEFAULT);
    }
    Object resolved = ctx.resourceAttributes().get(resourceTenantKey);
    if (resolved != null || evidence == TenantEvidence.STORED_REQUIRED) {
      return isDefaultMarker(resolved);
    }
    return isDefaultMarker(ctx.accessContext().attributes().get(resourceTenantKey));
  }

  private static boolean isDefaultMarker(Object value) {
    if (value instanceof TenantId tenant) {
      return tenant.equals(TenantId.DEFAULT);
    }
    return value instanceof String s && TenantId.isReserved(s);
  }

  /**
   * Whether the subject-tenant attribute contradicts the tenant the registered
   * {@link SubjectIdResolver} answers for the signed-in subject (SC062, CWE-639, CWE-863). The
   * resolver is asked only when the attribute names a tenant. Its answer counts only when it is
   * a real tenant: an empty answer, {@link TenantId#DEFAULT} and the reserved identifier mean
   * "tenant unknown" - the answer of a lambda resolver and of the DX bootstraps' default - and
   * leave the decision to the attribute, as before (SB69 stays untouched).
   */
  private static boolean subjectTenantContradicts(PolicyContext ctx, String subjectTenantKey,
                                                  boolean defaultMatches) {
    Optional<TenantId> explicit =
        tenantAttribute(ctx.accessContext().attributes().get(subjectTenantKey), defaultMatches);
    if (explicit.isEmpty()) {
      return false;
    }
    return currentSubjectTenant()
        .filter(resolved -> !resolved.equals(TenantId.DEFAULT)
            && !TenantId.isReserved(resolved.value()))
        .map(resolved -> !resolved.equals(explicit.get()))
        .orElse(false);
  }

  static Optional<TenantId> subjectTenantOf(PolicyContext ctx, String subjectTenantKey,
                                            boolean defaultMatches) {
    Optional<TenantId> explicit =
        tenantAttribute(ctx.accessContext().attributes().get(subjectTenantKey), defaultMatches);
    return explicit.isPresent() ? explicit : currentSubjectTenant();
  }

  static Optional<TenantId> resourceTenantOf(PolicyContext ctx, String resourceTenantKey,
                                             TenantEvidence evidence, boolean defaultMatches) {
    if (ctx.resourceRef().isPresent()) {
      ResourceRef ref = ctx.resourceRef().get();
      boolean claimAllowed = evidence == TenantEvidence.CLAIMED_ALLOWED;
      // SB16 (CWE-639): the stored tenant decides; the reference's tenant is only a claim
      return switch (storedTenantOf(ctx)) {
        case StoredTenant.Stored stored -> stored.tenant().equals(ref.tenant())
            ? Optional.of(stored.tenant())
            : Optional.empty();
        case StoredTenant.NotFound ignored -> Optional.empty();
        case StoredTenant.NotDeclared ignored ->
            claimAllowed ? Optional.of(ref.tenant()) : Optional.empty();
        case StoredTenant.NoResolver ignored ->
            claimAllowed ? Optional.of(ref.tenant()) : Optional.empty();
      };
    }
    Optional<TenantId> resolved =
        tenantAttribute(ctx.resourceAttributes().get(resourceTenantKey), defaultMatches);
    if (resolved.isPresent() || evidence == TenantEvidence.STORED_REQUIRED) {
      return resolved;
    }
    return tenantAttribute(ctx.accessContext().attributes().get(resourceTenantKey), defaultMatches);
  }

  /**
   * The stored tenant of the context's reference. SC010: on the {@code @RequiresPolicy} path it
   * is read from the evaluator's single resolution of the decision
   * ({@link PolicyContext#resourceResolution()}), so the tenant check and the resource
   * predicates of one policy decide on the same answer of the resolver; a hand-built context
   * asks the registry for the stored tenant alone, once.
   */
  private static StoredTenant storedTenantOf(PolicyContext ctx) {
    try {
      StoredTenant stored = ctx.handedOverResolution()
          .map(ResourceResolution::storedTenant)
          .orElseGet(() -> JCustosServiceResolver.resourceResolverRegistry()
              .resolveTenant(ctx.resourceRef().orElseThrow()));
      return stored == null ? StoredTenant.notFound() : stored;
    } catch (RuntimeException unresolvable) {
      // a registry that cannot answer must deny, never fall back to the claim
      return StoredTenant.notFound();
    }
  }

  /**
   * Converts an attribute value into a tenant. A {@code String} is an
   * identifier from outside (request, claim): under the strict policy the
   * reserved value {@code default} is no tenant at all (SB69,
   * {@link TenantId#ofExternal(String)}); the single-tenant variant keeps it
   * as {@link TenantId#DEFAULT}.
   */
  private static Optional<TenantId> tenantAttribute(Object value, boolean defaultMatches) {
    if (value instanceof TenantId tenant) {
      return Optional.of(tenant);
    }
    if (value instanceof String s && !s.isBlank()) {
      if (!defaultMatches && TenantId.isReserved(s)) {
        return Optional.empty();
      }
      return Optional.of(TenantId.of(s));
    }
    return Optional.empty();
  }

  /**
   * Tenant of the subject currently bound in the {@code SubjectStore}, via the
   * registered {@link SubjectIdResolver}; empty when any link is missing, so the
   * policy denies rather than guesses.
   */
  @SuppressWarnings({"rawtypes", "unchecked"})
  private static Optional<TenantId> currentSubjectTenant() {
    try {
      Optional<AuthenticationService<Object, Object>> authn =
          JCustosServiceResolver.findAuthenticationService();
      Optional<SubjectIdResolver<Object>> resolver = JCustosServiceResolver.findSubjectIdResolver();
      if (authn.isEmpty() || resolver.isEmpty()) {
        return Optional.empty();
      }
      Class subjectType = authn.get().subjectType();
      return SubjectStores.findSubjectStore()
          .flatMap(store -> store.currentSubject(subjectType))
          .map(subject -> resolver.get().tenantFor(subject));
    } catch (RuntimeException unresolvable) {
      return Optional.empty();
    }
  }

  /**
   * Step-up gate: every access request is approved only after the
   * caller satisfies a step-up authentication (typically MFA).
   * The policy returns {@code StepUpRequired} unconditionally — the
   * adapter then triggers the configured step-up route.
   *
   * @param policyName non-blank policy name
   * @param method     requested step-up mechanism
   * @param reason     adapter-neutral diagnostic shown to the caller
   */
  public static Policy requireStepUp(String policyName,
                                     PolicyDecision.StepUpMethod method,
                                     String reason) {
    Objects.requireNonNull(policyName, "policyName");
    Objects.requireNonNull(method, "method");
    Objects.requireNonNull(reason, "reason");
    return Policy.named(policyName)
        .stepUpRequiredIf(ctx -> true, method, reason)
        .build();
  }

  /**
   * Convenience: step-up required with MFA, default reason
   * "Multi-factor authentication required".
   */
  public static Policy requireMfa(String policyName) {
    return requireStepUp(policyName,
        PolicyDecision.StepUpMethod.MFA,
        "Multi-factor authentication required");
  }

  /**
   * Fresh-proof gate (00.86.00, S5a; Architecture 4.3): the request is allowed when the
   * session holds a proof that meets {@code requirement} - a proof of an accepted method, no
   * older than its maximum age, with user verification and minimum level where asked for.
   * Otherwise the policy answers {@code StepUpRequired} with
   * {@link PolicyDecision.StepUpMethod#MFA} and the requirement attached
   * ({@link PolicyDecision.StepUpRequired#requirement()}); bridged to the adapters, its method
   * token is {@code HARDWARE} when only a security key is accepted and {@code MFA} otherwise
   * ({@link PolicyDecision.StepUpRequired#methodToken()}).
   *
   * <p>The session's proofs come from {@link PolicyContext#authenticationAssurance()}; a
   * session without them is asked for the step-up (fail closed). Like every policy it is
   * consulted only for an authenticated request. To demand a role as well, add the role check
   * as a deny rule of one policy:
   * <pre>
   * Policy.named("account.delete")
   *     .denyIf(SubjectPredicates.hasRole("ADMIN").negate())
   *     .requireFreshProof(StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE))
   *     .allowIf(ctx -&gt; true)
   *     .build();
   * </pre>
   * Since 00.87.00 (ER39) the fresh-proof policy may also be a child of
   * {@link #allOf(String, Policy...)}: the combination passes its
   * {@code StepUpRequired} on unchanged, unless another child denies.
   *
   * @param policyName  non-blank policy name
   * @param requirement the requirement; non-null
   * @return the policy
   * @since 00.86.00
   */
  public static Policy requireFreshProof(String policyName, StepUpRequirement requirement) {
    return requireFreshProof(policyName, requirement, Clock.systemUTC(),
        AssuranceVocabulary.standard());
  }

  /**
   * {@link #requireFreshProof(String, StepUpRequirement)} with an explicit clock and
   * vocabulary.
   *
   * @param policyName  non-blank policy name
   * @param requirement the requirement; non-null
   * @param clock       the clock that dates the check; non-null
   * @param vocabulary  rates the fresh proofs for a minimum level; non-null
   * @return the policy
   * @since 00.86.00
   */
  public static Policy requireFreshProof(String policyName, StepUpRequirement requirement,
                                         Clock clock, AssuranceVocabulary vocabulary) {
    Objects.requireNonNull(policyName, "policyName");
    return Policy.named(policyName)
        .requireFreshProof(requirement, clock, vocabulary)
        .allowIf(ctx -> true)
        .build();
  }

  /**
   * Any-of: subject passes if it holds any of the given roles
   * or any of the given permissions. Useful when the policy
   * represents "anybody in this group".
   *
   * <p>Roles are matched through the registered role hierarchy and permissions with
   * terminal wildcards ({@link SubjectPredicates}, SL025): a holder of {@code doc:*} passes a
   * gate naming {@code doc:read}.
   *
   * @param policyName  non-blank policy name
   * @param roles       roles that pass the gate (any-of)
   * @param permissions permissions that pass the gate (any-of)
   */
  public static Policy anyRoleOrPermission(String policyName,
                                           Set<String> roles,
                                           Set<String> permissions) {
    Objects.requireNonNull(policyName, "policyName");
    Set<String> r = roles == null ? Set.of() : Set.copyOf(roles);
    Set<String> p = permissions == null ? Set.of() : Set.copyOf(permissions);
    if (r.isEmpty() && p.isEmpty()) {
      throw new IllegalArgumentException(
          "anyRoleOrPermission needs at least one role or permission");
    }
    PolicyBuilder b = Policy.named(policyName);
    boolean first = true;
    if (!r.isEmpty()) {
      b = b.allowIf(SubjectPredicates.hasAnyRole(r.toArray(new String[0])));
      first = false;
    }
    for (String perm : p) {
      b = first
          ? b.allowIf(SubjectPredicates.hasPermission(perm))
          : b.orIf(SubjectPredicates.hasPermission(perm));
      first = false;
    }
    return b.deny("must hold one of roles=" + r + " or permissions=" + p).build();
  }

  /**
   * IP allow-list pattern: subject's request must come from an
   * address in {@code allowedCidrs} (CIDR notation, e.g.
   * {@code "10.0.0.0/8"}). The request IP is read from the access
   * context attribute keyed by {@code ipAttributeKey} (typically
   * {@code "clientAddress"} in REST setups).
   *
   * <p>The CIDR check is rudimentary on purpose — it supports IPv4
   * prefixes only; for IPv6 / proxy-chain scenarios use a custom
   * predicate.
   *
   * <p>JS-SEC-157: the allow-list restricts <em>authenticated</em> requests to
   * the listed networks. {@code @RequiresPolicy} and
   * {@code JCustosEnforcer.requirePolicy} refuse a request without an
   * authenticated subject before the address is looked at; wrap the policy in
   * {@link #anonymous(Policy)} if the address alone is meant to open the door.
   *
   * @param policyName     non-blank policy name
   * @param ipAttributeKey context attribute key holding the request IP
   * @param allowedCidrs   IPv4 CIDR ranges (e.g. {@code "10.0.0.0/8"})
   */
  public static Policy ipAllowList(String policyName,
                                   String ipAttributeKey,
                                   String... allowedCidrs) {
    Objects.requireNonNull(policyName, "policyName");
    Objects.requireNonNull(ipAttributeKey, "ipAttributeKey");
    if (allowedCidrs == null || allowedCidrs.length == 0) {
      throw new IllegalArgumentException("ipAllowList needs at least one CIDR");
    }
    Set<String> cidrs = new LinkedHashSet<>(Arrays.asList(allowedCidrs));
    Predicate<PolicyContext> allowed = ctx -> {
      Object ip = ctx.accessContext().attributes().get(ipAttributeKey);
      if (!(ip instanceof String ipStr)) {
        return false;
      }
      return cidrs.stream().anyMatch(c -> ipv4InCidr(ipStr, c));
    };
    return Policy.named(policyName)
        .allowIf(allowed)
        .deny("request IP not in allow-list " + cidrs)
        .build();
  }

  /**
   * Opts a policy in to anonymous evaluation (JS-SEC-157, CWE-306): the
   * returned copy is evaluated by {@code @RequiresPolicy} and
   * {@code JCustosEnforcer.requirePolicy} even when the request carries no
   * authenticated subject. Without the opt-in those paths answer
   * <em>unauthenticated</em> and never consult the policy.
   *
   * <pre>
   * registry.register(JCustosPolicies.anonymous(
   *     JCustosPolicies.ipAllowList("status.office-only", "clientAddress", "10.0.0.0/8")));
   * </pre>
   *
   * <p>Use it only where a resource is meant to be reachable without signing
   * in. The opt-in belongs to the registered policy itself: for
   * {@link #allOf(String, Policy...)} and {@link #anyOf(String, Policy...)}
   * the combined policy decides, the flags of its children are not consulted.
   *
   * @param policy the policy to open for anonymous requests; non-null
   * @return a copy of {@code policy} with {@link Policy#allowsAnonymous()} set
   * @see PolicyBuilder#allowAnonymous()
   * @since 00.84.00
   */
  public static Policy anonymous(Policy policy) {
    Objects.requireNonNull(policy, "policy");
    return switch (policy) {
      case NamedPolicy named -> named.allowingAnonymous();
      case CompositePolicy composite -> composite.allowingAnonymous();
    };
  }

  /**
   * Combinator: all sub-policies must pass.
   *
   * <p>The children are evaluated in order, each at most once, and their
   * decision is passed on unchanged (ER39, CWE-684; decision ER39-D1):
   * <ol>
   *   <li>The first child that answers {@code Denied} ends the evaluation; its
   *       decision, with its own reason, is the answer.</li>
   *   <li>Otherwise, when a child answered {@code StepUpRequired}, the first such
   *       decision is the answer - method, reason and
   *       {@link PolicyDecision.StepUpRequired#requirement() requirement} included -
   *       so the adapter starts the step-up instead of refusing the request.</li>
   *   <li>Otherwise every child allowed, and the answer is {@code Allowed}.</li>
   * </ol>
   * A {@code Denied} takes precedence over a {@code StepUpRequired} regardless of
   * the order of the children, just as a deny rule is checked before a step-up rule
   * inside one policy: a subject that another child refuses is not asked for a
   * step-up that could not open the door.
   *
   * <p>Until 00.87.00 every child decision other than {@code Allowed} became a
   * generic {@code Denied("not all child policies passed")}, so a step-up child
   * never reached the adapter's step-up route.
   *
   * <pre>
   * registry.register(JCustosPolicies.allOf("account.delete",
   *     JCustosPolicies.ownerOrAdmin("account", "ownerId"),
   *     JCustosPolicies.requireFreshProof("account.delete.proof",
   *         StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE))));
   * </pre>
   *
   * @param policyName  non-blank policy name for the combined policy
   * @param children    at least one child policy; none of them {@code null}
   * @return the combined policy
   * @throws IllegalArgumentException when no child is given or the name is blank
   * @throws NullPointerException     when a child is {@code null}
   */
  public static Policy allOf(String policyName, Policy... children) {
    Objects.requireNonNull(policyName, "policyName");
    if (children == null || children.length == 0) {
      throw new IllegalArgumentException("allOf needs at least one child");
    }
    return new CompositePolicy(policyName, CompositePolicy.Mode.ALL, List.of(children));
  }

  /**
   * Combinator: any sub-policy passing is enough.
   *
   * <p>The children are tried in order, each at most once (ER39, CWE-684;
   * decision ER39-D2):
   * <ol>
   *   <li>The first child that answers {@code Allowed} wins.</li>
   *   <li>Otherwise, when a child answered {@code StepUpRequired}, the first such
   *       decision is passed on unchanged - the step-up can still satisfy the
   *       combination.</li>
   *   <li>Otherwise the answer is {@code Denied("no child policy passed")}.</li>
   * </ol>
   *
   * <p>Until 00.87.00 the combination answered {@code Denied} whenever no child
   * allowed, so a step-up child could never satisfy it.
   *
   * @param policyName  non-blank policy name for the combined policy
   * @param children    at least one child policy; none of them {@code null}
   * @return the combined policy
   * @throws IllegalArgumentException when no child is given or the name is blank
   * @throws NullPointerException     when a child is {@code null}
   */
  public static Policy anyOf(String policyName, Policy... children) {
    Objects.requireNonNull(policyName, "policyName");
    if (children == null || children.length == 0) {
      throw new IllegalArgumentException("anyOf needs at least one child");
    }
    return new CompositePolicy(policyName, CompositePolicy.Mode.ANY, List.of(children));
  }

  // ── IPv4-CIDR matching, deliberately minimal ───────────────────

  private static boolean ipv4InCidr(String ip, String cidr) {
    try {
      int slash = cidr.indexOf('/');
      if (slash < 0) {
        return false;
      }
      int prefix = Integer.parseInt(cidr.substring(slash + 1));
      if (prefix < 0 || prefix > 32) {
        return false;
      }
      long ipBits = ipv4ToLong(ip);
      long cidrBits = ipv4ToLong(cidr.substring(0, slash));
      if (ipBits < 0 || cidrBits < 0) {
        return false;
      }
      long mask = prefix == 0 ? 0L : (~0L << (32 - prefix)) & 0xFFFFFFFFL;
      return (ipBits & mask) == (cidrBits & mask);
    } catch (NumberFormatException e) {
      return false;
    }
  }

  private static long ipv4ToLong(String ip) {
    String[] parts = ip.split("\\.");
    if (parts.length != 4) {
      return -1;
    }
    long out = 0;
    for (String p : parts) {
      int n = Integer.parseInt(p);
      if (n < 0 || n > 255) {
        return -1;
      }
      out = (out << 8) | n;
    }
    return out & 0xFFFFFFFFL;
  }
}
