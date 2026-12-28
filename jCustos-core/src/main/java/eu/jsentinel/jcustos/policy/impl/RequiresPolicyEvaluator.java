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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.PolicyDecisions;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.api.ResourceResolution;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;

import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Bridges {@link RequiresPolicy} into the existing
 * {@link AuthorizationEvaluator} pipeline.
 * <p>
 * Behaviour:
 * <ol>
 *   <li>Resolve the configured {@link PolicyRegistry} via
 *       {@link JCustosServiceResolver#policyRegistry()}.</li>
 *   <li>JS-SEC-157 (CWE-306): a request without an authenticated subject is
 *       answered with {@code Unauthenticated} before the policy runs, unless
 *       the policy opted in to anonymous evaluation
 *       ({@link eu.jsentinel.jcustos.policy.api.Policy#allowsAnonymous()}). A
 *       policy that looks at no subject — a time window, an address
 *       allow-list — used to admit anonymous callers.</li>
 *   <li>SC010 (CWE-863, CWE-639, CWE-636): when the access attributes carry
 *       a {@link ResourceRef} (key {@link ResourceRef#ATTRIBUTE_KEY}), it is
 *       resolved once through the {@link ResourceResolverRegistry}
 *       ({@link ResourceResolution#of(ResourceRef)}). A reference whose tenant
 *       contradicts the tenant its resolver declares for the stored resource
 *       is answered with {@code Forbidden}
 *       ({@link #REASON_RESOURCE_TENANT_MISMATCH}), one the registered
 *       resolver does not know, fails on or cannot read the attributes of
 *       with {@code Forbidden} ({@link #REASON_RESOURCE_NOT_FOUND}) - in both
 *       cases before the policy runs, with a {@code Denied}
 *       {@link PolicyEvaluated} event. Up to 00.86.00 the policy ran with an
 *       empty attribute map, so a {@code denyIf(..)} rule over resource
 *       attributes did not apply and a role-based allow rule granted. A
 *       reference of a type no resolver answers for reaches the policy as
 *       before, without attributes.</li>
 *   <li>Build a {@link PolicyContext} from the inbound
 *       {@link AccessContext}. SB16 (CWE-639): the attributes of a resolved
 *       reference are handed to the policy as
 *       {@link PolicyContext#resourceAttributes()}; a stored tenant the
 *       resolver declares is added under
 *       {@link JCustosPolicies#RESOURCE_TENANT_KEY}. The resolution itself
 *       travels under {@link ResourceResolution#ATTRIBUTE_KEY} in the access
 *       attributes (replacing a value the caller put there), so the resource
 *       predicates of the policy read the same answer
 *       ({@link PolicyContext#resourceResolution()}).</li>
 *   <li>Evaluate the named policy. SL024 (CWE-367): the policy is read once through
 *       {@link PolicyRegistry#find(String)}; that instance's
 *       {@link Policy#allowsAnonymous()} (together with
 *       {@link PolicyRegistry#allowsAnonymous(String)}, both must agree) and its
 *       {@link Policy#evaluate(PolicyContext)} decide. Only when {@code find(..)}
 *       does not answer is {@link PolicyRegistry#evaluate(String, PolicyContext)}
 *       called. If the policy is not registered, the registry returns a
 *       {@code Denied("unknown policy: ...")} — this evaluator never throws.
 *       SC064 (CWE-636, CWE-755): a policy that throws while it is evaluated,
 *       or answers no decision, is refused with {@code Forbidden}
 *       ({@link #REASON_EVALUATION_FAILED}) and audited as {@code Denied}.</li>
 *   <li>Publish a {@link PolicyEvaluated} audit event so consumers get
 *       per-policy visibility on top of the adapter's coarse
 *       access-level audit.</li>
 *   <li>Bridge the {@link PolicyDecision} down to an
 *       {@link AuthorizationDecision} via {@link PolicyDecisions}.</li>
 * </ol>
 *
 * <p>The evaluator has a no-arg constructor so it can be instantiated
 * by the Vaadin instantiator and by reflection in the REST/standalone
 * adapters. State is intentionally absent — every dependency is
 * resolved per evaluation through the static resolver, matching the
 * pattern of {@code RequiresRoleEvaluator}.
 */
@ExperimentalJCustosApi
public final class RequiresPolicyEvaluator
    implements AuthorizationEvaluator<RequiresPolicy> {

  /**
   * Reason carried by the {@code Unauthenticated} decision and the
   * {@link PolicyEvaluated} audit event when a policy that did not opt in to
   * anonymous evaluation meets a request without a subject (JS-SEC-157).
   *
   * @since 00.84.00
   */
  public static final String REASON_NO_SUBJECT = "no-subject";

  /**
   * Reason carried by the {@code Forbidden} decision and the {@link PolicyEvaluated} audit event
   * when the {@link ResourceRef} of the request claims another tenant than the one its resolver
   * declares for the stored resource (SC010). The stored tenant is never named.
   *
   * @since 00.87.00
   */
  public static final String REASON_RESOURCE_TENANT_MISMATCH =
      ResourceResolution.REASON_TENANT_MISMATCH;

  /**
   * Reason carried by the {@code Forbidden} decision and the {@link PolicyEvaluated} audit event
   * when the registered resolver does not know the {@link ResourceRef} of the request, fails on
   * it, or cannot read its attributes (SC010).
   *
   * @since 00.87.00
   */
  public static final String REASON_RESOURCE_NOT_FOUND = ResourceResolution.REASON_NOT_FOUND;

  /**
   * Reason carried by the {@code Forbidden} decision and the {@link PolicyEvaluated} audit event
   * when the policy throws while it is evaluated, or answers no decision (SC064, CWE-636,
   * CWE-755). Until 00.86.00 the exception left the evaluator, so the adapter answered with an
   * error and no {@link PolicyEvaluated} event was written.
   *
   * @since 00.87.00
   */
  public static final String REASON_EVALUATION_FAILED = "policy-evaluation-failed";

  /** Creates a new evaluator instance. */
  public RequiresPolicyEvaluator() {
  }

  @Override
  public AuthorizationDecision evaluate(AccessContext context, RequiresPolicy annotation) {
    return evaluate(context, annotation.value());
  }

  /**
   * Evaluates the named policy for {@code context} exactly as
   * {@code @RequiresPolicy(policyName)} would: the subject check of
   * JS-SEC-157, the evaluation through the configured {@link PolicyRegistry}
   * and one {@link PolicyEvaluated} audit event for the decision.
   *
   * <p>SB11 (CWE-778): the single code path for every policy check -
   * {@code JCustosEnforcer.requirePolicy(..)} delegates here as well, so a
   * hand-written check is as visible in the audit log as an annotated one.
   * Since 00.87.00 (SL218) the Vaadin starter's {@code @SecureRoute(policy = ...)}
   * and the click of a {@code SecuredUi} action take the same path through
   * {@link #evaluateDecision(AccessContext, String)}.
   *
   * @param context    the access context of the call; its operation and
   *                   resource name are what the policy sees
   * @param policyName the registered policy name
   * @return the bridged decision; {@code Unauthenticated} with
   * {@link #REASON_NO_SUBJECT} when no subject is bound and the policy did
   * not opt in to anonymous evaluation; {@code Forbidden} with
   * {@link #REASON_RESOURCE_TENANT_MISMATCH} or {@link #REASON_RESOURCE_NOT_FOUND}
   * when the {@link ResourceRef} of the context does not denote a resource
   * (SC010); {@code Forbidden} with {@link #REASON_EVALUATION_FAILED} when the
   * policy throws or answers no decision (SC064)
   * @since 00.84.30
   */
  public AuthorizationDecision evaluate(AccessContext context, String policyName) {
    Outcome outcome = run(context, policyName, true);
    return outcome.subjectMissing()
        ? AuthorizationDecision.unauthenticated(REASON_NO_SUBJECT)
        : PolicyDecisions.toAuthorizationDecision(outcome.decision());
  }

  /**
   * Evaluates the named policy as {@link #evaluate(AccessContext, String)} does - subject check
   * of JS-SEC-157, resolution of a {@link ResourceRef} (SC010), the policy instance read once
   * (SL024) and one {@link PolicyEvaluated} audit event - and returns the raw
   * {@link PolicyDecision} instead of its bridged {@link AuthorizationDecision} (SL218, CWE-778).
   * For an adapter that needs what the bridge leaves out, such as the {@code StepUpRequirement}
   * of a {@link PolicyDecision.StepUpRequired}: the Vaadin starter evaluates
   * {@code @SecureRoute(policy = ...)} and the click of a {@code SecuredUi} action through it, so
   * that those decisions are audited like {@code @RequiresPolicy}.
   *
   * @param context    the access context of the call; non-null
   * @param policyName the registered policy name; non-null
   * @return the decision; {@code Denied} with {@link #REASON_NO_SUBJECT} when no subject is bound
   *     and the policy did not opt in to anonymous evaluation - which
   *     {@link #evaluate(AccessContext, String)} answers with {@code Unauthenticated} - and
   *     {@code Denied} with {@link #REASON_RESOURCE_TENANT_MISMATCH} or
   *     {@link #REASON_RESOURCE_NOT_FOUND} for a reference that denotes no resource, and
   *     {@code Denied} with {@link #REASON_EVALUATION_FAILED} for a policy that throws (SC064)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PolicyDecision evaluateDecision(AccessContext context, String policyName) {
    return run(context, policyName, true).decision();
  }

  /**
   * As {@link #evaluateDecision(AccessContext, String)}, but without the {@link PolicyEvaluated}
   * event (SL218): for a component that looks ahead at a decision another step takes and audits -
   * the step-up guard of the Vaadin starter, which asks which proof a navigation lacks before the
   * {@code AuthorizationListener} decides it, or the visibility of a control, which is evaluated
   * on every attach and refresh. A decision that grants or refuses an access goes through
   * {@link #evaluateDecision(AccessContext, String)}.
   *
   * @param context    the access context of the call; non-null
   * @param policyName the registered policy name; non-null
   * @return the decision, as {@link #evaluateDecision(AccessContext, String)} returns it
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PolicyDecision previewDecision(AccessContext context, String policyName) {
    return run(context, policyName, false).decision();
  }

  /**
   * Publishes the {@link PolicyEvaluated} event of a decision an adapter took itself without
   * running the policy - for instance a refusal because the {@link PolicyRegistry} has no entry
   * for the name (SL218). A failing audit sink is logged with its class and never changes the
   * decision.
   *
   * @param context    the access context of the call; non-null
   * @param policyName the policy name; non-null
   * @param decision   the decision; non-null
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void publishDecision(AccessContext context, String policyName,
                                     PolicyDecision decision) {
    Objects.requireNonNull(context, "context");
    Objects.requireNonNull(policyName, "policyName");
    Objects.requireNonNull(decision, "decision");
    publish(decision, new PolicyContext(context, policyName, extractResourceRef(context), Map.of()));
  }

  /** The decision of one evaluation; {@code subjectMissing} for the JS-SEC-157 refusal. */
  private record Outcome(PolicyDecision decision, boolean subjectMissing) {
  }

  private Outcome run(AccessContext context, String policyName, boolean audit) {
    Objects.requireNonNull(context, "context");
    Objects.requireNonNull(policyName, "policyName");
    Optional<ResourceRef> resourceRef = extractResourceRef(context);

    PolicyRegistry registry = JCustosServiceResolver.policyRegistry();
    // SL024 (CWE-367): the policy is read once, so its anonymous flag and its rules come from the
    // same instance even when the registry exchanges it meanwhile. A registry whose find(...)
    // knows nothing about the name keeps the path through allowsAnonymous and evaluate.
    // The registry's own allowsAnonymous(..) answer is still required as well: a registry may
    // refuse anonymous evaluation from a source of its own (an allow-list), and the AND of both
    // answers can only fail closed.
    Optional<Policy> found = registry.find(policyName);
    Policy policy = found == null ? null : found.orElse(null);
    boolean allowsAnonymous = policy != null
        ? policy.allowsAnonymous() && registry.allowsAnonymous(policyName)
        : registry.allowsAnonymous(policyName);

    // JS-SEC-157 (CWE-306, CWE-684): a policy path is an authenticated path. Without a subject
    // the policy is not consulted - a subject-free policy (timeWindow, ipAllowList) would grant
    // to anybody who matches. Only a policy that opted in explicitly decides anonymous requests.
    if (context.subject().isEmpty() && !allowsAnonymous) {
      PolicyDecision refused = PolicyDecision.denied(REASON_NO_SUBJECT);
      if (audit) {
        publish(refused, new PolicyContext(context, policyName, resourceRef, Map.of()));
      }
      return new Outcome(refused, true);
    }

    // SB16 (CWE-639): the documented source "resolved resource attributes" - the resource is
    // resolved only once the request is allowed to reach the policy. SC010: exactly once.
    ResourceResolution resolution = resourceRef
        .map(ResourceResolution::of)
        .orElseGet(ResourceResolution::noReference);

    // SC010 (CWE-863, CWE-636): a reference that denotes nothing is refused before the policy
    // runs - with empty attributes a denyIf rule over the resource would not apply, and an
    // allow rule that needs no resource would grant. A type without a resolver stays as it was.
    if (resolution instanceof ResourceResolution.Unresolved unresolved
        && !ResourceResolution.REASON_NO_RESOLVER.equals(unresolved.reason())) {
      PolicyDecision refused = PolicyDecision.denied(unresolved.reason());
      if (audit) {
        publish(refused, new PolicyContext(context, policyName, resourceRef, Map.of()));
      }
      return new Outcome(refused, false);
    }

    PolicyContext policyContext = new PolicyContext(withResolution(context, resolution),
        policyName, resourceRef, policyAttributes(resolution));

    PolicyDecision policyDecision = decide(policy, registry, policyName, policyContext);

    if (audit) {
      publish(policyDecision, policyContext);
    }
    return new Outcome(policyDecision, false);
  }

  /**
   * Runs the policy. SL024: the instance read through {@code find(..)} decides -
   * {@link PolicyRegistry#evaluate(String, PolicyContext)} runs only for a registry whose
   * {@code find(..)} does not answer (contract change of the experimental SPI, 00.87.00).
   *
   * <p>SC064 (CWE-636, CWE-755): a policy that throws - a predicate over a backend that is down,
   * a resolver asked again from a predicate - or answers {@code null} is a refusal with
   * {@link #REASON_EVALUATION_FAILED}, never an exception out of the evaluator: the adapter
   * would answer {@code 500} without a {@link PolicyEvaluated} event. The WARN line names the
   * policy scrubbed and bounded and the failure by its class only (RF02, CWE-532, CWE-117).
   */
  private static PolicyDecision decide(Policy policy, PolicyRegistry registry, String policyName,
                                       PolicyContext policyContext) {
    try {
      PolicyDecision decision = policy != null
          ? policy.evaluate(policyContext)
          : registry.evaluate(policyName, policyContext);
      if (decision == null) {
        HasLogger.staticLogger().warn("Policy '{}' answered no decision; the request is refused",
            LogFieldScrubber.scrubAndBound(policyName));
        return PolicyDecision.denied(REASON_EVALUATION_FAILED);
      }
      return decision;
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("Policy '{}' could not be evaluated ({}); the request is "
              + "refused", LogFieldScrubber.scrubAndBound(policyName),
          failure.getClass().getName());
      return PolicyDecision.denied(REASON_EVALUATION_FAILED);
    }
  }

  /**
   * Extracts a {@link ResourceRef} from
   * {@link AccessContext#attributes()} under the canonical
   * {@link ResourceRef#ATTRIBUTE_KEY} key. Non-{@code ResourceRef}
   * values are ignored — adapters that put something else under the
   * key get a graceful {@code Optional.empty()} rather than a cast
   * failure.
   */
  private static Optional<ResourceRef> extractResourceRef(AccessContext context) {
    Object value = context.attributes().get(ResourceRef.ATTRIBUTE_KEY);
    if (value instanceof ResourceRef ref) {
      return Optional.of(ref);
    }
    return Optional.empty();
  }

  /**
   * The attributes a policy sees for {@code resolution}: the resolver's attributes of a
   * {@link ResourceResolution.Resolved} reference, plus its stored tenant under
   * {@link JCustosPolicies#RESOURCE_TENANT_KEY} when the resolver declares one; empty
   * otherwise. A resolver's {@code null} values are left out - an absent key reads as
   * {@code null} all the same.
   *
   * <p>RF02 (CWE-532, CWE-117) holds for the resolution itself
   * ({@link ResourceResolution#of(ResourceRef)}): its WARN lines name a failure by its class
   * only and carry the request-supplied resource id and type scrubbed and bounded
   * ({@link LogFieldScrubber#scrubAndBound(String)}).
   */
  private static Map<String, Object> policyAttributes(ResourceResolution resolution) {
    if (!(resolution instanceof ResourceResolution.Resolved resolved)) {
      return Map.of();
    }
    Map<String, Object> attributes = new HashMap<>();
    resolved.attributes().forEach((key, value) -> {
      if (key != null && value != null) {
        attributes.put(key, value);
      }
    });
    resolved.tenant().ifPresent(tenant -> attributes.put(JCustosPolicies.RESOURCE_TENANT_KEY, tenant));
    return attributes;
  }

  /**
   * The access context with the resolution under {@link ResourceResolution#ATTRIBUTE_KEY},
   * replacing whatever the caller put there; unchanged when there is no reference.
   */
  private static AccessContext withResolution(AccessContext context,
                                              ResourceResolution resolution) {
    if (resolution instanceof ResourceResolution.NoReference) {
      return context;
    }
    Map<String, Object> attributes = new HashMap<>(context.attributes());
    attributes.put(ResourceResolution.ATTRIBUTE_KEY, resolution);
    return new AccessContext(context.subject(), context.resourceType(), context.resourceName(),
        context.operation(), attributes);
  }

  private static void publish(PolicyDecision decision, PolicyContext context) {
    String subjectId = context.subject().map(JCustosSubject::subjectId).orElse(null);
    String label = label(decision);
    String reason = reason(decision);
    try {
      // SL218: the lookup of the sink fails as quietly as the sink itself - never the decision
      JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
      sink.publish(new PolicyEvaluated(
          Instant.now(Clock.systemUTC()),
          subjectId,
          context.policyName(),
          label,
          reason));
    } catch (RuntimeException auditFailure) {
      // never block authorisation because the audit sink failed - but say so (SB11, CWE-778);
      // RF02 (CWE-532, CWE-117): the sink's message may quote the event, so only its class
      HasLogger.staticLogger().warn("PolicyEvaluated for policy '{}' ({}) could not be "
              + "published ({})", LogFieldScrubber.scrubAndBound(context.policyName()), label,
          auditFailure.getClass().getName());
    }
  }

  private static String label(PolicyDecision decision) {
    return switch (decision) {
      case PolicyDecision.Allowed ignored -> "Allowed";
      case PolicyDecision.Denied ignored -> "Denied";
      case PolicyDecision.StepUpRequired ignored -> "StepUpRequired";
    };
  }

  private static String reason(PolicyDecision decision) {
    return switch (decision) {
      case PolicyDecision.Allowed allowed -> allowed.reason();
      case PolicyDecision.Denied denied -> denied.reason();
      case PolicyDecision.StepUpRequired stepUp ->
          stepUp.methodToken() + (stepUp.reason().isEmpty() ? "" : ":" + stepUp.reason());
    };
  }
}
