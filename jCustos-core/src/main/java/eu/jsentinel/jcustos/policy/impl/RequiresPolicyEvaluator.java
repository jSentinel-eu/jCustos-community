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
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.PolicyDecisions;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.StoredTenant;

import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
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
 *   <li>Build a {@link PolicyContext} from the inbound
 *       {@link AccessContext}. SB16 (CWE-639): when the access attributes
 *       carry a {@link ResourceRef} (key {@link ResourceRef#ATTRIBUTE_KEY}),
 *       its attributes are resolved once through the
 *       {@link ResourceResolverRegistry} and handed to the policy as
 *       {@link PolicyContext#resourceAttributes()}; a stored tenant the
 *       resolver declares is added under
 *       {@link JCustosPolicies#RESOURCE_TENANT_KEY}. A reference the resolver
 *       does not know, or whose tenant contradicts the stored one, yields an
 *       empty map.</li>
 *   <li>Evaluate the named policy. If the policy is not registered, the
 *       registry returns a {@code Denied("unknown policy: ...")} — this
 *       evaluator never throws.</li>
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
   *
   * @param context    the access context of the call; its operation and
   *                   resource name are what the policy sees
   * @param policyName the registered policy name
   * @return the bridged decision; {@code Unauthenticated} with
   * {@link #REASON_NO_SUBJECT} when no subject is bound and the policy did
   * not opt in to anonymous evaluation
   * @since 00.84.30
   */
  public AuthorizationDecision evaluate(AccessContext context, String policyName) {
    Optional<ResourceRef> resourceRef = extractResourceRef(context);

    PolicyRegistry registry = JCustosServiceResolver.policyRegistry();

    // JS-SEC-157 (CWE-306, CWE-684): a policy path is an authenticated path. Without a subject
    // the policy is not consulted - a subject-free policy (timeWindow, ipAllowList) would grant
    // to anybody who matches. Only a policy that opted in explicitly decides anonymous requests.
    if (context.subject().isEmpty() && !registry.allowsAnonymous(policyName)) {
      publish(PolicyDecision.denied(REASON_NO_SUBJECT),
          new PolicyContext(context, policyName, resourceRef, Map.of()));
      return AuthorizationDecision.unauthenticated(REASON_NO_SUBJECT);
    }

    // SB16 (CWE-639): the documented source "resolved resource attributes" - the resource is
    // resolved only once the request is allowed to reach the policy
    PolicyContext policyContext = new PolicyContext(context, policyName, resourceRef,
        resourceRef.map(RequiresPolicyEvaluator::resolvedAttributes).orElse(Map.of()));

    PolicyDecision policyDecision = registry.evaluate(policyName, policyContext);

    publish(policyDecision, policyContext);

    return PolicyDecisions.toAuthorizationDecision(policyDecision);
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
   * The resolver's attributes of {@code ref}, plus its stored tenant under
   * {@link JCustosPolicies#RESOURCE_TENANT_KEY} when the resolver declares
   * one; empty when the reference does not resolve. A failing registry
   * yields an empty map, so tenant and attribute checks deny.
   *
   * <p>RF02 (CWE-532, CWE-117): the WARN line names the failure by its class
   * only - a resolver's message may quote a JDBC URL or credentials - and
   * carries the request-supplied resource type and id scrubbed of line and
   * field separators and cut to {@link LogFieldScrubber#MAX_BOUNDED_LENGTH}
   * characters ({@link LogFieldScrubber#scrubAndBound(String)}).
   */
  private static Map<String, Object> resolvedAttributes(ResourceRef ref) {
    try {
      ResourceResolverRegistry resources = JCustosServiceResolver.resourceResolverRegistry();
      Optional<Map<String, Object>> attributes = resources.resolveAttributes(ref);
      if (attributes == null || attributes.isEmpty()) {
        return Map.of();
      }
      Map<String, Object> resolved = new HashMap<>(attributes.get());
      if (resources.resolveTenant(ref) instanceof StoredTenant.Stored stored) {
        resolved.put(JCustosPolicies.RESOURCE_TENANT_KEY, stored.tenant());
      }
      return resolved;
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("Attributes of resource '{}' of type '{}' could not be "
              + "resolved ({}); the policy sees none",
          LogFieldScrubber.scrubAndBound(ref.resourceId()),
          LogFieldScrubber.scrubAndBound(ref.resourceType()), failure.getClass().getName());
      return Map.of();
    }
  }

  private static void publish(PolicyDecision decision, PolicyContext context) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    String subjectId = context.subject().map(JCustosSubject::subjectId).orElse(null);
    String label = label(decision);
    String reason = reason(decision);
    try {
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
          stepUp.method().name() + (stepUp.reason().isEmpty() ? "" : ":" + stepUp.reason());
    };
  }
}
