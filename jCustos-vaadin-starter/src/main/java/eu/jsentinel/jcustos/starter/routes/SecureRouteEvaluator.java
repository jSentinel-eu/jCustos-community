/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.starter.routes;

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionMatcher;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleMatcher;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Evaluator backing {@link SecureRoute}. Combines role, permission and
 * policy checks with the most-restrictive-wins precedence documented
 * on {@link SecureRoute}.
 *
 * <p>SC063 (CWE-863, since 00.87.00): {@code roles} and {@code permissions} are matched as
 * {@code @RequiresRole}, {@code @RequiresPermission} and {@code JCustosEnforcer} match them -
 * roles through the {@link eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy}
 * registered in {@link JCustosServiceResolver#roleHierarchy()}, looked up at every evaluation,
 * permissions with terminal wildcards ({@link PermissionMatcher}). Up to 00.86.00 both were
 * compared exactly, so a {@code SUPER_ADMIN} inheriting {@code ADMIN} or a holder of
 * {@code admin:*} was refused a route the annotation evaluators admit.
 *
 * <p>SB16 (CWE-639): the policy is evaluated with the route's access context
 * only - no {@code ResourceRef} and no resolved resource attributes. A
 * {@code JCustosPolicies.sameTenant(..)} policy denies here unless the access
 * attributes claim a resource tenant; tenant isolation of a concrete resource
 * belongs to {@code @RequiresPolicy} with a {@code ResourceRef} or to
 * {@code JCustosEnforcer.requirePolicy(.., ResourceRef)}.
 *
 * <p>SL218 (CWE-778, since 00.87.00): the policy is evaluated through
 * {@link RequiresPolicyEvaluator#evaluateDecision(AccessContext, String)}, the path of
 * {@code @RequiresPolicy}, and each evaluation writes one {@code PolicyEvaluated} event - with
 * the label {@code Allowed}, {@code Denied} or {@code StepUpRequired} - in addition to the
 * {@code AccessGranted}/{@code AccessDenied} of the {@code AuthorizationListener}; a policy the
 * registry does not know is audited as {@code Denied}. The policy instance is read once (SL024).
 * {@link #preview(AccessContext, SecureRoute)} evaluates without writing the event and leaves it
 * to {@link Preview#publishAudit()}.
 *
 * <p>00.86.00 (S5b, Architecture-WebAuthn 7.1): {@link #assess(AccessContext, SecureRoute)} is
 * the hook of the step-up guard ({@code eu.jsentinel.jcustos.starter.stepup.StepUpGuard}). It
 * returns the same decision as {@link #evaluate(AccessContext, SecureRoute)} and, for a
 * {@code StepUpRequired} of a fresh-proof policy ({@code JCustosPolicies.requireFreshProof}),
 * the {@link StepUpRequirement} the policy asked for, so that the guard can open a step-up
 * dialog for exactly that requirement instead of sending the visitor to the step-up route.
 * {@link #evaluate(AccessContext, SecureRoute)} itself is unchanged, and so is the mapping of
 * its decision by the Vaadin and REST adapters.
 *
 * @since 00.72.00
 */
public final class SecureRouteEvaluator implements AuthorizationEvaluator<SecureRoute> {

  @Override
  public AuthorizationDecision evaluate(AccessContext context, SecureRoute annotation) {
    return assess(context, annotation).decision();
  }

  /**
   * Evaluates {@code annotation} as {@link #evaluate(AccessContext, SecureRoute)} does and
   * keeps the {@link StepUpRequirement} of a fresh-proof policy (00.86.00, S5b): the hook the
   * step-up guard uses to open a dialog for that requirement.
   *
   * @param context    the access context of the navigation; non-null
   * @param annotation the annotation; non-null
   * @return the decision, with the requirement only when the decision is
   *         {@link AuthorizationDecision.StepUpRequired} and the policy carried one
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public Assessment assess(AccessContext context, SecureRoute annotation) {
    return assess(context, annotation, (List<Runnable>) null);
  }

  /**
   * As {@link #assess(AccessContext, SecureRoute)}, but without writing the
   * {@code PolicyEvaluated} audit event of the policy (SL218, since 00.87.00): for the step-up
   * guard, which looks at a navigation before the {@code AuthorizationListener} decides - and
   * audits - it. When the guard takes the navigation over itself, it writes the event of the
   * decision it acted on with {@link Preview#publishAudit()}, without evaluating the policy again.
   *
   * @param context    the access context of the navigation; non-null
   * @param annotation the annotation; non-null
   * @return the outcome, as {@link #assess(AccessContext, SecureRoute)} returns it, with the
   *     deferred audit event
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Preview preview(AccessContext context, SecureRoute annotation) {
    List<Runnable> deferred = new ArrayList<>(1);
    Assessment assessment = assess(context, annotation, deferred);
    return new Preview(assessment, deferred);
  }

  /**
   * The outcome of {@link #preview(AccessContext, SecureRoute)}: the assessment and the
   * {@code PolicyEvaluated} event of its policy, not yet written (SL218).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final class Preview {

    private final Assessment assessment;
    private final List<Runnable> deferred;
    private boolean published;

    private Preview(Assessment assessment, List<Runnable> deferred) {
      this.assessment = assessment;
      this.deferred = List.copyOf(deferred);
    }

    /** @return the assessment, as {@link #assess(AccessContext, SecureRoute)} returns it */
    public Assessment assessment() {
      return assessment;
    }

    /**
     * Writes the {@code PolicyEvaluated} event of the decision this preview took - once, and
     * without evaluating the policy again; nothing for an annotation without a policy or a
     * navigation without a subject. A failing audit sink changes nothing.
     */
    public void publishAudit() {
      if (published) {
        return;
      }
      published = true;
      deferred.forEach(Runnable::run);
    }
  }

  /** {@code deferred} null: the policy's event is written now; otherwise it is collected there. */
  private Assessment assess(AccessContext context, SecureRoute annotation,
                            List<Runnable> deferred) {
    Optional<JCustosSubject> maybeSubject = context.subject();
    if (maybeSubject.isEmpty()) {
      // R035: fail closed. A @SecureRoute always requires authentication —
      // even a constraint-less one means "any authenticated subject", never
      // "anyone". Granting an anonymous visitor here would turn annotating a
      // route to protect it into a no-op (fail-open on a security annotation).
      return new Assessment(new AuthorizationDecision.Unauthenticated(
          "No subject bound; @SecureRoute requires authentication."), Optional.empty());
    }

    AuthorizationDecision worst = new AuthorizationDecision.Granted();

    if (annotation.roles().length > 0) {
      worst = combine(worst, evaluateRoles(maybeSubject.get(), annotation.roles()));
    }
    if (annotation.permissions().length > 0) {
      worst = combine(worst, evaluatePermissions(maybeSubject.get(), annotation.permissions()));
    }
    Optional<StepUpRequirement> requirement = Optional.empty();
    if (!annotation.policy().isEmpty()) {
      // V00.73 (Prompt 012): real PolicyRegistry evaluation.
      Assessment policy = evaluatePolicy(context, annotation.policy(), deferred);
      worst = combine(worst, policy.decision());
      requirement = policy.requirement();
    }
    // the requirement belongs to the outcome only while the step-up is what decides it
    return worst instanceof AuthorizationDecision.StepUpRequired
        ? new Assessment(worst, requirement)
        : new Assessment(worst, Optional.empty());
  }

  /**
   * The outcome of {@link #assess(AccessContext, SecureRoute)}.
   *
   * @param decision    the decision, as {@link #evaluate(AccessContext, SecureRoute)} returns
   *                    it; non-null
   * @param requirement the requirement of the fresh-proof policy behind a
   *                    {@link AuthorizationDecision.StepUpRequired}; empty for every other
   *                    decision and for a step-up policy without a requirement; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record Assessment(AuthorizationDecision decision,
                           Optional<StepUpRequirement> requirement) {

    /** Validates the components; a requirement goes with a step-up decision only. */
    public Assessment {
      Objects.requireNonNull(decision, "decision must not be null");
      Objects.requireNonNull(requirement, "requirement must not be null");
      if (requirement.isPresent() && !(decision instanceof AuthorizationDecision.StepUpRequired)) {
        throw new IllegalArgumentException("a requirement goes with a step-up decision only");
      }
    }
  }

  /**
   * SL218 (CWE-778, CWE-1041): the policy runs through the evaluation path of
   * {@code @RequiresPolicy} ({@link RequiresPolicyEvaluator#evaluateDecision}), which writes the
   * {@code PolicyEvaluated} event; only the mapping onto an {@link Assessment} stays here. Up to
   * 00.86.00 this class ran the registry itself and audited nothing.
   */
  private static Assessment evaluatePolicy(AccessContext context, String policyName,
                                           List<Runnable> deferred) {
    PolicyRegistry registry = JCustosServiceResolver.policyRegistry();
    Optional<Policy> known = registry.find(policyName);
    if (known == null || known.isEmpty()) {
      String unknown = "@SecureRoute(policy=\"" + policyName + "\") — PolicyRegistry has no entry.";
      Runnable audit = () -> RequiresPolicyEvaluator.publishDecision(context, policyName,
          PolicyDecision.denied(unknown));
      if (deferred == null) {
        audit.run();
      } else {
        deferred.add(audit);
      }
      return new Assessment(new AuthorizationDecision.Forbidden(unknown), Optional.empty());
    }
    RequiresPolicyEvaluator evaluator = new RequiresPolicyEvaluator();
    PolicyDecision decision;
    if (deferred == null) {
      decision = evaluator.evaluateDecision(context, policyName);
    } else {
      PolicyDecision previewed = evaluator.previewDecision(context, policyName);
      deferred.add(() -> RequiresPolicyEvaluator.publishDecision(context, policyName, previewed));
      decision = previewed;
    }
    if (decision instanceof PolicyDecision.Allowed) {
      return new Assessment(new AuthorizationDecision.Granted(), Optional.empty());
    }
    if (decision instanceof PolicyDecision.StepUpRequired stepUp) {
      // SecureRoute does not declare a specific step-up method; use
      // the policy's reason as the diagnostic. 00.86.00 (S5a, Architecture 4.3): the method
      // token of a fresh-proof policy - HARDWARE for a key-only requirement - as on REST.
      String reason = stepUp.reason();
      return new Assessment(new AuthorizationDecision.StepUpRequired(
          reason == null || reason.isEmpty()
              ? "step-up required for policy \"" + policyName + "\""
              : reason,
          stepUp.methodToken()), stepUp.requirement());
    }
    // Denied — fail closed
    String reason = decision instanceof PolicyDecision.Denied d
        ? d.reason()
        : "policy \"" + policyName + "\" denied access";
    return new Assessment(new AuthorizationDecision.Forbidden(
        reason == null || reason.isEmpty()
            ? "policy \"" + policyName + "\" denied access"
            : reason), Optional.empty());
  }

  // Roles: any-of, through the registered role hierarchy (SC063, CWE-863) - the matching of
  // @RequiresRole and JCustosEnforcer; the hierarchy is looked up at every navigation
  private static AuthorizationDecision evaluateRoles(JCustosSubject subject, String[] roles) {
    Set<RoleName> subjectRoles = subject instanceof HasRoles hr
        ? copy(hr.roleNames()) : Collections.emptySet();
    List<RoleName> required = Arrays.stream(roles).map(RoleName::new).toList();
    boolean any = RoleMatcher.containsAnyImplied(subjectRoles, required,
        JCustosServiceResolver.roleHierarchy());
    return any
        ? new AuthorizationDecision.Granted()
        : new AuthorizationDecision.Forbidden(
            "Subject lacks any of the required roles: " + Arrays.toString(roles));
  }

  // Permissions: all-of, with terminal wildcards (SC063, CWE-863) - the matching of
  // @RequiresPermission and JCustosEnforcer: "doc:*" covers "doc:read", not "docs:read"
  private static AuthorizationDecision evaluatePermissions(JCustosSubject subject, String[] perms) {
    Set<PermissionName> subjectPerms = subject instanceof HasPermissions hp
        ? copy(hp.permissionNames()) : Collections.emptySet();
    List<PermissionName> required = Arrays.stream(perms).map(PermissionName::new).toList();
    boolean missing = !PermissionMatcher.containsAll(subjectPerms, required);
    return missing
        ? new AuthorizationDecision.Forbidden(
            "Subject lacks one or more required permissions: " + Arrays.toString(perms))
        : new AuthorizationDecision.Granted();
  }

  private static <T> Set<T> copy(Collection<T> coll) {
    return coll == null ? Collections.emptySet() : new HashSet<>(coll);
  }

  /**
   * Combines two decisions according to the precedence:
   * Unauthenticated &gt; Forbidden &gt; StepUpRequired &gt; Granted.
   */
  private static AuthorizationDecision combine(AuthorizationDecision a, AuthorizationDecision b) {
    return rank(a) >= rank(b) ? a : b;
  }

  private static int rank(AuthorizationDecision d) {
    return switch (d) {
      case AuthorizationDecision.Unauthenticated ignored -> 3;
      case AuthorizationDecision.Forbidden ignored -> 2;
      case AuthorizationDecision.StepUpRequired ignored -> 1;
      case AuthorizationDecision.Granted ignored -> 0;
    };
  }
}
