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

import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

/**
 * Evaluator backing {@link SecureRoute}. Combines role, permission and
 * policy checks with the most-restrictive-wins precedence documented
 * on {@link SecureRoute}.
 *
 * <p>SB16 (CWE-639): the policy is evaluated with the route's access context
 * only - no {@code ResourceRef} and no resolved resource attributes. A
 * {@code JCustosPolicies.sameTenant(..)} policy denies here unless the access
 * attributes claim a resource tenant; tenant isolation of a concrete resource
 * belongs to {@code @RequiresPolicy} with a {@code ResourceRef} or to
 * {@code JCustosEnforcer.requirePolicy(.., ResourceRef)}.
 *
 * @since 00.72.00
 */
public final class SecureRouteEvaluator implements AuthorizationEvaluator<SecureRoute> {

  @Override
  public AuthorizationDecision evaluate(AccessContext context, SecureRoute annotation) {
    Optional<JCustosSubject> maybeSubject = context.subject();
    if (maybeSubject.isEmpty()) {
      // R035: fail closed. A @SecureRoute always requires authentication —
      // even a constraint-less one means "any authenticated subject", never
      // "anyone". Granting an anonymous visitor here would turn annotating a
      // route to protect it into a no-op (fail-open on a security annotation).
      return new AuthorizationDecision.Unauthenticated(
          "No subject bound; @SecureRoute requires authentication.");
    }

    AuthorizationDecision worst = new AuthorizationDecision.Granted();

    if (annotation.roles().length > 0) {
      worst = combine(worst, evaluateRoles(maybeSubject.get(), annotation.roles()));
    }
    if (annotation.permissions().length > 0) {
      worst = combine(worst, evaluatePermissions(maybeSubject.get(), annotation.permissions()));
    }
    if (!annotation.policy().isEmpty()) {
      // V00.73 (Prompt 012): real PolicyRegistry evaluation.
      worst = combine(worst, evaluatePolicy(context, maybeSubject.get(), annotation.policy()));
    }
    return worst;
  }

  private static AuthorizationDecision evaluatePolicy(AccessContext context,
                                                      JCustosSubject subject,
                                                      String policyName) {
    PolicyRegistry registry = JCustosServiceResolver.policyRegistry();
    Optional<Policy> known = registry.find(policyName);
    if (known.isEmpty()) {
      return new AuthorizationDecision.Forbidden(
          "@SecureRoute(policy=\"" + policyName + "\") — PolicyRegistry has no entry.");
    }
    PolicyContext pc = new PolicyContext(context, policyName);
    PolicyDecision decision = registry.evaluate(policyName, pc);
    if (decision instanceof PolicyDecision.Allowed) {
      return new AuthorizationDecision.Granted();
    }
    if (decision instanceof PolicyDecision.StepUpRequired stepUp) {
      // SecureRoute does not declare a specific step-up method; use
      // the policy's reason as the diagnostic. 00.86.00 (S5a, Architecture 4.3): the method
      // token of a fresh-proof policy - HARDWARE for a key-only requirement - as on REST.
      String reason = stepUp.reason();
      return new AuthorizationDecision.StepUpRequired(
          reason == null || reason.isEmpty()
              ? "step-up required for policy \"" + policyName + "\""
              : reason,
          stepUp.methodToken());
    }
    // Denied — fail closed
    String reason = decision instanceof PolicyDecision.Denied d
        ? d.reason()
        : "policy \"" + policyName + "\" denied access";
    return new AuthorizationDecision.Forbidden(
        reason == null || reason.isEmpty()
            ? "policy \"" + policyName + "\" denied access"
            : reason);
  }

  // Roles: any-of
  private static AuthorizationDecision evaluateRoles(JCustosSubject subject, String[] roles) {
    Set<RoleName> subjectRoles = subject instanceof HasRoles hr
        ? copy(hr.roleNames()) : Collections.emptySet();
    boolean any = Arrays.stream(roles).anyMatch(r -> subjectRoles.contains(new RoleName(r)));
    return any
        ? new AuthorizationDecision.Granted()
        : new AuthorizationDecision.Forbidden(
            "Subject lacks any of the required roles: " + Arrays.toString(roles));
  }

  // Permissions: all-of
  private static AuthorizationDecision evaluatePermissions(JCustosSubject subject, String[] perms) {
    Set<PermissionName> subjectPerms = subject instanceof HasPermissions hp
        ? copy(hp.permissionNames()) : Collections.emptySet();
    boolean missing = Arrays.stream(perms).anyMatch(p -> !subjectPerms.contains(new PermissionName(p)));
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
