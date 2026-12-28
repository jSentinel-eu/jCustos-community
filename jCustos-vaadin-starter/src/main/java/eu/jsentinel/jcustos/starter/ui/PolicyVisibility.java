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
package eu.jsentinel.jcustos.starter.ui;

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.components.SecuredBindingRegistry;
import eu.jsentinel.jcustos.components.SecuredVisibilityMode;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.starter.stepup.StepUpGuard;
import com.vaadin.flow.component.Component;

import java.util.Optional;

/**
 * V00.73 policy-aware visibility helper for {@link SecuredUi}.
 *
 * <p>Adds an attach listener that resolves the current
 * {@link JCustosSubject}, builds a {@code PolicyContext}, and asks
 * the configured {@link PolicyRegistry} how to render the component.
 * The same instance is re-evaluated on every attach so navigation
 * between routes refreshes the decision (mirrors V00.71
 * {@code SecuredVisibility.apply(...)} semantics), and - since 00.84.00 -
 * whenever {@code SecuredVisibility.refreshAll(UI)} runs for its UI (R8,
 * JS-SEC-167).
 *
 * <p>Diagnostic logging differentiates the two denial paths
 * (Konzept §8.4):
 * <ul>
 *   <li>"no subject" — log INFO {@code secured-ui/no-subject}</li>
 *   <li>"policy denied" — log FINE {@code secured-ui/policy-denied}</li>
 *   <li>"unknown policy" — log WARNING {@code secured-ui/unknown-policy}</li>
 * </ul>
 *
 * <p>SB16 (CWE-639): the context is resource-free - no {@code ResourceRef},
 * no resolved resource attributes, no access attributes - so a
 * {@code JCustosPolicies.sameTenant(..)} policy always denies here, and so do
 * the {@code ResourcePredicates}. Components that depend on a concrete
 * resource are guarded with {@code JCustosEnforcer.requirePolicy(.., ResourceRef)}.
 *
 * <p>SL218 (CWE-778, since 00.87.00): the policy is evaluated through
 * {@link RequiresPolicyEvaluator}, the path of {@code @RequiresPolicy} (the policy instance read
 * once, SL024). The evaluation of the visibility - on attach, on refresh and for the step-up
 * look-ahead - writes no audit event, so attaching and refreshing controls does not flood the
 * audit trail; it sees the operation {@value #OPERATION_EVALUATE}. The decision on a click
 * ({@link #isClickAllowed(String)}) writes one {@code PolicyEvaluated} event and sees the
 * operation {@value #OPERATION_CLICK}, so that a policy can tell the two apart. Up to 00.86.00
 * the click saw {@code evaluate} as well and was not audited as a policy decision.
 *
 * <p>00.86.00 (S5b): the step-up hook. A binding installed as step-up capable - only
 * {@code SecuredUi.action(...)}, which evaluates the policy again at the click - stays usable
 * while the policy answers {@code StepUpRequired} with a {@code StepUpRequirement} and the UI
 * has a {@link StepUpGuard}: the click opens the step-up dialog instead of being refused.
 * Every other binding, and every binding without a guard or with a step-up policy that carries
 * no requirement, treats the step-up as a denial, as before.
 *
 * @since 00.73.00
 */
final class PolicyVisibility {

  /** Resource type of the access context a control's policy sees. */
  static final String RESOURCE_TYPE = "ui-component";
  /** Operation of the visibility evaluation (attach, refresh, step-up look-ahead). */
  static final String OPERATION_EVALUATE = "evaluate";
  /** Operation of the decision on a click (SL218, since 00.87.00). */
  static final String OPERATION_CLICK = "click";

  private PolicyVisibility() {
    throw new AssertionError("no instances");
  }

  /**
   * Wires {@code component} to evaluate {@code policyName} on attach.
   * Applies the chosen visibility {@code mode} on denied/missing.
   */
  static void install(Component component, String policyName, SecuredVisibilityMode mode) {
    install(component, policyName, mode, false);
  }

  /**
   * {@link #install(Component, String, SecuredVisibilityMode)} for a binding that can offer the
   * step-up (00.86.00, S5b): with {@code stepUpCapable} the component stays usable while only a
   * fresh proof is missing and the UI has a {@link StepUpGuard}. Only a binding that evaluates
   * the policy again when it is used may pass {@code true}.
   */
  static void install(Component component, String policyName, SecuredVisibilityMode mode,
                      boolean stepUpCapable) {
    component.addAttachListener(e -> applyOnce(component, policyName, mode, stepUpCapable));
    // Also evaluate immediately so tests that don't go through Vaadin's
    // attach lifecycle still see the initial verdict.
    applyOnce(component, policyName, mode, stepUpCapable);
    // R8 (JS-SEC-167): SecuredVisibility.refreshAll(UI) evaluates the policy again when the
    // subject's roles change while the view stays open.
    SecuredBindingRegistry.register(component,
        () -> applyOnce(component, policyName, mode, stepUpCapable));
  }

  /**
   * The decision of a click on a control bound with {@code requiresPolicy(..)} (SL218, CWE-778):
   * the policy for the current subject, as {@link #install} evaluates it for the visibility,
   * through the evaluation path of {@code @RequiresPolicy}, with
   * the operation {@value #OPERATION_CLICK}, and with one {@code PolicyEvaluated} event per click
   * - also when no subject is bound ({@code no-subject}) or the policy is unknown.
   *
   * @return {@code true} only when the policy allows the current subject
   */
  static boolean isClickAllowed(String policyName) {
    return evaluate(policyName, OPERATION_CLICK, true).verdict() == Verdict.Allowed;
  }

  /**
   * The step-up the current subject can take to satisfy {@code policyName} (00.86.00, S5b).
   *
   * @return the requirement when the policy answers {@code StepUpRequired} with one; empty for
   *         every other answer
   */
  static Optional<StepUpRequirement> stepUpRequirement(String policyName) {
    Evaluation evaluation = evaluate(policyName);
    return evaluation.verdict() == Verdict.StepUpRequired
        ? evaluation.requirement()
        : Optional.empty();
  }

  /** Evaluates {@code policyName} and applies the verdict to {@code component} according to {@code mode}. */
  static void applyOnce(Component component, String policyName, SecuredVisibilityMode mode) {
    applyOnce(component, policyName, mode, false);
  }

  /**
   * {@link #applyOnce(Component, String, SecuredVisibilityMode)}; with {@code stepUpCapable} a
   * step-up the UI's {@link StepUpGuard} can ask for leaves the component usable.
   */
  static void applyOnce(Component component, String policyName, SecuredVisibilityMode mode,
                        boolean stepUpCapable) {
    Evaluation evaluation = evaluate(policyName);
    Verdict v = evaluation.verdict();
    switch (v) {
      case Allowed -> show(component);
      case DeniedNoSubject -> {
        HasLogger.staticLogger().info(
            "secured-ui/no-subject: policy={} — no subject bound", policyName);
        denyVisible(component, mode);
      }
      case DeniedByPolicy -> {
        HasLogger.staticLogger().debug(
            "secured-ui/policy-denied: policy={}", policyName);
        denyVisible(component, mode);
      }
      case UnknownPolicy -> {
        HasLogger.staticLogger().warn(
            "secured-ui/unknown-policy: policy={} — PolicyRegistry has no entry", policyName);
        denyVisible(component, mode);
      }
      case EvaluationFailed -> {
        // SC064: the evaluator answers a throwing policy with a denial instead of the
        // exception; a binding that cannot be evaluated stays hidden and disabled in every
        // mode, as SecuredBindingRegistry treats a failing refresh (SB64)
        HasLogger.staticLogger().warn(
            "secured-ui/policy-evaluation-failed: policy={} could not be evaluated", policyName);
        denyVisible(component, SecuredVisibilityMode.HIDE);
      }
      case StepUpRequired -> {
        HasLogger.staticLogger().debug(
            "secured-ui/step-up-required: policy={}", policyName);
        if (stepUpCapable && evaluation.requirement().isPresent()
            && StepUpGuard.current().isPresent()) {
          // S5b: the click asks for the step-up and evaluates the policy again afterwards
          show(component);
          return;
        }
        // Treat step-up like a denial at the UI layer; the route-level
        // @SecureRoute(policy=...) handles step-up navigation.
        denyVisible(component, mode);
      }
      default -> denyVisible(component, mode);
    }
  }

  private static Evaluation evaluate(String policyName) {
    return evaluate(policyName, OPERATION_EVALUATE, false);
  }

  /**
   * SL218: one evaluation path for visibility and click - the one of {@code @RequiresPolicy}
   * ({@link RequiresPolicyEvaluator}); {@code audit} writes the {@code PolicyEvaluated} event,
   * which only a click does. Without a subject the policy is not asked, whatever it allows.
   */
  private static Evaluation evaluate(String policyName, String operation, boolean audit) {
    JCustosSubject subject = resolveSubject().orElse(null);
    AccessContext ac = new AccessContext(
        Optional.ofNullable(subject),
        RESOURCE_TYPE,
        policyName,
        operation,
        java.util.Map.of());
    if (subject == null) {
      if (audit) {
        RequiresPolicyEvaluator.publishDecision(ac, policyName,
            PolicyDecision.denied(RequiresPolicyEvaluator.REASON_NO_SUBJECT));
      }
      return new Evaluation(Verdict.DeniedNoSubject, Optional.empty());
    }
    PolicyRegistry registry = JCustosServiceResolver.policyRegistry();
    Optional<Policy> known = registry.find(policyName);
    if (known == null || known.isEmpty()) {
      if (audit) {
        RequiresPolicyEvaluator.publishDecision(ac, policyName,
            PolicyDecision.denied("unknown policy: " + policyName));
      }
      return new Evaluation(Verdict.UnknownPolicy, Optional.empty());
    }
    RequiresPolicyEvaluator evaluator = new RequiresPolicyEvaluator();
    PolicyDecision decision = audit
        ? evaluator.evaluateDecision(ac, policyName)
        : evaluator.previewDecision(ac, policyName);
    if (decision instanceof PolicyDecision.Allowed) {
      return new Evaluation(Verdict.Allowed, Optional.empty());
    }
    if (decision instanceof PolicyDecision.StepUpRequired stepUp) {
      return new Evaluation(Verdict.StepUpRequired, stepUp.requirement());
    }
    if (decision instanceof PolicyDecision.Denied denied
        && RequiresPolicyEvaluator.REASON_EVALUATION_FAILED.equals(denied.reason())) {
      return new Evaluation(Verdict.EvaluationFailed, Optional.empty());
    }
    return new Evaluation(Verdict.DeniedByPolicy, Optional.empty());
  }

  /** A verdict, with the requirement of a fresh-proof policy's step-up. */
  private record Evaluation(Verdict verdict, Optional<StepUpRequirement> requirement) {
  }

  /**
   * JS-SEC-097 (CWE-1041, CWE-532): the subject the policy sees comes from
   * {@link CurrentSubject#currentJCustosSubject()}. Its id is the registered
   * {@code SubjectIdResolver}'s value, otherwise the identity handle. Until 00.84.00 this
   * helper fell back to {@code String.valueOf(user)}, so without a resolver the subject's
   * {@code toString()} - an e-mail address, a password hash - reached every policy as
   * {@code subjectId} and {@code displayName}.
   */
  private static Optional<JCustosSubject> resolveSubject() {
    return CurrentSubject.currentJCustosSubject();
  }

  private static void show(Component c) {
    c.setVisible(true);
    if (c instanceof com.vaadin.flow.component.HasEnabled he) {
      he.setEnabled(true);
    }
  }

  private static void denyVisible(Component c, SecuredVisibilityMode mode) {
    if (mode == SecuredVisibilityMode.HIDE) {
      // SB64 (CWE-602, CWE-285): hidden and disabled, as SecuredVisibility.apply does. Tabs
      // and TabSheet accept a client-side selection of a hidden, enabled Tab and attach its
      // content; a disabled Tab they refuse. setVisible(false) stays the last call.
      if (c instanceof com.vaadin.flow.component.HasEnabled he) {
        he.setEnabled(false);
      }
      c.setVisible(false);
      return;
    }
    if (c instanceof com.vaadin.flow.component.HasEnabled he) {
      he.setEnabled(false);
    } else {
      c.setVisible(false);
    }
  }

  private enum Verdict {
    Allowed, DeniedNoSubject, DeniedByPolicy, UnknownPolicy, StepUpRequired, EvaluationFailed
  }
}
