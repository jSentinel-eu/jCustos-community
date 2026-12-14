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
package eu.jsentinel.jcustos.starter.stepup;

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;


/**
 * The dialog of a step-up (00.86.00, S5b; Architecture-WebAuthn 5.4): asks the signed-in user
 * for a fresh proof that meets a {@link StepUpRequirement} and records it in the session's
 * assurance, for example through {@code StepUpService.completeStepUp}.
 *
 * <p>The {@link StepUpGuard} calls it when a navigation or a {@code SecuredUi.action(...)} needs a
 * step-up; it never decides about access. Whatever the challenger reports, the guard evaluates
 * the requirement again before it repeats the navigation or the action, and the
 * {@code AuthorizationListener} evaluates the route as always when the navigation is entered.
 * A challenger that reports success without a recorded proof therefore opens nothing.</p>
 *
 * <p>{@code StepUpDialog} of {@code jCustos-webauthn-vaadin} fits this interface as a lambda,
 * without either module knowing the other:</p>
 * <pre>
 * StepUpGuard.install(ui, (requirement, route, onSatisfied, onCancelled) -&gt;
 *     new StepUpDialog(ceremonies, stepUpService, requirement, route, onSatisfied, onCancelled)
 *         .open());
 * </pre>
 *
 * <p><strong>Not serialisable.</strong> The interface does not extend
 * {@link java.io.Serializable}: the wiring above captures the ceremony and step-up services,
 * which are not serialisable, and a serialisable lambda that captures them would break the
 * serialisation or replication of the session with a {@code NotSerializableException}. The
 * {@link StepUpGuard} writes a challenger only when its class is serialisable and otherwise takes
 * the one {@link StepUpGuard#installForEveryUi} registered with the service again after
 * deserialisation; see the guard's type description.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface StepUpChallenger {

  /**
   * Opens the step-up for {@code requirement} in the current UI. Exactly one of the two
   * callbacks is called, on the UI's thread, when the user has finished: {@code onSatisfied}
   * after a proof meeting the requirement was recorded, {@code onCancelled} when the user gave
   * up or the step-up cannot be met. A challenger that cannot open at all calls
   * {@code onCancelled} at once.
   *
   * @param requirement the proof to ask for; non-null
   * @param route       the route or action that asked for the step-up, for the audit; non-null
   * @param onSatisfied called after the proof was recorded; non-null
   * @param onCancelled called when no proof was recorded; non-null
   */
  void challenge(StepUpRequirement requirement, String route, Runnable onSatisfied,
                 Runnable onCancelled);
}
