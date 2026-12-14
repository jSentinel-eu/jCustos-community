/**
 * Step-up in Vaadin (00.86.00, S5b; Architecture-WebAuthn 5.4, 7.1): the
 * {@link eu.jsentinel.jcustos.starter.stepup.StepUpGuard} turns the {@code StepUpRequired} of a
 * fresh-proof policy on a {@code @SecureRoute} into a dialog instead of a refusal and repeats
 * the navigation once the session holds the proof; the
 * {@link eu.jsentinel.jcustos.starter.stepup.StepUpChallenger} is the dialog the application
 * plugs in, for example {@code StepUpDialog} of {@code jCustos-webauthn-vaadin}.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.starter.stepup;
