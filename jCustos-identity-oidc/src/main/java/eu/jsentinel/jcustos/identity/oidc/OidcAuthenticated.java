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
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import static java.lang.annotation.ElementType.METHOD;
import static java.lang.annotation.ElementType.TYPE;

import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Requires a subject that signed in through an OIDC identity provider (V00.78, enforced since
 * 00.85.00). Optionally requires one of the given issuers and a minimum
 * authentication-context class ({@code acr}); when the present {@code acr} is not
 * among {@link #acrValues()} the evaluator returns
 * {@link eu.jsentinel.jcustos.authorization.api.AuthorizationDecision.StepUpRequired}
 * with a method derived from the requested acr (hardware / MFA / strong), tying the
 * jCustos step-up semantics (V00.70/V00.72) to OIDC {@code acr_values}. Bound to
 * {@link OidcAuthenticatedEvaluator} via {@link JCustosAnnotation} and discovered
 * by the V00.70 annotation scanner.
 *
 * <p><strong>What counts as an OIDC login (SB82, CWE-863).</strong> The evaluator reads the
 * facts of the federated login from the {@code AccessContext} - the {@code oidc.*} attributes of
 * {@link eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts}. The adapters put them there from
 * the session alone: the Vaadin adapter when the callback view recorded them
 * ({@code AbstractOAuth2CallbackView.recordFederatedLogin(ValidatedIdToken)}), the REST adapter
 * when the {@code RestSubjectResolver} answers {@code resolveFederatedLoginFacts(...)}, and
 * method security ({@code SecuredProxy}, the generated {@code @Secured} wrappers, both through
 * {@code JCustosEnforcer}) when the {@code SubjectStore} answers
 * {@code currentFederatedLogin()} - the Vaadin adapter's {@code VaadinSessionSubjectStore} does
 * so with the facts the callback view recorded; another store answers empty unless the
 * application overrides that method, and then the annotation refuses every caller. A
 * subject bound by a form login, an API key, remember-me or any other
 * {@code AuthenticationService} carries no such facts and is refused with
 * {@code Unauthenticated}.
 *
 * <p><strong>Behaviour change in 00.85.00.</strong> Up to 00.84.x the evaluator granted every
 * authenticated subject, whatever the login method, and {@code acrValues} could never be met
 * because no shipped adapter supplied the {@code acr}. An application that uses this annotation
 * as a synonym for "signed in" switches to a general authentication annotation; one that keeps
 * it records the facts of its OIDC login as described above.
 *
 * @since 00.78.00
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({TYPE, METHOD})
@JCustosAnnotation(OidcAuthenticatedEvaluator.class)
public @interface OidcAuthenticated {

  /**
   * The acceptable {@code acr} values; empty means any {@code acr} - or none - of an OIDC
   * login.
   *
   * @return the acceptable {@code acr} values
   */
  String[] acrValues() default {};

  /**
   * The acceptable issuers ({@code iss} of the ID token, compared exactly); empty means any
   * issuer the application signs in with.
   *
   * @return the acceptable issuers
   * @since 00.85.00
   */
  String[] issuers() default {};
}
