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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.authorization.navigation.AccessContext;

import java.lang.annotation.Annotation;
import java.util.SequencedMap;

/**
 * Optional companion of an {@link AuthorizationEvaluator}: names what a client has to do to meet
 * a {@link AuthorizationDecision.StepUpRequired} the evaluator returned, as auth-params of the
 * step-up challenge (RFC 9110, §11.2).
 *
 * <p>{@code StepUpRequired} itself carries only the method token, so an adapter cannot tell from
 * the decision which {@code acr} or which maximum age a step-up at the identity provider must ask
 * for. An evaluator that implements this interface answers that question for the decision it
 * just returned, from the same annotation. The REST adapter sends the hints with the challenge,
 * for example {@code WWW-Authenticate: StepUp method="MFA", acr_values="urn:jcustos:acr:mfa"}
 * (TOTP/bridge concept B.1, item 4); the client application then runs the authorisation request
 * itself. A hint is advice for the client, never a grant: the next request is decided by the
 * evaluator again.
 *
 * <p><strong>Contract.</strong> The names are RFC 9110 tokens and must not be {@code method},
 * which the adapter writes itself. The values are sent as quoted strings; an adapter drops a value
 * that contains a double quote, a backslash or a control character rather than writing it, so an
 * evaluator cannot split or extend the header (CWE-113). An empty map means "no hints". An
 * implementation must not throw; an adapter that catches an exception sends the challenge without
 * hints.
 *
 * @param <A> the annotation type of the evaluator
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface StepUpChallengeHints<A extends Annotation> {

  /**
   * The auth-params of the step-up challenge for {@code decision}.
   *
   * @param context    the context the decision was made in; non-null
   * @param annotation the annotation the decision was made for; non-null
   * @param decision   the step-up decision the evaluator returned; non-null
   * @return the hints in the order they are to be sent; empty when there are none
   */
  SequencedMap<String, String> stepUpHints(AccessContext context, A annotation,
                                           AuthorizationDecision.StepUpRequired decision);
}
