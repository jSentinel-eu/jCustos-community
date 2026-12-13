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
/**
 * Authentication assurance: how strongly a session is authenticated (00.86.00, B1).
 * <p>
 * A session collects one {@link eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof}
 * per completed method (password, security key, TOTP, recovery code, enrolment link, federated
 * login). An {@link eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary} rates them:
 * {@code amr} values after RFC 8176, an
 * {@link eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel} and the {@code acr} value of
 * that level, in both directions for the OIDC bridge.
 * {@link eu.jsentinel.jcustos.authentication.assurance.AuthenticationContext} is the immutable view
 * derived from the proofs, for access policies and issued tokens.
 * {@link eu.jsentinel.jcustos.authentication.assurance.DefaultAssuranceVocabulary} documents the
 * standard mapping.
 * <p>
 * The proofs of a session are kept in an
 * {@link eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore} as an
 * {@link eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance}, keyed by session
 * id, together with the roles withheld until their security-key requirement is met (S2b);
 * {@link eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore} is
 * the default. The store is volatile; an authenticated session without a stored assurance is
 * read fail-closed - no proof, every requirement-bearing role withheld - and a periodic purge
 * keeps every assurance younger than the longest session lifetime.
 * <p>
 * Step-up (S5a): a {@link eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement} names
 * the maximum age, the accepted methods, user verification and an optional minimum level of a
 * fresh proof; a {@link eu.jsentinel.jcustos.authentication.assurance.StepUpService} answers with a
 * {@link eu.jsentinel.jcustos.authentication.assurance.StepUpCheck} and records the proofs the
 * ceremony adapters verified. Access policies reach the session's assurance through
 * {@code PolicyContext.authenticationAssurance()}, which
 * {@link eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups} resolves;
 * {@code JCustosPolicies.requireFreshProof} is the policy built on it. An assurance counts only
 * for the subject of the request (CWE-384): one of another subject or tenant reads as empty.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.authentication.assurance;
