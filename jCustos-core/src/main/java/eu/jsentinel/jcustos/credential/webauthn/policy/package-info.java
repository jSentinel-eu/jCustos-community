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
 * The role policy for security keys, passkeys and second factors (Architecture 4.2 of
 * 00.86.00; TOTP and bridge concept A.1): one {@link
 * eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule} per role in a {@link
 * eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy}, merged by the {@link
 * eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator} into the {@link
 * eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule} of an account. The
 * strictest rule wins; combinations that cannot be merged are configuration errors
 * ({@code webauthn/policy-conflict}, {@code totp/policy-conflict}) and make the sign-in fail
 * closed.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.policy;
