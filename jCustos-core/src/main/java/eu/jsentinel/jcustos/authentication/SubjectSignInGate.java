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
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

/**
 * Decides whether a subject may still be signed in without a password - by a
 * refresh token ({@link TokenService}) or a remember-me token
 * ({@link StoreBackedRememberMeService}).
 *
 * <p>SB08 (CWE-613, CWE-285): both services judge a token by its record alone -
 * known, same tenant, not revoked, not expired. They do not know the account
 * the token was issued for, so a subject whose account was disabled, locked or
 * marked compromised kept renewing its tokens while the password sign-in
 * already refused it. A gate handed to the services with
 * {@code withSignInGate(...)} closes that gap: it is asked before a token is
 * issued, rotated or accepted, and a refusal revokes every token of the
 * subject.</p>
 *
 * <p>{@link #allowAll()} is the default of both services and keeps the
 * behaviour before 00.84.30. The shipped account-aware gate is
 * {@link eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate},
 * which reads the account from a
 * {@link eu.jsentinel.jcustos.credential.store.CredentialStore}.</p>
 *
 * <p>An implementation is called on every renewal, so it should be cheap, and
 * it should fail closed: when it cannot tell, it answers {@code false}. The
 * services treat an exception thrown by the gate as a refusal.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface SubjectSignInGate {

  /**
   * @param tenant  tenant the token belongs to; non-null
   * @param subject subject the token was issued for; non-null
   * @return {@code true} when the subject may be signed in without a password
   */
  boolean maySignIn(TenantId tenant, SubjectId subject);

  /**
   * @return a gate that admits every subject - the services' default, which
   *     does not look at the account
   */
  static SubjectSignInGate allowAll() {
    return AllowAllSignInGate.INSTANCE;
  }
}
