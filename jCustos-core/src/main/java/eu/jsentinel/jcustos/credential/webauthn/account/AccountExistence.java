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
package eu.jsentinel.jcustos.credential.webauthn.account;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

/**
 * Whether an account exists in the application (00.86.00, S6). The security-key administration
 * asks it before it issues an enrolment link
 * ({@link DefaultSecurityKeyAdministration#withAccountExistence}), so that a mistyped or not yet
 * created subject id does not receive a link - and, after its redemption, keys registered for an
 * account that is created later under that name.
 *
 * <p>jCustos keeps no directory of accounts of its own; the application answers from its user
 * store, for example whether a password record or a user row exists for the subject.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface AccountExistence {

  /**
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} when the account exists, {@code false} when it does not; a failure
   *     with a short, secret-free description when the user store cannot answer - the
   *     administration then refuses with {@link KeyAdministrationError.Unavailable}
   */
  Result<Boolean, String> exists(TenantId tenant, SubjectId subject);
}
