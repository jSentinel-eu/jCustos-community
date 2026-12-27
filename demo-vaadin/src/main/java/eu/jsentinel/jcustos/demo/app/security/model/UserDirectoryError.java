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
package eu.jsentinel.jcustos.demo.app.security.model;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why a {@link DemoUserDirectory} refused a change. The directory writes
 * nothing and audits nothing when it answers with one of these (SB38-B).
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public enum UserDirectoryError {

  /** Another account already has this user name; it is never replaced. */
  USERNAME_TAKEN,

  /** No account has the given id. */
  UNKNOWN_USER,

  /**
   * The change would leave the directory without an administrator: the
   * last account with the {@code ADMIN} role can neither be deleted nor
   * lose that role. Without this refusal the role administration would
   * lock itself out, and the first-administrator setup would be required
   * again.
   */
  LAST_ADMINISTRATOR,

  /**
   * The password of a new account failed {@link DemoPasswordPreflight} (SL064, CWE-521): the
   * input policy, the block list of known-bad passwords or the minimum length. Nothing is
   * hashed or written.
   *
   * @since 00.87.00
   */
  PASSWORD_REJECTED
}
