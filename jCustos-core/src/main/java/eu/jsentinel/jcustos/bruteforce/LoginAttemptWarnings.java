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
package eu.jsentinel.jcustos.bruteforce;

/**
 * Log texts the two shipped login-attempt policies share (SL010), kept in one place so that
 * {@link InMemoryLoginAttemptPolicy} and {@link StoreBackedLoginAttemptPolicy} cannot drift apart.
 *
 * @since 00.87.00
 */
final class LoginAttemptWarnings {

  /**
   * Code of the WARN that an attempt carries neither a user name nor a client address (SL010,
   * CWE-645): all such attempts share one counter and one lockout. Logged once per policy.
   */
  static final String UNATTRIBUTABLE_ATTEMPT_CODE = "bruteforce/unattributable-attempt";

  /** The full WARN text of {@link #UNATTRIBUTABLE_ATTEMPT_CODE}. */
  static final String UNATTRIBUTABLE_ATTEMPT_MESSAGE = UNATTRIBUTABLE_ATTEMPT_CODE
      + ": a login attempt carries neither a user name nor a client address; all such attempts"
      + " share one counter and one lockout. Pass the client address, or an identifier of the"
      + " caller as the user name.";

  private LoginAttemptWarnings() {
  }
}
