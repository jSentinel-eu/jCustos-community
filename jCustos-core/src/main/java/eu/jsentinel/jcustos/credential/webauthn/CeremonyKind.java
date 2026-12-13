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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * What a pending ceremony is for. A challenge issued for one kind is never accepted for
 * another (Architecture 6.5).
 *
 * <p>Moved from the {@code jCustos-webauthn} spike (S1) to the core in S2b, together with the
 * other value types of the ceremonies, so that the store SPIs and
 * {@link WebAuthnCeremonyService} can name it without a dependency on the WebAuthn library;
 * {@link #STEP_UP} and {@link #ENROLMENT} were added then (Architecture 3.5).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum CeremonyKind {
  /** {@code navigator.credentials.create()}: a new key for a known account. */
  REGISTRATION,
  /** {@code navigator.credentials.get()} for a known account, after the password. */
  SECOND_FACTOR,
  /** {@code navigator.credentials.get()} without a known account: the key names the account. */
  PASSWORDLESS,
  /** {@code navigator.credentials.get()} for the signed-in account: a fresh proof (step-up). */
  STEP_UP,
  /**
   * {@code navigator.credentials.create()} through a one-time enrolment link after an
   * administrative reset or in an emergency: the link, not a session proof, admits it.
   */
  ENROLMENT;

  /**
   * Whether the ceremony creates a key ({@code navigator.credentials.create()}).
   *
   * @return {@code true} for {@link #REGISTRATION} and {@link #ENROLMENT}
   */
  public boolean isRegistration() {
    return this == REGISTRATION || this == ENROLMENT;
  }

  /**
   * Whether the ceremony is bound to a known account. Only a passwordless sign-in starts
   * without one; the key names the account then.
   *
   * @return {@code false} for {@link #PASSWORDLESS} only
   */
  public boolean namesAccount() {
    return this != PASSWORDLESS;
  }
}
