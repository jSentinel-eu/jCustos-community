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
package eu.jsentinel.jcustos.credential.webauthn.policy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Every second factor an account holds, whatever its effective rule accepts (SC001, 00.87.00).
 * {@link SecondFactorInventory} counts only what a rule accepts; this view tells an account that
 * holds no second factor at all (the enrolment case) from one whose factors the rule no longer
 * accepts - after it received a role with a hardware requirement, after a tightened allow list,
 * or under a passwordless rule. The second case must never fall back to the password alone.
 *
 * @param usableKeys the active keys of the account, of any key class; not negative
 * @param totpActive whether the account has an active TOTP credential
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record HeldSecondFactors(int usableKeys, boolean totpActive) {

  private static final HeldSecondFactors NONE = new HeldSecondFactors(0, false);
  private static final HeldSecondFactors ASSUMED_HELD = new HeldSecondFactors(1, true);

  /** Validates the key count. */
  public HeldSecondFactors {
    if (usableKeys < 0) {
      throw new IllegalArgumentException("usableKeys must not be negative, was " + usableKeys);
    }
  }

  /**
   * @return an account that holds no second factor
   */
  public static HeldSecondFactors none() {
    return NONE;
  }

  /**
   * The fail-closed answer of a source that cannot tell what an account holds: it is treated as
   * holding a key and a TOTP credential, so that the login never falls back to the password
   * alone because the source did not know better.
   *
   * @return an account assumed to hold a second factor
   */
  public static HeldSecondFactors assumedHeld() {
    return ASSUMED_HELD;
  }

  /**
   * @return {@code true} when the account holds at least one second factor
   */
  public boolean holdsAny() {
    return usableKeys > 0 || totpActive;
  }
}
