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
package eu.jsentinel.jcustos.authentication.totp;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * An accepted TOTP code: the time step it belongs to and how far that step lies from the
 * verifier's current step.
 *
 * <p>{@link #step()} is the new last accepted step of the account. The caller stores it with a
 * compare-and-set on the credential record; only when that succeeds is the code accepted, so
 * that of two concurrent verifications of the same code exactly one wins.</p>
 *
 * @param step  the time step of the code; zero or greater
 * @param drift the step's distance from the current step: -1, 0 or +1 (a clock drift indicator)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpMatch(long step, int drift) {

  /**
   * Validates the components.
   *
   * @param step  the time step
   * @param drift the distance from the current step
   */
  public TotpMatch {
    if (step < 0) {
      throw new IllegalArgumentException("step must not be negative, was " + step);
    }
    if (Math.abs(drift) > TotpParameters.MAX_WINDOW) {
      throw new IllegalArgumentException("drift must be between -" + TotpParameters.MAX_WINDOW
          + " and " + TotpParameters.MAX_WINDOW + ", was " + drift);
    }
  }
}
