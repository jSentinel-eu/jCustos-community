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
package eu.jsentinel.jcustos.credential.reset;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Outcome of {@link ResetTokenStore#consumeRetiringOpenTokens(String)} (ER07-B): the link that
 * was redeemed and how many other open links of its account the same step retired.
 *
 * @param consumed        the record after the transition to {@link ResetTokenStatus#CONSUMED}
 * @param retiredSiblings the number of other {@link ResetTokenStatus#ISSUED} links of the account
 *                        that were retired; at least 0
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record ResetTokenClaim(ResetTokenRecord consumed, int retiredSiblings) {

  /** Validates the components. */
  public ResetTokenClaim {
    Objects.requireNonNull(consumed, "consumed");
    if (consumed.status() != ResetTokenStatus.CONSUMED) {
      throw new IllegalArgumentException("consumed must be CONSUMED");
    }
    if (retiredSiblings < 0) {
      throw new IllegalArgumentException("retiredSiblings must be >= 0");
    }
  }
}
