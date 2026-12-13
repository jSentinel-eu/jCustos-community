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
package eu.jsentinel.jcustos.credential.token.single;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why {@link SingleUseTokenService#issue} issued no token (ER07-B). A refused request changes
 * nothing: no token is minted, and the owner's open tokens stay valid. The caller answers the
 * client the same way as for an issued token (CWE-203).
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface IssueRefusal permits IssueRefusal.Throttled, IssueRefusal.CapacityExceeded {

  /** Code of {@link Throttled}. */
  String THROTTLED_CODE = "credential/single-use-token-throttled";

  /** @return stable diagnostic code */
  String code();

  /** The configured throttle refused the request (CWE-799). */
  record Throttled() implements IssueRefusal {
    @Override
    public String code() {
      return THROTTLED_CODE;
    }
  }

  /**
   * The store refused for capacity (CWE-770).
   *
   * @param cause what the store reported
   */
  record CapacityExceeded(TokenCapacityExceeded cause) implements IssueRefusal {

    /** Validates the component. */
    public CapacityExceeded {
      Objects.requireNonNull(cause, "cause");
    }

    @Override
    public String code() {
      return cause.code();
    }
  }
}
