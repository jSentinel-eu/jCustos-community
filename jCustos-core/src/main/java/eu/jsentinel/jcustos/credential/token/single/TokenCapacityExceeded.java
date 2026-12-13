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
 * Why a {@link SingleUseTokenStore} refused to issue (ER07-B, CWE-770): it is full of records it
 * must not displace, or the owner already holds as many open records as the store allows. A
 * refusal changes nothing - no record is stored and no sibling is retired.
 *
 * @param code  stable diagnostic code ending in {@code -capacity-exceeded}
 * @param scope which bound was reached
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TokenCapacityExceeded(String code, Scope scope) {

  /** Which bound refused the request. */
  public enum Scope {
    /** The store as a whole is full. */
    STORE,
    /** The owner holds the maximum number of open records of the purpose. */
    OWNER
  }

  /**
   * Validates the components.
   *
   * @param code  the diagnostic code
   * @param scope the bound
   */
  public TokenCapacityExceeded {
    Objects.requireNonNull(code, "code");
    if (code.isBlank()) {
      throw new IllegalArgumentException("code must not be blank");
    }
    Objects.requireNonNull(scope, "scope");
  }
}
