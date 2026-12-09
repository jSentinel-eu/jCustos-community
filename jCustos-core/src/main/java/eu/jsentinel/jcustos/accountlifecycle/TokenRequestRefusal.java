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
package eu.jsentinel.jcustos.accountlifecycle;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why {@link PasswordResetService#request(eu.jsentinel.jcustos.logout.SubjectId,
 * java.time.Duration, String)} or
 * {@link EmailVerificationService#request(eu.jsentinel.jcustos.logout.SubjectId, String,
 * java.time.Duration, String)} issued no token (SB17).
 *
 * <p>A refused request has changed nothing: no token was minted, the link the subject already
 * holds is still valid, no audit event was published and no notification was sent. Adapters
 * answer the client with the same public response for every refusal and for an accepted request
 * alike, so the answer does not tell whether the subject exists (CWE-203); the variant is for
 * the adapter's own logging and metrics.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public sealed interface TokenRequestRefusal
    permits TokenRequestRefusal.Throttled, TokenRequestRefusal.CapacityExceeded {

  /** Stable code of {@link Throttled}: {@value}. */
  String THROTTLED_CODE = "accountlifecycle/token-request-throttled";

  /** @return the stable machine-readable refusal code (kebab-case, namespaced) */
  String code();

  /**
   * The configured throttle refused the request (CWE-799): too many requests for this subject
   * or from this client address within the window.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  record Throttled() implements TokenRequestRefusal {

    @Override
    public String code() {
      return THROTTLED_CODE;
    }
  }

  /**
   * The token store is full of open links and the subject holds none it could give up
   * (CWE-770). The store's other records stay untouched.
   *
   * @param code the store's capacity-exceeded code, e.g.
   *             {@code accountlifecycle/password-reset-token-store-capacity-exceeded}
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  record CapacityExceeded(String code) implements TokenRequestRefusal {

    /** Validates the component. */
    public CapacityExceeded {
      Objects.requireNonNull(code, "code");
      if (code.isBlank()) {
        throw new IllegalArgumentException("code must not be blank");
      }
    }
  }
}
