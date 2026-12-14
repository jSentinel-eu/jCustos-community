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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.time.Instant;
import java.util.Objects;

/**
 * A freshly issued one-time enrolment link (Architecture-WebAuthn 4.5, 5.8 step 3): the plain
 * token, handed out exactly once, for the administrator to pass on outside the system. The
 * token is valid until {@link #expiresAt()}, once; issuing a newer link for the account retires
 * it. The caller destroys the token ({@link #destroy()}) once it is delivered.
 *
 * @param token     the plain token; never logged ({@link #toString()} masks it); non-null
 * @param selector  the non-secret selector of the link, as the audit trail names it; non-blank
 * @param expiresAt when the link stops working; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EnrolmentLink(SecretValue token, String selector, Instant expiresAt) {

  /** Validates the components. */
  public EnrolmentLink {
    Objects.requireNonNull(token, "token must not be null");
    Objects.requireNonNull(selector, "selector must not be null");
    if (selector.isBlank()) {
      throw new IllegalArgumentException("selector must not be blank");
    }
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
  }

  /** Destroys the plain token - once it is delivered, or when delivery failed. */
  public void destroy() {
    token.destroy();
  }

  /**
   * Masks the token (JS-SEC-127, CWE-532).
   *
   * @return a description without the token
   */
  @Override
  public String toString() {
    return "EnrolmentLink[token=***, selector=" + selector + ", expiresAt=" + expiresAt + "]";
  }
}
