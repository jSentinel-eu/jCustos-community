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
 * The WebAuthn {@code userVerification} requirement of a ceremony (Architecture 6.2).
 *
 * <p>Only {@link #REQUIRED} makes the server check the UV flag; the other two are requests to
 * the client. User presence is checked in every ceremony.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum UserVerification {
  /** UV flag must be set; the ceremony fails otherwise. Roles with a key requirement, passwordless sign-in. */
  REQUIRED("required"),
  /** Asked for, not enforced; the result is reported in {@link VerifiedAssertion#userVerified()}. */
  PREFERRED("preferred"),
  /** Not asked for. */
  DISCOURAGED("discouraged");

  private final String webAuthnValue;

  UserVerification(String webAuthnValue) {
    this.webAuthnValue = webAuthnValue;
  }

  /**
   * The value of the WebAuthn {@code UserVerificationRequirement} enumeration.
   *
   * @return for example {@code required}
   */
  public String webAuthnValue() {
    return webAuthnValue;
  }
}
