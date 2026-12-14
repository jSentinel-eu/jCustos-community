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
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.time.Instant;
import java.util.Objects;

/**
 * A started TOTP enrolment, handed to the holder exactly once (TOTP concept A.4 of 00.86.00): the
 * {@code otpauth} URI for the QR code, the same secret as a key for manual entry, and the
 * enrolment token that the confirmation presents together with the first code.
 *
 * <p>The URI and the key contain the plain secret. They leave the service only here, as
 * {@link SecretValue}s; the adapter renders them once and then calls {@link #destroy()}. Nothing
 * of the secret is stored in plain form: the pending enrolment holds it sealed.
 * {@link #toString()} shows neither the secret nor the token (CWE-532).</p>
 *
 * @param enrolmentToken the token that names the pending enrolment; non-null
 * @param otpauthUri     {@code otpauth://totp/{issuer}:{account}?secret=...&issuer=...
 *                       &algorithm=...&digits=...&period=...}; non-null
 * @param manualKey      the secret in Base32 without padding, for manual entry; non-null
 * @param parameters     algorithm, digits, period and the window of the confirmation; non-null
 * @param issuer         the issuer shown by the app; non-blank
 * @param accountName    the account name shown by the app; non-blank
 * @param expiresAt      when the pending enrolment can no longer be confirmed; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpEnrolment(SecretValue enrolmentToken, SecretValue otpauthUri,
                            SecretValue manualKey, TotpParameters parameters, String issuer,
                            String accountName, Instant expiresAt) {

  /** Validates the components. */
  public TotpEnrolment {
    Objects.requireNonNull(enrolmentToken, "enrolmentToken");
    Objects.requireNonNull(otpauthUri, "otpauthUri");
    Objects.requireNonNull(manualKey, "manualKey");
    Objects.requireNonNull(parameters, "parameters");
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(accountName, "accountName");
    Objects.requireNonNull(expiresAt, "expiresAt");
  }

  /** Overwrites the token, the URI and the key; call it once they are rendered. */
  public void destroy() {
    enrolmentToken.destroy();
    otpauthUri.destroy();
    manualKey.destroy();
  }

  @Override
  public String toString() {
    return "TotpEnrolment[enrolmentToken=<redacted>, otpauthUri=<redacted>, manualKey=<redacted>, "
        + "parameters=" + parameters + ", issuer=" + issuer + ", accountName=" + accountName
        + ", expiresAt=" + expiresAt + "]";
  }
}
