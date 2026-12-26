/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.password.provider;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;

import java.util.Objects;

/**
 * A password the preferred {@link PasswordHashProvider} cannot hash as it
 * stands - bcrypt, for instance, cannot take more than 71 UTF-8 bytes, a
 * U+0000 or the empty password (SL032, CWE-755).
 *
 * <p>The callers of the library ask first:
 * {@link PasswordHashProvider#inputViolation(char[])} reports the same refusal
 * without a KDF run, and {@code PasswordChangeService} and
 * {@code PasswordResetService} consult it before the current password is
 * verified or a reset link is redeemed. This exception is the defence in depth
 * behind that check: a provider that refuses only inside {@code hash} throws a
 * subtype of it, and both services turn it into an orderly refusal of the new
 * password instead of letting it escape. {@link #violation()} names the
 * structural reason; the message never repeats any part of the password
 * (CWE-209).</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public class PasswordNotRepresentableException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  /** The structural reason; kept so subtypes and callers report the same one. */
  private final PasswordInputViolation violation;

  /**
   * @param message   describes the limit, never the password
   * @param violation the structural reason reported to the caller; non-null
   */
  public PasswordNotRepresentableException(String message, PasswordInputViolation violation) {
    super(message);
    this.violation = Objects.requireNonNull(violation, "violation");
  }

  /**
   * The structural reason the password was refused, as
   * {@link PasswordHashProvider#inputViolation(char[])} reports it.
   *
   * @return the reason; non-null
   */
  public PasswordInputViolation violation() {
    return violation;
  }
}
