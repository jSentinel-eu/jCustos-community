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
package eu.jsentinel.jcustos.credential.reset;

import java.util.Objects;

/**
 * Outcome of {@link PasswordResetService#consume}.
 *
 * <p>Sealed but deliberately small: every failure cause collapses to
 * the single {@link Failed} variant so the perimeter never reveals
 * whether the selector was unknown, the verifier wrong, the token
 * expired, the new password rejected or a CAS race lost (CWE-203 /
 * CWE-209 / CWE-640).</p>
 *
 * <p>Since 00.87.00 (SL043) {@link Succeeded} names the account whose password was
 * replaced; until 00.86.00 it carried nothing and was the constant
 * {@code Succeeded.INSTANCE}, so an adapter that holds only the wire token could not
 * address account-related follow-up steps after a reset.</p>
 */
public sealed interface PasswordResetConsumeResult
    permits PasswordResetConsumeResult.Succeeded,
            PasswordResetConsumeResult.Failed {

  /**
   * The link was consumed and the password replaced.
   *
   * <p>The name is the one the credential store gives the account
   * ({@link eu.jsentinel.jcustos.credential.store.CredentialRecord#username()}), not a
   * spelling the caller chose (JS-SEC-123, CWE-178). The perimeter answers a success
   * without naming the account to the holder of the link; the name is for the adapter's
   * own follow-up steps.</p>
   *
   * <p>Since 00.87.00 the record has the component {@code username}, and the constant
   * {@code Succeeded.INSTANCE} is gone: compare with {@code instanceof Succeeded} or a
   * {@code case Succeeded succeeded} branch instead of {@code ==}.</p>
   *
   * @param username the account whose password the reset replaced; non-null, not blank
   */
  record Succeeded(String username) implements PasswordResetConsumeResult {

    /** Validates the account name. */
    public Succeeded {
      Objects.requireNonNull(username, "username");
      if (username.isBlank()) {
        throw new IllegalArgumentException("username must not be blank");
      }
    }
  }

  record Failed() implements PasswordResetConsumeResult {
    public static final Failed INSTANCE = new Failed();
  }
}
