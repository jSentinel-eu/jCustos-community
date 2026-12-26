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
package eu.jsentinel.jcustos.credential.input;

import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.util.Objects;

/**
 * Checks password input against the {@link PasswordInputPolicy}.
 *
 * <p>Validation runs before any KDF call so cheap structural problems
 * never trigger expensive hashing (CWE-20 / CWE-400).</p>
 *
 * <p><b>Counting units.</b> The minimum length is measured in Unicode code
 * points, as NIST SP 800-63B-4 &sect;3.1.1.2 requires: a character outside
 * the Basic Multilingual Plane (a surrogate pair of two {@code char}s)
 * counts once, an unpaired surrogate counts once as well. The maximum length
 * stays measured in UTF-16 code units ({@code char}s), because it bounds the
 * work of normalisation and key derivation; in code units it is the
 * stricter bound. Up to and including 00.86.00 the minimum was compared with
 * the number of UTF-16 code units, so four emoji met a minimum of eight
 * (decision PWLEN-D1).</p>
 *
 * <p><b>Normalised form.</b> Since 00.87.00 (SL045, CWE-176) the lengths and
 * the control characters are checked on the form
 * {@link PasswordNormalizer#normalizedCopy(char[], PasswordInputPolicy)} gives
 * under the policy - the form {@code DefaultPasswordHashingService} hashes -
 * because a normalisation can shorten or lengthen the input: NFKC turns the
 * ligature {@code ﬁ} into {@code fi}. The input as entered is measured against
 * the maximum first, so an overlong input is refused before it is normalised
 * (CWE-400).</p>
 *
 * <p>The validator works in two modes:</p>
 * <ul>
 *   <li>{@link #validate(SecretValue, PasswordInputPolicy)} for the
 *       SecretValue path (recommended);</li>
 *   <li>{@link #validate(char[], PasswordInputPolicy)} for the legacy
 *       char[] path — the array is <em>not</em> zeroed; the caller
 *       retains ownership.</li>
 * </ul>
 */
public final class PasswordInputValidator {

  public PasswordInputValidator() {
  }

  public PasswordInputValidationResult validate(
      SecretValue secret, PasswordInputPolicy policy) {
    Objects.requireNonNull(secret, "secret");
    Objects.requireNonNull(policy, "policy");
    char[] chars = secret.asChars();
    try {
      return validate(chars, policy);
    } finally {
      java.util.Arrays.fill(chars, '\0');
    }
  }

  public PasswordInputValidationResult validate(
      char[] chars, PasswordInputPolicy policy) {
    Objects.requireNonNull(chars, "chars");
    Objects.requireNonNull(policy, "policy");
    // CWE-400: the bound on the input as entered comes before the work of normalising it.
    if (chars.length > policy.maxLengthChars()) {
      return new PasswordInputValidationResult.Rejected(
          PasswordInputViolation.TOO_LONG);
    }
    char[] normalized = PasswordNormalizer.normalizedCopy(chars, policy);
    try {
      return validateNormalized(normalized, policy);
    } finally {
      java.util.Arrays.fill(normalized, '\0');
    }
  }

  private static PasswordInputValidationResult validateNormalized(
      char[] chars, PasswordInputPolicy policy) {
    int length = chars.length;
    if (Character.codePointCount(chars, 0, length) < policy.minLengthChars()) {
      return new PasswordInputValidationResult.Rejected(
          PasswordInputViolation.TOO_SHORT);
    }
    if (length > policy.maxLengthChars()) {
      return new PasswordInputValidationResult.Rejected(
          PasswordInputViolation.TOO_LONG);
    }
    if (policy.rejectControlCharacters()) {
      for (int i = 0; i < length; i++) {
        if (Character.isISOControl(chars[i])) {
          return new PasswordInputValidationResult.Rejected(
              PasswordInputViolation.CONTAINS_CONTROL_CHARACTER);
        }
      }
    }
    return PasswordInputValidationResult.Accepted.INSTANCE;
  }
}
