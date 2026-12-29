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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.text.Normalizer;
import java.util.Objects;

/**
 * Operator-configurable input hygiene rules for password material.
 *
 * <p>Length bounds keep callers safe against overlong-input abuse
 * (CWE-400). The Unicode normalisation flag controls whether passwords
 * are normalised before they are measured and hashed — if enabled, the
 * same normalisation runs on hash <em>and</em> verify so two
 * representations of the same characters still match (CWE-176). The
 * normalisation is applied by
 * {@link PasswordNormalizer#normalizedCopy(char[], PasswordInputPolicy)}:
 * {@link PasswordInputValidator} measures the normalised form, and
 * {@code DefaultPasswordHashingService} hashes and verifies it under the
 * policy set with its {@code withInputPolicy} (default {@link #defaults()}).
 * Pass the same policy to both. Up to and including 00.86.00 the flag had no
 * effect: no production path normalised the hashed secret (SL045).</p>
 *
 * <p>Pre-hashing of overlong inputs is intentionally absent: silent
 * pre-hashing without a real pepper service makes credentials shuckable
 * (see Konzept §11 and Prompt 011). The bcrypt provider therefore
 * rejects overlong inputs explicitly; the {@code maxLengthChars} guard
 * here serves the other algorithms too.</p>
 *
 * @param minLengthChars              minimum number of characters, counted
 *                                    as Unicode code points of the
 *                                    normalised form (default 12 since
 *                                    00.87.00, 8 before); 0 means "no
 *                                    minimum". Counted in UTF-16 code units
 *                                    up to and including 00.86.00
 * @param maxLengthChars              maximum number of Java characters
 *                                    (UTF-16 code units, default 1024) of
 *                                    the input as entered and of its
 *                                    normalised form; guards against
 *                                    pathological inputs
 * @param unicodeNormalisationEnabled whether the normalizer runs at all
 *                                    (default {@code true})
 * @param normalisationForm           which Unicode form to use (default
 *                                    NFKC since 00.87.00, NFC before, when
 *                                    it was not applied); only consulted
 *                                    when normalisation is enabled
 * @param rejectControlCharacters     whether
 *                                    {@link Character#isISOControl(int)}
 *                                    code points are rejected (default
 *                                    {@code false} so newline/tab inside
 *                                    a passphrase remain legal)
 */
public record PasswordInputPolicy(
    int minLengthChars,
    int maxLengthChars,
    boolean unicodeNormalisationEnabled,
    Normalizer.Form normalisationForm,
    boolean rejectControlCharacters
) {

  public PasswordInputPolicy {
    if (minLengthChars < 0) {
      throw new IllegalArgumentException("minLengthChars must be >= 0");
    }
    if (maxLengthChars < 1) {
      throw new IllegalArgumentException("maxLengthChars must be >= 1");
    }
    if (minLengthChars > maxLengthChars) {
      throw new IllegalArgumentException(
          "minLengthChars must be <= maxLengthChars");
    }
    Objects.requireNonNull(normalisationForm, "normalisationForm");
  }

  /** Minimum length of {@link #defaults()} and {@link #asvsLevel1()}, in code points. */
  private static final int ASVS_MIN_LENGTH = 12;

  /** Maximum length of {@link #defaults()} and {@link #asvsLevel1()}, in UTF-16 code units. */
  private static final int DEFAULT_MAX_LENGTH = 1024;

  /** Maximum length of {@link #asvsWithUpperBound()}: ASVS 4.0.3 V2.1.2 denies more than 128. */
  private static final int ASVS_MAX_LENGTH = 128;

  /**
   * The default policy: 12..1024 characters, NFKC normalisation on, control
   * characters allowed - the same rules as {@link #asvsLevel1()}.
   *
   * <p>Since 00.87.00 (SL047, decision SL047-D1, SL045-D1) the minimum is 12
   * code points instead of 8 and the form is NFKC instead of NFC, so that the
   * default configuration meets OWASP ASVS 4.0.3 V2.1.1 as the standards
   * mappings state and normalises as NIST SP 800-63B §5.1.1.2 recommends. Only
   * newly set passwords are affected; stored passwords and sign-ins are not.
   * Whoever needs the old minimum constructs the policy with {@code 8}.</p>
   *
   * @return the default policy
   */
  public static PasswordInputPolicy defaults() {
    return asvsLevel1();
  }

  /**
   * OWASP ASVS 4.0.3 level 1 minimum for password input (V2.1.1, V2.1.4): at
   * least 12 code points, at most 1024 UTF-16 code units, every printable
   * Unicode character allowed, NFKC normalisation on (NIST SP 800-63B
   * §5.1.1.2). Control characters are allowed so that a newline or tab inside a
   * passphrase stays legal. The standards mappings name this method for ASVS
   * 2.1.1.
   *
   * <p>V2.1.2 is met only in its first half: passwords of 64 characters and
   * more are permitted, but passwords of more than 128 characters are not
   * denied - NIST SP 800-63B permits long passphrases, and the default keeps
   * them. {@link #asvsWithUpperBound()} denies them as well (SC170).</p>
   *
   * @return the ASVS level 1 policy
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static PasswordInputPolicy asvsLevel1() {
    return new PasswordInputPolicy(
        ASVS_MIN_LENGTH, DEFAULT_MAX_LENGTH, true, Normalizer.Form.NFKC, false);
  }

  /**
   * {@link #asvsLevel1()} with the upper bound of OWASP ASVS 4.0.3 V2.1.2: at
   * least 12 code points, at most 128 UTF-16 code units, NFKC normalisation on,
   * control characters allowed. A deployment whose assessment demands both
   * halves of V2.1.2 passes this policy to {@code PasswordChangeService},
   * {@code PasswordResetService} and its registration; the standards mappings
   * name it for ASVS 2.1.2.
   *
   * <p>The bound applies where a password is set, changed or reset - the
   * hashing pipeline takes only the normalisation of its input policy, so a
   * stored password longer than 128 characters keeps verifying until it is
   * changed. The maximum counts UTF-16 code units, so a password of supplementary
   * characters reaches it with fewer code points.</p>
   *
   * @return the ASVS policy with the 128-character upper bound
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static PasswordInputPolicy asvsWithUpperBound() {
    return new PasswordInputPolicy(
        ASVS_MIN_LENGTH, ASVS_MAX_LENGTH, true, Normalizer.Form.NFKC, false);
  }
}
