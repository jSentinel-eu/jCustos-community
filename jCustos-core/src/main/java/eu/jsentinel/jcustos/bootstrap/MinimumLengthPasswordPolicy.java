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
package eu.jsentinel.jcustos.bootstrap;

import java.util.OptionalInt;

/**
 * Trivial password policy that only enforces a minimum length. Adequate as
 * a default; applications can plug stronger policies in.
 * <p>
 * <b>Counting unit.</b> The length is measured in Unicode code points, as
 * NIST SP 800-63B-4 &sect;3.1.1.2 requires ("each Unicode code point SHALL
 * be counted as a single character"), not in UTF-16 code units. A character
 * outside the Basic Multilingual Plane (for example the emoji U+1F600, which
 * Java stores as a surrogate pair of two {@code char}s) therefore counts as
 * one character. An unpaired surrogate counts as one code point, as
 * {@link Character#codePointCount(char[], int, int)} defines. Up to and
 * including 00.86.00 the policy compared the length of the {@code char[]}
 * (UTF-16 code units), so a password of eight such emoji passed a minimum of
 * 15. No Unicode normalisation (NFC/NFKC) is applied before counting; the
 * password is counted exactly as it is hashed.
 */
public final class MinimumLengthPasswordPolicy implements PasswordPolicy {

  private final int minLength;

  public MinimumLengthPasswordPolicy(int minLength) {
    if (minLength < 1) throw new IllegalArgumentException("minLength must be >= 1");
    this.minLength = minLength;
  }

  /**
   * Accepts the password when it holds at least {@code minLength} Unicode
   * code points; see the class description for the counting unit.
   *
   * @param password the candidate password, may be {@code null}
   * @return {@code ok()} when long enough, otherwise a violation naming the
   *         configured minimum
   */
  @Override
  public PasswordPolicyResult validate(char[] password) {
    if (password == null
        || Character.codePointCount(password, 0, password.length) < minLength) {
      return PasswordPolicyResult.violation(
          "Password must be at least " + minLength + " characters long.");
    }
    return PasswordPolicyResult.ok();
  }

  @Override
  public OptionalInt minLength() {
    return OptionalInt.of(minLength);
  }
}
