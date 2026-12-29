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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.text.Normalizer;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PasswordInputValidatorTest {

  private final PasswordInputValidator validator = new PasswordInputValidator();
  private final PasswordInputPolicy defaults = PasswordInputPolicy.defaults();

  @Test
  @DisplayName("SL047: the defaults accept a 12-character password")
  void acceptMinLength() {
    PasswordInputValidationResult result = validator.validate(
        "hunter22-abc".toCharArray(), defaults);
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE, result);
  }

  @Test
  @DisplayName("Below the minimum length is rejected as TOO_SHORT")
  void rejectTooShort() {
    PasswordInputValidationResult result = validator.validate(
        "short".toCharArray(), defaults);
    PasswordInputValidationResult.Rejected r = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class, result);
    assertEquals(PasswordInputViolation.TOO_SHORT, r.violation());
  }

  @Test
  @DisplayName("Above the maximum length is rejected as TOO_LONG (CWE-400)")
  void rejectTooLong() {
    char[] huge = new char[defaults.maxLengthChars() + 1];
    Arrays.fill(huge, 'a');
    PasswordInputValidationResult.Rejected r = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class,
        validator.validate(huge, defaults));
    assertEquals(PasswordInputViolation.TOO_LONG, r.violation());
  }

  @Test
  @DisplayName("Boundary: exactly maxLengthChars characters is accepted")
  void acceptBoundaryMaxLength() {
    char[] max = new char[defaults.maxLengthChars()];
    Arrays.fill(max, 'a');
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(max, defaults));
  }

  @Test
  @DisplayName("Control characters are accepted by default")
  void controlCharsAcceptedByDefault() {
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate("hunter22-abc\t".toCharArray(), defaults));
  }

  @Test
  @DisplayName("Control characters are rejected when policy says so")
  void controlCharsRejectedWhenPolicyForbids() {
    PasswordInputPolicy strict = new PasswordInputPolicy(
        4, 64, false, Normalizer.Form.NFC, true);
    PasswordInputValidationResult.Rejected r = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class,
        validator.validate("abc".toCharArray(), strict));
    assertEquals(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER,
        r.violation());
  }

  @Test
  @DisplayName("SecretValue overload defends the borrowed array (CWE-226)")
  void secretValueOverloadZeroesBorrowedArray() {
    SecretValue secret = SecretValue.ofString("hunter22-abc");
    validator.validate(secret, defaults);
    // Secret still usable afterwards — the overload zeroes its own
    // borrowed copy, not the SecretValue's internal storage.
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(secret, defaults));
  }

  @Test
  @DisplayName("Empty password is rejected when minLengthChars > 0")
  void emptyRejectedWhenMinPositive() {
    PasswordInputValidationResult.Rejected r = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class,
        validator.validate(new char[0], defaults));
    assertEquals(PasswordInputViolation.TOO_SHORT, r.violation());
  }

  @Test
  @DisplayName("Empty password is accepted when minLengthChars == 0 (test-only policy)")
  void emptyAcceptedWhenMinZero() {
    PasswordInputPolicy permissive = new PasswordInputPolicy(
        0, 1024, true, Normalizer.Form.NFC, false);
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(new char[0], permissive));
  }

  @Test
  @DisplayName("PasswordInputPolicy rejects nonsensical bounds")
  void policyInvariants() {
    assertThrows(IllegalArgumentException.class,
        () -> new PasswordInputPolicy(-1, 1024, false, Normalizer.Form.NFC, false));
    assertThrows(IllegalArgumentException.class,
        () -> new PasswordInputPolicy(0, 0, false, Normalizer.Form.NFC, false));
    assertThrows(IllegalArgumentException.class,
        () -> new PasswordInputPolicy(20, 10, false, Normalizer.Form.NFC, false));
    assertThrows(NullPointerException.class,
        () -> new PasswordInputPolicy(0, 1024, false, null, false));
  }

  @Test
  @DisplayName("SL047-D1, SL045-D1: defaults are 12..1024 with NFKC normalisation enabled, as asvsLevel1()")
  void defaultsReflectOwasp() {
    assertEquals(12, defaults.minLengthChars());
    assertEquals(1024, defaults.maxLengthChars());
    assertEquals(true, defaults.unicodeNormalisationEnabled());
    assertEquals(Normalizer.Form.NFKC, defaults.normalisationForm());
    assertEquals(false, defaults.rejectControlCharacters());
    assertEquals(PasswordInputPolicy.asvsLevel1(), defaults);
  }

  // ── Counting units (PWLEN-D1, NIST SP 800-63B-4 §3.1.1.2) ──

  /** U+1F600 GRINNING FACE, stored as a surrogate pair of two UTF-16 units. */
  private static final String SUPPLEMENTARY = Character.toString(0x1F600);

  @Test
  @DisplayName("PWLEN-D1: 4 supplementary characters (8 UTF-16 units) are TOO_SHORT for the default minimum")
  void supplementaryBelowMinimumIsTooShort() {
    char[] password = SUPPLEMENTARY.repeat(4).toCharArray();
    assertEquals(8, password.length, "precondition: two UTF-16 units per character");
    PasswordInputValidationResult.Rejected r = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class,
        validator.validate(password, defaults));
    assertEquals(PasswordInputViolation.TOO_SHORT, r.violation());
  }

  @Test
  @DisplayName("PWLEN-D1, SL047: 11 code points are rejected, 12 accepted, whatever their UTF-16 length")
  void minimumCountsCodePointsAtBoundary() {
    // 4 BMP + 7 supplementary = 11 code points, 18 units
    char[] eleven = ("abcd" + SUPPLEMENTARY.repeat(7)).toCharArray();
    assertEquals(18, eleven.length);
    assertInstanceOf(PasswordInputValidationResult.Rejected.class,
        validator.validate(eleven, defaults));
    // 4 BMP + 8 supplementary = 12 code points, 20 units
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(("abcd" + SUPPLEMENTARY.repeat(8)).toCharArray(), defaults));
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(SUPPLEMENTARY.repeat(12).toCharArray(), defaults));
  }

  @Test
  @DisplayName("PWLEN-D1, RF04: an unpaired surrogate counts as one code point towards the minimum, then is refused")
  void unpairedSurrogateCountsOnce() {
    PasswordInputPolicy two = new PasswordInputPolicy(2, 1024, false, Normalizer.Form.NFC, false);
    char high = Character.highSurrogate(0x1F600);
    PasswordInputValidationResult.Rejected one = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class, validator.validate(new char[]{high}, two));
    assertEquals(PasswordInputViolation.TOO_SHORT, one.violation());
    // two code points meet the minimum; since RF04 the malformed UTF-16 is refused
    PasswordInputValidationResult.Rejected pair = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class,
        validator.validate(new char[]{high, high}, two));
    assertEquals(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER, pair.violation());
  }

  @Test
  @DisplayName("RF04-D1: an unpaired surrogate is refused whatever rejectControlCharacters says, a pair is accepted")
  void unpairedSurrogateIsRefused() {
    assertFalse(defaults.rejectControlCharacters(), "precondition: the option is off");
    char high = Character.highSurrogate(0x1F600);
    char low = Character.lowSurrogate(0x1F600);
    for (String password : List.of("new-password-\uD800-xyz", "new-password-\uDC00-xyz",
        "new-password-xyz" + high, low + "new-password-xyz",
        "new-password-" + low + high + "-xyz", SUPPLEMENTARY + "new-password-" + high)) {
      PasswordInputValidationResult.Rejected r = assertInstanceOf(
          PasswordInputValidationResult.Rejected.class,
          validator.validate(password.toCharArray(), defaults),
          password.length() + " units");
      assertEquals(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER, r.violation());
    }
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(("new-password-" + high + low + "-xyz").toCharArray(), defaults));
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(SecretValue.ofString("new-password-" + SUPPLEMENTARY), defaults));
  }

  @Test
  @DisplayName("PWLEN-D1: the maximum still counts UTF-16 units (overlong-input guard stays strict)")
  void maximumStillCountsCodeUnits() {
    // 513 supplementary characters: 513 code points but 1026 UTF-16 units > 1024
    char[] password = SUPPLEMENTARY.repeat(513).toCharArray();
    PasswordInputValidationResult.Rejected r = assertInstanceOf(
        PasswordInputValidationResult.Rejected.class,
        validator.validate(password, defaults));
    assertEquals(PasswordInputViolation.TOO_LONG, r.violation());
  }
}
