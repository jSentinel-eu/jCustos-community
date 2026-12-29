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

import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.text.Normalizer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL045 (CWE-176) and SL047 (CWE-521): the input validator measures the
 * normalised form that is hashed, and the ASVS level 1 policy the standards
 * mappings name refuses 11 code points and accepts 12.
 */
@DisplayName("SL045, SL047 - the input validator measures the normalised form")
class PasswordInputNormalisationTest {

  private final PasswordInputValidator validator = new PasswordInputValidator();
  private final PasswordInputPolicy defaults = PasswordInputPolicy.defaults();

  @Test
  @DisplayName("SL047: asvsLevel1() refuses 11 code points and accepts 12")
  void asvsLevel1Boundary() {
    PasswordInputPolicy asvs = PasswordInputPolicy.asvsLevel1();
    assertEquals(12, asvs.minLengthChars());
    assertEquals(new PasswordInputValidationResult.Rejected(PasswordInputViolation.TOO_SHORT),
        validator.validate("abcdefghijk".toCharArray(), asvs));
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate("abcdefghijkl".toCharArray(), asvs));
  }

  @Test
  @DisplayName("SL045: six letters with combining accents are 12 code points as entered, 6 once normalised")
  void composedFormIsMeasured() {
    String decomposed = "é".repeat(6) + "abcdef";
    assertEquals(18, decomposed.codePointCount(0, decomposed.length()));
    String shortOne = "é".repeat(6) + "abc";
    assertEquals(15, shortOne.codePointCount(0, shortOne.length()));
    // NFKC composes each pair into U+00E9: 9 code points, below the minimum of 12
    assertEquals(new PasswordInputValidationResult.Rejected(PasswordInputViolation.TOO_SHORT),
        validator.validate(shortOne.toCharArray(), defaults));
    // 12 code points once composed
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(decomposed.toCharArray(), defaults));
  }

  @Test
  @DisplayName("SL045: a ligature counts as the letters it stands for")
  void ligatureIsExpanded() {
    // 11 code points as entered, 12 once NFKC expands the ligature U+FB01 into "fi"
    String password = "proﬁt-20266";
    assertEquals(11, password.codePointCount(0, password.length()));
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(password.toCharArray(), defaults));
  }

  @Test
  @DisplayName("SL045: the maximum applies to the normalised form as well")
  void maximumAfterNormalisation() {
    PasswordInputPolicy twelve = new PasswordInputPolicy(1, 12, true, Normalizer.Form.NFKC, false);
    // 11 units as entered, 12 once expanded: accepted; one more ligature: 13, refused
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate("proﬁt-20266".toCharArray(), twelve));
    assertEquals(new PasswordInputValidationResult.Rejected(PasswordInputViolation.TOO_LONG),
        validator.validate("proﬁt-2026ﬁ".toCharArray(), twelve));
  }

  @Test
  @DisplayName("without normalisation the form as entered is measured")
  void switchedOffMeasuresAsEntered() {
    PasswordInputPolicy asEntered = new PasswordInputPolicy(
        12, 1024, false, Normalizer.Form.NFKC, false);
    String shortOne = "é".repeat(6) + "abc";
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate(shortOne.toCharArray(), asEntered));
  }

  @Test
  @DisplayName("normalizedCopy returns a fresh array and leaves the input alone")
  void normalizedCopyIsFresh() {
    char[] input = "é".toCharArray();
    char[] copy = PasswordNormalizer.normalizedCopy(input, defaults);
    assertArrayEquals(new char[] {'é'}, copy);
    assertArrayEquals("é".toCharArray(), input);
    char[] ascii = "abc".toCharArray();
    assertNotSame(ascii, PasswordNormalizer.normalizedCopy(ascii, defaults));
  }

  @Test
  @DisplayName("SL045-D1: the default form is NFKC")
  void defaultFormIsNfkc() {
    assertEquals(Normalizer.Form.NFKC, defaults.normalisationForm());
    assertInstanceOf(PasswordInputPolicy.class, PasswordInputPolicy.asvsLevel1());
  }

  @Test
  @DisplayName("SL047 with PWLEN: the bootstrap policy and the input validator agree on characters outside the BMP")
  void bootstrapAndValidatorAgree() {
    String emoji = Character.toString(0x1F600);
    String unpaired = String.valueOf(Character.highSurrogate(0x1F600));
    PasswordPolicy bootstrap = new MinimumLengthPasswordPolicy(defaults.minLengthChars());
    for (String password : List.of(emoji.repeat(11), emoji.repeat(12), emoji.repeat(6) + "abcdef",
        emoji.repeat(6) + "abcde")) {
      boolean bootstrapAccepts =
          bootstrap.validate(password.toCharArray()) instanceof PasswordPolicy.PasswordPolicyResult.Ok;
      boolean validatorAccepts = validator.validate(password.toCharArray(), defaults)
          instanceof PasswordInputValidationResult.Accepted;
      assertEquals(bootstrapAccepts, validatorAccepts,
          password.codePointCount(0, password.length()) + " code points");
    }
    assertTrue(validator.validate(emoji.repeat(12).toCharArray(), defaults)
        instanceof PasswordInputValidationResult.Accepted);
    // RF04: both count an unpaired surrogate once; the validator then refuses the malformed
    // UTF-16, which no hash provider can take faithfully
    assertTrue(bootstrap.validate(("abcd" + unpaired.repeat(7)).toCharArray())
        instanceof PasswordPolicy.PasswordPolicyResult.Violation);
    assertTrue(validator.validate(("abcd" + unpaired.repeat(7)).toCharArray(), defaults)
        instanceof PasswordInputValidationResult.Rejected r
        && r.violation() == PasswordInputViolation.TOO_SHORT);
    assertTrue(bootstrap.validate(("abcd" + unpaired.repeat(8)).toCharArray())
        instanceof PasswordPolicy.PasswordPolicyResult.Ok);
    assertTrue(validator.validate(("abcd" + unpaired.repeat(8)).toCharArray(), defaults)
        instanceof PasswordInputValidationResult.Rejected r
        && r.violation() == PasswordInputViolation.CONTAINS_CONTROL_CHARACTER);
  }
}
