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

import eu.jsentinel.jcustos.bootstrap.PasswordPolicy.PasswordPolicyResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MinimumLengthPasswordPolicyTest {

  @Test
  @DisplayName("constructor rejects minLength of zero")
  void constructorRejectsZero() {
    assertThrows(IllegalArgumentException.class,
        () -> new MinimumLengthPasswordPolicy(0));
  }

  @Test
  @DisplayName("constructor rejects negative minLength")
  void constructorRejectsNegative() {
    assertThrows(IllegalArgumentException.class,
        () -> new MinimumLengthPasswordPolicy(-1));
  }

  @Test
  @DisplayName("constructor accepts minLength == 1 (lower boundary)")
  void constructorAcceptsOne() {
    PasswordPolicy policy = new MinimumLengthPasswordPolicy(1);
    assertTrue(policy.validate(new char[]{'a'}).valid());
  }

  @Test
  @DisplayName("password exactly at minimum length is accepted (boundary)")
  void exactMinIsAccepted() {
    PasswordPolicy policy = new MinimumLengthPasswordPolicy(8);
    PasswordPolicyResult result = policy.validate(new char[8]);
    assertTrue(result.valid());
    assertNull(result.reason());
  }

  @Test
  @DisplayName("password one shorter than minimum length is rejected (boundary)")
  void oneBelowMinIsRejected() {
    PasswordPolicy policy = new MinimumLengthPasswordPolicy(8);
    PasswordPolicyResult result = policy.validate(new char[7]);
    assertFalse(result.valid());
    assertNotNull(result.reason());
    assertTrue(result.reason().contains("8"),
        "violation reason should mention the configured minimum length");
  }

  @Test
  @DisplayName("longer password is accepted")
  void longerIsAccepted() {
    PasswordPolicy policy = new MinimumLengthPasswordPolicy(4);
    assertTrue(policy.validate("hello world".toCharArray()).valid());
  }

  @Test
  @DisplayName("null password is rejected")
  void nullIsRejected() {
    PasswordPolicy policy = new MinimumLengthPasswordPolicy(4);
    PasswordPolicyResult result = policy.validate(null);
    assertFalse(result.valid());
  }

  // ── Counting unit: Unicode code points (PWLEN, NIST SP 800-63B-4 §3.1.1.2) ──

  /** U+1F600 GRINNING FACE, stored as a surrogate pair of two UTF-16 units. */
  private static final int SUPPLEMENTARY = 0x1F600;

  /** Builds a password of {@code count} copies of {@link #SUPPLEMENTARY}. */
  private static char[] supplementary(int count) {
    return Character.toString(SUPPLEMENTARY).repeat(count).toCharArray();
  }

  @Test
  @DisplayName("PWLEN: 8 supplementary characters (16 UTF-16 units) fail a minimum of 15")
  void eightEmojiFailMinimumOfFifteen() {
    char[] password = supplementary(8);
    assertEquals(16, password.length, "precondition: two UTF-16 units per character");
    PasswordPolicyResult result = new MinimumLengthPasswordPolicy(15).validate(password);
    assertFalse(result.valid(), "8 code points are below a minimum of 15");
    assertEquals("Password must be at least 15 characters long.", result.reason());
  }

  @Test
  @DisplayName("PWLEN: 14 supplementary characters (28 UTF-16 units) fail a minimum of 15")
  void fourteenSupplementaryAreRejected() {
    char[] password = supplementary(14);
    assertEquals(28, password.length);
    assertFalse(new MinimumLengthPasswordPolicy(15).validate(password).valid());
  }

  @Test
  @DisplayName("PWLEN: 15 supplementary characters meet a minimum of 15")
  void fifteenSupplementaryAreAccepted() {
    PasswordPolicyResult result = new MinimumLengthPasswordPolicy(15).validate(supplementary(15));
    assertTrue(result.valid());
    assertNull(result.reason());
  }

  @Test
  @DisplayName("PWLEN: mixed BMP and supplementary characters are counted per code point at the boundary")
  void mixedBoundary() {
    // 10 BMP characters (one of them outside ASCII) + 5 supplementary = 15 code points, 20 units
    char[] fifteen = ("abcdefghi\u00e9" + Character.toString(SUPPLEMENTARY).repeat(5)).toCharArray();
    assertEquals(20, fifteen.length);
    assertTrue(new MinimumLengthPasswordPolicy(15).validate(fifteen).valid());

    // 10 BMP + 4 supplementary = 14 code points, 18 units
    char[] fourteen = ("abcdefghi\u00e9" + Character.toString(SUPPLEMENTARY).repeat(4)).toCharArray();
    assertEquals(18, fourteen.length);
    assertFalse(new MinimumLengthPasswordPolicy(15).validate(fourteen).valid());
  }

  @Test
  @DisplayName("PWLEN: an unpaired surrogate counts as one code point")
  void unpairedSurrogateCountsAsOne() {
    char[] lone = {Character.highSurrogate(SUPPLEMENTARY)};
    assertTrue(new MinimumLengthPasswordPolicy(1).validate(lone).valid());
    assertFalse(new MinimumLengthPasswordPolicy(2).validate(lone).valid());

    // a pair counts once, a following lone high surrogate once more: 2 code points
    char[] pairThenLone = {
        Character.highSurrogate(SUPPLEMENTARY), Character.lowSurrogate(SUPPLEMENTARY),
        Character.highSurrogate(SUPPLEMENTARY)};
    assertTrue(new MinimumLengthPasswordPolicy(2).validate(pairThenLone).valid());
    assertFalse(new MinimumLengthPasswordPolicy(3).validate(pairThenLone).valid());
  }

  @Test
  @DisplayName("PWLEN: minLength() hint stays the configured number of code points")
  void minLengthHintUnchanged() {
    assertEquals(15, new MinimumLengthPasswordPolicy(15).minLength().orElseThrow());
  }

  @Test
  @DisplayName("PasswordPolicyResult.ok carries true and no reason")
  void okResultShape() {
    PasswordPolicyResult ok = PasswordPolicyResult.ok();
    assertTrue(ok.valid());
    assertNull(ok.reason());
  }

  @Test
  @DisplayName("PasswordPolicyResult.violation carries false and the given reason")
  void violationResultShape() {
    PasswordPolicyResult v = PasswordPolicyResult.violation("too short");
    assertFalse(v.valid());
    assertEquals("too short", v.reason());
  }
}
