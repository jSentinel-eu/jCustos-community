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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S12 (00.86.00; Architecture-WebAuthn 8.2): the PUK has more than 128 bits, eight groups of
 * four symbols with a check symbol, and is read leniently but never accepted with a wrong check
 * symbol.
 */
@DisplayName("S12 - EmergencyPukFormat")
class EmergencyPukFormatTest {

  private static final Pattern DISPLAY =
      Pattern.compile("([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}");

  private final SecureRandom random = new SecureRandom();

  private static String plain(SecretValue value) {
    return new String(value.asChars());
  }

  private static <T> T success(Result<T, EmergencyPukFormat.Malformation> result) {
    if (result instanceof Result.Failure<T, EmergencyPukFormat.Malformation> failure) {
      throw new AssertionError("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }

  private static <T> EmergencyPukFormat.Malformation failure(
      Result<T, EmergencyPukFormat.Malformation> result) {
    if (result instanceof Result.Failure<T, EmergencyPukFormat.Malformation> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a failure");
  }

  @Test
  @DisplayName("at least 128 bits, shown as eight groups of four symbols")
  void shape() {
    assertTrue(EmergencyPukFormat.ENTROPY_BITS >= 128);
    assertEquals(8, EmergencyPukFormat.GROUPS);
    String puk = plain(EmergencyPukFormat.generate(random));
    assertTrue(DISPLAY.matcher(puk).matches(), puk.length() + " characters");
  }

  @Test
  @DisplayName("a generated PUK reads back to its symbols, and display restores the groups")
  void roundTrip() {
    SecretValue displayed = EmergencyPukFormat.generate(random);
    SecretValue canonical = success(EmergencyPukFormat.canonical(displayed));
    assertEquals(plain(displayed).replace("-", ""), plain(canonical));
    assertEquals(plain(displayed), plain(EmergencyPukFormat.display(canonical)));
  }

  @Test
  @DisplayName("reading ignores case, spaces and hyphens and maps O to 0, I and L to 1")
  void lenientReading() {
    String puk = plain(EmergencyPukFormat.generate(random));
    String canonical = puk.replace("-", "");
    String typed = " " + puk.toLowerCase(Locale.ROOT).replace("-", " ").replace('0', 'o')
        .replace('1', 'l') + " ";
    assertEquals(canonical,
        plain(success(EmergencyPukFormat.canonical(SecretValue.ofString(typed)))));
  }

  @Test
  @DisplayName("every single wrong symbol at every position fails the check symbol")
  void everySubstitutionDetected() {
    String canonical = plain(EmergencyPukFormat.generate(random)).replace("-", "");
    int checked = 0;
    for (int position = 0; position < canonical.length(); position++) {
      for (char replacement : EmergencyPukFormat.ALPHABET.toCharArray()) {
        if (replacement == canonical.charAt(position)) {
          continue;
        }
        char[] wrong = canonical.toCharArray();
        wrong[position] = replacement;
        assertEquals(EmergencyPukFormat.Malformation.CHECK_SYMBOL_MISMATCH,
            failure(EmergencyPukFormat.canonical(SecretValue.ofChars(wrong))));
        checked++;
      }
    }
    assertEquals(32 * 31, checked);
  }

  @Test
  @DisplayName("too long, foreign characters and a wrong number of symbols are refused")
  void malformed() {
    assertEquals(EmergencyPukFormat.Malformation.TOO_LONG, failure(EmergencyPukFormat.canonical(
        SecretValue.ofString("A".repeat(EmergencyPukFormat.MAX_PRESENTED_LENGTH + 1)))));
    assertEquals(EmergencyPukFormat.Malformation.INVALID_CHARACTER,
        failure(EmergencyPukFormat.canonical(SecretValue.ofString("ABCD-U"))));
    assertEquals(EmergencyPukFormat.Malformation.INVALID_CHARACTER,
        failure(EmergencyPukFormat.canonical(SecretValue.ofString("ABCD-É"))));
    assertEquals(EmergencyPukFormat.Malformation.WRONG_LENGTH,
        failure(EmergencyPukFormat.canonical(SecretValue.ofString("ABCD"))));
    assertEquals(EmergencyPukFormat.Malformation.WRONG_LENGTH,
        failure(EmergencyPukFormat.canonical(SecretValue.ofString("A".repeat(33)))));
    assertEquals(EmergencyPukFormat.Malformation.WRONG_LENGTH,
        failure(EmergencyPukFormat.canonical(SecretValue.ofString(""))));
    assertThrows(IllegalArgumentException.class,
        () -> EmergencyPukFormat.display(SecretValue.ofString("ABC")));
  }

  @Test
  @DisplayName("generated PUKs do not repeat and use the whole alphabet")
  void randomness() {
    Set<String> seen = new HashSet<>();
    Set<Character> symbols = new HashSet<>();
    for (int i = 0; i < 2_000; i++) {
      String puk = plain(EmergencyPukFormat.generate(random));
      assertTrue(seen.add(puk));
      for (char c : puk.replace("-", "").toCharArray()) {
        symbols.add(c);
      }
    }
    assertEquals(32, symbols.size());
    assertFalse(symbols.contains('U'));
  }
}
