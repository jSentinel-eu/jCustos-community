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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

/**
 * The shape of the PUK of the emergency access (Architecture-WebAuthn 8.2 of 00.86.00).
 *
 * <p><strong>PUK.</strong> {@value #DATA_LENGTH} symbols drawn from {@link SecureRandom} out of
 * the Crockford Base32 alphabet ({@value #ALPHABET} - no {@code I}, {@code L}, {@code O},
 * {@code U}), that is {@value #ENTROPY_BITS} bits and so more than the 128 bits the concept
 * asks for, followed by one check symbol: {@value #LENGTH} symbols, shown in {@value #GROUPS}
 * groups of {@value #GROUP_LENGTH}, for example {@code 7K3Q-MX9A-...}. The PUK is printed and
 * kept offline; the check symbol lets the host command tell a misread printout from a wrong
 * PUK before an attempt is counted.</p>
 *
 * <p><strong>Check symbol.</strong> The weighted sum of the symbol values, weight
 * {@code 2i + 1} for the symbol at position {@code i}, modulo 32. Every weight is odd and so
 * invertible modulo 32: every single wrong symbol is detected, and an exchange of two
 * neighbours is detected unless their values differ by exactly 16.</p>
 *
 * <p><strong>Reading.</strong> Lenient where it cannot weaken the PUK: case, spaces and
 * hyphens are ignored, {@code O} reads as {@code 0}, {@code I} and {@code L} as {@code 1}. A
 * presented value longer than {@value #MAX_PRESENTED_LENGTH} characters is refused before it is
 * looked at further.</p>
 *
 * <p>Every method hands secrets out as {@link SecretValue}; the caller destroys them. Working
 * arrays are zeroed before the method returns.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class EmergencyPukFormat {

  /** The Crockford Base32 alphabet the PUK is drawn from. */
  public static final String ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

  /** Random symbols of a PUK. */
  public static final int DATA_LENGTH = 31;

  /** Symbols of a PUK, the check symbol included. */
  public static final int LENGTH = DATA_LENGTH + 1;

  /** Bits of randomness of a PUK: five per random symbol. */
  public static final int ENTROPY_BITS = DATA_LENGTH * 5;

  /** Symbols per group of the displayed form. */
  public static final int GROUP_LENGTH = 4;

  /** Groups of the displayed form. */
  public static final int GROUPS = LENGTH / GROUP_LENGTH;

  /** The separator between the groups of the displayed form. */
  public static final char GROUP_SEPARATOR = '-';

  /** Upper bound on the length of a presented PUK, separators and spaces included. */
  public static final int MAX_PRESENTED_LENGTH = 128;

  private EmergencyPukFormat() {
  }

  /**
   * Why a presented PUK cannot be read.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Malformation {
    /** More than {@value EmergencyPukFormat#MAX_PRESENTED_LENGTH} characters. */
    TOO_LONG,
    /** A character outside the alphabet, the separator and white space. */
    INVALID_CHARACTER,
    /** Not {@value EmergencyPukFormat#LENGTH} symbols. */
    WRONG_LENGTH,
    /** The check symbol does not fit: a misread or mistyped PUK. */
    CHECK_SYMBOL_MISMATCH
  }

  /**
   * A fresh PUK in its displayed form.
   *
   * @param random the source of randomness; non-null
   * @return the PUK, {@value #GROUPS} groups of {@value #GROUP_LENGTH} symbols; the caller
   *     destroys it
   */
  public static SecretValue generate(SecureRandom random) {
    Objects.requireNonNull(random, "random must not be null");
    char[] symbols = new char[LENGTH];
    try {
      for (int i = 0; i < DATA_LENGTH; i++) {
        symbols[i] = ALPHABET.charAt(random.nextInt(ALPHABET.length()));
      }
      symbols[DATA_LENGTH] = checkSymbol(symbols, DATA_LENGTH);
      return displayOf(symbols);
    } finally {
      Arrays.fill(symbols, '\0');
    }
  }

  /**
   * Reads a presented PUK into its canonical form: {@value #LENGTH} symbols without separators,
   * upper case, the check symbol verified.
   *
   * @param presented the PUK as typed; not destroyed here; non-null
   * @return the canonical PUK (the caller destroys it), or why it cannot be read
   */
  public static Result<SecretValue, Malformation> canonical(SecretValue presented) {
    Objects.requireNonNull(presented, "presented must not be null");
    if (presented.length() > MAX_PRESENTED_LENGTH) {
      return Result.failure(Malformation.TOO_LONG);
    }
    char[] raw = presented.asChars();
    char[] symbols = new char[LENGTH];
    try {
      int length = 0;
      for (char c : raw) {
        if (c == GROUP_SEPARATOR || Character.isWhitespace(c)) {
          continue;
        }
        char normalized = normalize(c);
        if (normalized == 0) {
          return Result.failure(Malformation.INVALID_CHARACTER);
        }
        if (length == LENGTH) {
          return Result.failure(Malformation.WRONG_LENGTH);
        }
        symbols[length++] = normalized;
      }
      if (length != LENGTH) {
        return Result.failure(Malformation.WRONG_LENGTH);
      }
      if (checkSymbol(symbols, DATA_LENGTH) != symbols[DATA_LENGTH]) {
        return Result.failure(Malformation.CHECK_SYMBOL_MISMATCH);
      }
      return Result.success(SecretValue.ofChars(symbols));
    } finally {
      Arrays.fill(raw, '\0');
      Arrays.fill(symbols, '\0');
    }
  }

  /**
   * The displayed form of a canonical PUK: groups of {@value #GROUP_LENGTH} joined by
   * {@value #GROUP_SEPARATOR}.
   *
   * @param canonical a PUK as {@link #canonical} returns it; not destroyed here; non-null
   * @return the displayed form; the caller destroys it
   * @throws IllegalArgumentException when {@code canonical} has not {@value #LENGTH} symbols
   */
  public static SecretValue display(SecretValue canonical) {
    Objects.requireNonNull(canonical, "canonical must not be null");
    char[] symbols = canonical.asChars();
    try {
      if (symbols.length != LENGTH) {
        throw new IllegalArgumentException("a canonical PUK has " + LENGTH + " symbols");
      }
      return displayOf(symbols);
    } finally {
      Arrays.fill(symbols, '\0');
    }
  }

  /**
   * The check symbol of the first {@code length} symbols of {@code symbols}.
   *
   * @param symbols canonical symbols; non-null
   * @param length  how many of them count
   * @return the check symbol
   */
  static char checkSymbol(char[] symbols, int length) {
    int sum = 0;
    for (int i = 0; i < length; i++) {
      sum += (2 * i + 1) * ALPHABET.indexOf(symbols[i]);
    }
    return ALPHABET.charAt(Math.floorMod(sum, ALPHABET.length()));
  }

  private static SecretValue displayOf(char[] symbols) {
    char[] display = new char[LENGTH + GROUPS - 1];
    try {
      for (int i = 0, d = 0; i < LENGTH; i++) {
        if (i > 0 && i % GROUP_LENGTH == 0) {
          display[d++] = GROUP_SEPARATOR;
        }
        display[d++] = symbols[i];
      }
      return SecretValue.ofChars(display);
    } finally {
      Arrays.fill(display, '\0');
    }
  }

  /** The canonical symbol for {@code c}, or {@code 0} when it is not part of a PUK. */
  private static char normalize(char c) {
    char upper = Character.toUpperCase(c);
    char mapped = switch (upper) {
      case 'O' -> '0';
      case 'I', 'L' -> '1';
      default -> upper;
    };
    return mapped < 128 && ALPHABET.indexOf(mapped) >= 0 ? mapped : 0;
  }
}
