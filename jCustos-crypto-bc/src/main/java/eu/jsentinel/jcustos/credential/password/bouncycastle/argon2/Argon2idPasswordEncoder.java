/*-
 * #%L
 * Security Crypto — BouncyCastle
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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
package eu.jsentinel.jcustos.credential.password.bouncycastle.argon2;

import java.util.Objects;
import java.util.function.IntFunction;

/**
 * UTF-8 encoder for the Argon2id provider (SL031, since 00.87.00).
 *
 * <p>Up to 00.86.00 the provider handed the password as {@code char[]} to
 * {@code Argon2BytesGenerator.generateBytes(char[], byte[])}; Bouncy Castle's
 * {@code PasswordConverter.UTF8} then produced a UTF-8 copy of the clear-text password
 * that nobody could zero. The provider now encodes the password itself into a buffer it
 * owns and zeroes after the derivation.</p>
 *
 * <p>The encoding is bit-identical to the Bouncy Castle 1.86 converter, so every stored
 * Argon2id hash stays verifiable: a well-formed password becomes its standard UTF-8
 * encoding (a surrogate pair takes four bytes), and an unpaired surrogate is refused,
 * as Bouncy Castle refused it. Since no hash with an unpaired surrogate could ever be
 * produced, refusing it changes no stored credential. Since RF04 the refusal is an
 * {@link Argon2idPasswordHashProvider.Argon2idUnpairedSurrogateException}, a
 * {@link eu.jsentinel.jcustos.credential.password.provider.PasswordNotRepresentableException},
 * instead of Bouncy Castle's {@link IllegalStateException}, and
 * {@link #isWellFormed(char[])} lets the provider report it before any KDF run. Unlike {@link java.nio.charset.StandardCharsets#UTF_8}, the encoder never
 * substitutes {@code '?'}, so two different passwords never share an encoding.</p>
 *
 * <p>The buffer has exactly the encoded length and comes from the caller's allocator; no
 * intermediate copy of the password is made.</p>
 */
final class Argon2idPasswordEncoder {

  static final String UNPAIRED_SURROGATE =
      "argon2id/password-unpaired-surrogate: the password is not well-formed UTF-16";

  private static final int ONE_BYTE_LIMIT = 0x80;
  private static final int TWO_BYTE_LIMIT = 0x800;

  private Argon2idPasswordEncoder() {
  }

  /**
   * Encodes {@code password} into a buffer of exactly its UTF-8 length.
   *
   * @param password the password; it is read, never changed
   * @param buffers  allocates the output buffer for a given length
   * @return the buffer holding the UTF-8 bytes; the caller zeroes it
   * @throws Argon2idPasswordHashProvider.Argon2idUnpairedSurrogateException when
   *         {@code password} holds an unpaired surrogate
   */
  static byte[] encode(char[] password, IntFunction<byte[]> buffers) {
    Objects.requireNonNull(password, "password");
    Objects.requireNonNull(buffers, "buffers");
    byte[] out = buffers.apply(encodedLength(password));
    int pos = 0;
    for (int i = 0; i < password.length; i++) {
      char c = password[i];
      if (c < ONE_BYTE_LIMIT) {
        out[pos++] = (byte) c;
      } else if (c < TWO_BYTE_LIMIT) {
        out[pos++] = (byte) (0xC0 | (c >> 6));
        out[pos++] = (byte) (0x80 | (c & 0x3F));
      } else if (Character.isHighSurrogate(c)) {
        int codePoint = Character.toCodePoint(c, password[++i]);
        out[pos++] = (byte) (0xF0 | (codePoint >> 18));
        out[pos++] = (byte) (0x80 | ((codePoint >> 12) & 0x3F));
        out[pos++] = (byte) (0x80 | ((codePoint >> 6) & 0x3F));
        out[pos++] = (byte) (0x80 | (codePoint & 0x3F));
      } else {
        out[pos++] = (byte) (0xE0 | (c >> 12));
        out[pos++] = (byte) (0x80 | ((c >> 6) & 0x3F));
        out[pos++] = (byte) (0x80 | (c & 0x3F));
      }
    }
    return out;
  }

  /**
   * Whether {@link #encode(char[], IntFunction)} accepts {@code password}: every surrogate
   * is part of a high-low pair (RF04). Reads the whole array, wherever an unpaired surrogate
   * sits, and copies nothing.
   *
   * @param password the password; it is read, never changed
   * @return {@code true} when the password is well-formed UTF-16
   */
  static boolean isWellFormed(char[] password) {
    Objects.requireNonNull(password, "password");
    boolean wellFormed = true;
    for (int i = 0; i < password.length; i++) {
      char c = password[i];
      if (Character.isHighSurrogate(c) && i + 1 < password.length
          && Character.isLowSurrogate(password[i + 1])) {
        i++;
      } else if (Character.isSurrogate(c)) {
        wellFormed = false;
      }
    }
    return wellFormed;
  }

  /** Counts the UTF-8 length and refuses an unpaired surrogate before anything is allocated. */
  private static int encodedLength(char[] password) {
    int length = 0;
    for (int i = 0; i < password.length; i++) {
      char c = password[i];
      if (c < ONE_BYTE_LIMIT) {
        length += 1;
      } else if (c < TWO_BYTE_LIMIT) {
        length += 2;
      } else if (Character.isHighSurrogate(c) && i + 1 < password.length
          && Character.isLowSurrogate(password[i + 1])) {
        length += 4;
        i++;
      } else if (Character.isSurrogate(c)) {
        throw new Argon2idPasswordHashProvider.Argon2idUnpairedSurrogateException();
      } else {
        length += 3;
      }
    }
    return length;
  }
}
