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
package eu.jsentinel.jcustos.credential.secret;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * Short-lived container for password / pepper / token material.
 *
 * <h2>Lifecycle</h2>
 * <p>{@code SecretValue} is {@link AutoCloseable} so callers can scope
 * a secret to a try-with-resources block. The {@link #close()} hook
 * calls {@link #destroy()}, which overwrites the internal {@code char[]}
 * with zeros. Once destroyed, every accessor throws
 * {@link IllegalStateException} (CWE-226).</p>
 *
 * <h2>JVM memory honesty</h2>
 * <p>The JVM offers no perfect way to scrub heap memory: garbage
 * collection may have copied the backing array to other regions before
 * destruction; strings produced by an unrelated caller may keep a copy
 * elsewhere. {@code SecretValue} provides best-effort defence: it owns
 * the backing array, never converts to {@link String} internally, and
 * zeros temporary UTF-8 buffers it constructs. Callers should still
 * keep secret lifetimes as short as possible.</p>
 *
 * <h2>Interoperability</h2>
 * <p>Phase 1a/1b providers accept {@code char[]} for historical reasons.
 * {@link #asChars()} returns a defensive copy the caller owns; they
 * remain responsible for zeroing it after use. The package also exposes
 * {@link #asUtf8Bytes()} for providers that need a {@code byte[]}
 * (bcrypt, scrypt). Both methods refuse access after destruction.</p>
 *
 * <h2>Concurrency</h2>
 * <p>Access and destruction are atomic with respect to each other
 * (SL050, CWE-362/CWE-367): {@link #asChars()} and {@link #asUtf8Bytes()}
 * either return the complete content or throw
 * {@link IllegalStateException}; they never hand out a partly or wholly
 * zeroed copy while another thread runs {@link #destroy()}. The accessors
 * and {@code destroy()} share a private lock, so a thread that closes a
 * secret lent to another thread waits until a copy in progress has been
 * taken. {@link #isDestroyed()}, {@link #length()} and {@link #toString()}
 * stay lock-free.</p>
 */
public final class SecretValue implements AutoCloseable {

  private final char[] chars;
  /** Guards {@link #chars} against a copy racing the zeroing in {@link #destroy()} (SL050). */
  private final Object lock = new Object();
  private volatile boolean destroyed;

  private SecretValue(char[] chars) {
    this.chars = chars;
  }

  /**
   * Builds a {@code SecretValue} from a caller-owned {@code char[]}.
   * The caller's array is defensively copied; the original array
   * remains the caller's responsibility (and is typically zeroed
   * immediately afterwards).
   */
  public static SecretValue ofChars(char[] source) {
    Objects.requireNonNull(source, "source");
    char[] copy = new char[source.length];
    System.arraycopy(source, 0, copy, 0, source.length);
    return new SecretValue(copy);
  }

  /**
   * Convenience overload for {@link String} inputs. Note that
   * {@code String} instances are immutable and may be retained by the
   * JVM string pool; prefer {@link #ofChars(char[])} for genuinely
   * sensitive material.
   */
  public static SecretValue ofString(String source) {
    Objects.requireNonNull(source, "source");
    return ofChars(source.toCharArray());
  }

  /**
   * Number of characters held. Reported even after destruction so
   * callers can debug lifecycle issues without recovering the value.
   */
  public int length() {
    return chars.length;
  }

  /**
   * Whether {@link #destroy()} has been called.
   */
  public boolean isDestroyed() {
    return destroyed;
  }

  /**
   * Returns a defensive copy of the held characters. The caller owns
   * the returned array and should zero it after use.
   *
   * @throws IllegalStateException if the secret was already destroyed
   */
  public char[] asChars() {
    synchronized (lock) {
      requireAlive();
      char[] copy = new char[chars.length];
      System.arraycopy(chars, 0, copy, 0, chars.length);
      return copy;
    }
  }

  /**
   * Returns the UTF-8 encoding of the held characters in a fresh byte
   * array. The internal {@link CharBuffer} and intermediate
   * {@link ByteBuffer} backing array are zeroed before returning.
   *
   * @throws IllegalStateException if the secret was already destroyed
   */
  public byte[] asUtf8Bytes() {
    synchronized (lock) {
      requireAlive();
      CharBuffer charBuffer = CharBuffer.wrap(chars);
      ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(charBuffer);
      byte[] copy = new byte[byteBuffer.remaining()];
      byteBuffer.get(copy);
      if (byteBuffer.hasArray()) {
        Arrays.fill(byteBuffer.array(),
            byteBuffer.arrayOffset(),
            byteBuffer.arrayOffset() + byteBuffer.capacity(), (byte) 0);
      }
      return copy;
    }
  }

  /**
   * Zeros the internal storage. Subsequent accessor calls throw
   * {@link IllegalStateException}. Calling {@code destroy} on an
   * already-destroyed secret is a no-op. Waits for an accessor that is
   * copying the content on another thread (SL050); the flag is set before
   * the storage is zeroed.
   */
  public void destroy() {
    synchronized (lock) {
      if (!destroyed) {
        destroyed = true;
        Arrays.fill(chars, '\0');
      }
    }
  }

  /**
   * Alias for {@link #destroy()} so {@code SecretValue} can be used in
   * try-with-resources blocks.
   */
  @Override
  public void close() {
    destroy();
  }

  /**
   * Returns a redacted shape: {@code "SecretValue[length=N, destroyed=false]"}.
   * Never contains the held material (CWE-209 / CWE-312).
   */
  @Override
  public String toString() {
    return "SecretValue[length=" + chars.length + ", destroyed=" + destroyed + "]";
  }

  private void requireAlive() {
    if (destroyed) {
      throw new IllegalStateException("SecretValue has been destroyed");
    }
  }
}
