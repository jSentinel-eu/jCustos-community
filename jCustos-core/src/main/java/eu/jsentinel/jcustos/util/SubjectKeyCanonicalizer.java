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
package eu.jsentinel.jcustos.util;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Turns a subject name as the client typed it into the one key every component uses for that
 * subject.
 *
 * <p>JS-SEC-123 (CWE-178): a throttle and the user store it protects must agree on which
 * spellings are the same account. When the login policy folds case but the credential store
 * compares exactly, {@code alice} and {@code ALICE} are two accounts that share one failure
 * counter - the owner of one resets the counter of the other. When the throttle keys the raw
 * spelling but the user store ignores case, every spelling gets a counter of its own. Both
 * shapes disappear once the same canonicaliser sits in front of the throttle <em>and</em> the
 * store.
 *
 * <p>The interface is deliberately a single function so an application whose user directory
 * follows other rules (case-sensitive names, e-mail addresses with a provider-specific local
 * part, a tenant prefix) supplies its own and hands the same instance to every component:
 * {@code InMemoryLoginAttemptPolicy}, {@code StoreBackedLoginAttemptPolicy} and
 * {@code InMemoryCredentialStore} accept one in their constructors.
 *
 * <p>Implementations must be pure, thread-safe and idempotent:
 * {@code canonicalize(canonicalize(x))} equals {@code canonicalize(x)}.
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface SubjectKeyCanonicalizer {

  /**
   * Longest name, in UTF-16 code units, that {@link #defaults()} normalises: {@value}. NFKC can
   * turn one character into eighteen (U+FDFA), so the canonical form of an unbounded name costs
   * time and memory far beyond its own length - and the throttle keeps up to 100 000 such keys.
   * A longer name is not normalised but mapped to a fixed-length key, see {@link #defaults()}.
   *
   * @since 00.84.00
   */
  int MAX_RAW_LENGTH = 256;

  /**
   * Prefix of the key {@link #defaults()} returns for a name longer than
   * {@link #MAX_RAW_LENGTH}: the prefix followed by the lower-case hexadecimal SHA-256 of the
   * name's UTF-8 bytes.
   *
   * @since 00.84.00
   */
  String OVERLONG_KEY_PREFIX = "overlong-sha256:";

  /**
   * Length, in UTF-16 code units, of a key that starts with {@link #OVERLONG_KEY_PREFIX}:
   * {@value}, the prefix plus 64 hexadecimal digits of the SHA-256.
   *
   * @since 00.84.30
   */
  int OVERLONG_KEY_LENGTH = 80;

  /**
   * Longest key, in UTF-16 code units, that {@link #defaults()} and {@link #exact()} return and
   * that the login throttles store: {@value}. A longer key is replaced by its digest key, see
   * {@link #boundedKey(String)}.
   *
   * <p>SB06 (CWE-770, CWE-400): the throttle tables bound the <em>number</em> of keys (up to
   * 100 000 per table), not their size. {@link #MAX_RAW_LENGTH} bounds only what is normalised;
   * NFKC turns 256 code units of U+FDFA into 4 608, and {@link #exact()} or an application's own
   * canonicaliser returns a name of any length. Bounding the key itself caps the memory of a
   * table at entries times this length.
   *
   * @since 00.84.30
   */
  int MAX_KEY_LENGTH = 256;

  /**
   * How many leading UTF-16 code units of an over-long user name {@link #boundedForAudit(String)}
   * keeps: {@value} (SL015).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  int AUDIT_PREFIX_LENGTH = 128;

  /**
   * What {@link #boundedForAudit(String)} puts between the kept start of an over-long user name
   * and its digest key: {@value} (SL015).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  String AUDIT_OVERLONG_SEPARATOR = "...";

  /**
   * The user name as an audit event records it (SL015, CWE-770, CWE-779, CWE-532): a name of at
   * most {@link #MAX_RAW_LENGTH} code units unchanged; a longer one as its first
   * {@link #AUDIT_PREFIX_LENGTH} code units, then {@link #AUDIT_OVERLONG_SEPARATOR}, then its
   * digest key {@link #boundedKey(String) boundedKey(name)} - {@link #OVERLONG_KEY_PREFIX} and
   * the SHA-256 of the name, the key the login throttles count an over-long name on with
   * {@link #defaults()}. The result is at most 211 code units long, and the cut never splits a
   * surrogate pair. {@code null} becomes the empty string.
   *
   * <p>The login throttles bound their keys since 00.84.30 (SB06); until 00.87.00 their
   * {@code LoginFailed} and {@code BruteForceLimitReached} events carried the name as entered,
   * so a client that sent megabytes in the user-name field had them stored, chained, signed and
   * forwarded by every audit sink - together with a password typed into the wrong field.
   *
   * @param userName the user name as entered; may be {@code null}
   * @return the bounded name; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  static String boundedForAudit(String userName) {
    if (userName == null) {
      return "";
    }
    if (userName.length() <= MAX_RAW_LENGTH) {
      return userName;
    }
    int end = AUDIT_PREFIX_LENGTH;
    if (Character.isHighSurrogate(userName.charAt(end - 1))) {
      end--;
    }
    return userName.substring(0, end) + AUDIT_OVERLONG_SEPARATOR + overlongKey(userName);
  }

  /**
   * Returns the canonical key for {@code raw}.
   *
   * @param raw the name as supplied; never {@code null}
   * @return the canonical key; never {@code null}
   */
  String canonicalize(String raw);

  /**
   * The default: invisible characters removed, Unicode NFKC, lower-case under
   * {@link Locale#ROOT}, surrounding whitespace and control characters removed. NFKC folds
   * compatibility forms (full-width letters, ligatures, the no-break space) onto their plain
   * counterparts; the second NFKC pass keeps the result stable for characters whose lower-case
   * form decomposes.
   *
   * <p><strong>Invisible characters (SC060, since 00.87.00; CWE-176, CWE-1007).</strong> Every
   * Default_Ignorable_Code_Point of Unicode ({@code DerivedCoreProperties.txt}) is removed,
   * anywhere in the name, before and again after NFKC - among them U+00AD SOFT HYPHEN, U+034F
   * COMBINING GRAPHEME JOINER, U+200B to U+200F (ZERO WIDTH SPACE, ZWNJ, ZWJ and the direction
   * marks), U+202A to U+202E and U+2066 to U+2069 (bidirectional controls), U+2060 WORD JOINER,
   * U+FEFF, the variation selectors and the Hangul fillers - together with every other character
   * of the category {@code Cf}. Until 00.87.00 each of them gave a key of its own: {@code alice}
   * with a ZERO WIDTH SPACE inside was a second account that every list showed as
   * {@code alice}. Names that differ only in such a character now share one key; for scripts
   * in which ZWNJ or ZWJ changes how a name is set (Persian, the Indic scripts) that merges
   * names that look different - for an account key the cautious direction.
   *
   * <p><strong>Look-alike letters of other scripts are not folded.</strong> The Cyrillic
   * {@code a} (U+0430) stays a letter of its own; a name that mixes it with Latin letters is
   * a second key. Folding scripts would merge the genuine names of different people. Such
   * names are refused where accounts are created, by {@link SubjectNamePolicy}.
   *
   * <p>A name longer than {@link #MAX_RAW_LENGTH} is not normalised (JS-SEC-123, CWE-400,
   * CWE-770): its key is {@link #OVERLONG_KEY_PREFIX} followed by the SHA-256 of the name -
   * eighty characters, the same for the same name, different for different names, and a fixed
   * point of this canonicaliser. No registered name of normal length has such a key, so a
   * credential store answers "unknown user" and a throttle counts the name on a key of its own;
   * nothing throws.</p>
   *
   * <p>A name within {@link #MAX_RAW_LENGTH} whose normalised form is longer than
   * {@link #MAX_KEY_LENGTH} - NFKC expands U+FDFA eighteenfold - gets the digest key of that
   * normalised form (SB06, CWE-770): spellings that normalise alike still share one key, and the
   * key stays a fixed point.</p>
   *
   * @return the shared default canonicaliser
   */
  static SubjectKeyCanonicalizer defaults() {
    return SubjectKeyCanonicalizer::nfkcLowerTrim;
  }

  /**
   * Leaves the name untouched. For user directories that treat every spelling as a distinct
   * account - use it for the throttle and the store alike, never for one of the two.
   *
   * <p>Since 00.84.30 a name longer than {@link #MAX_KEY_LENGTH} is the one exception (SB06,
   * CWE-770): its key is the digest key of {@link #boundedKey(String)}, so a throttle never keeps
   * a name of unbounded length. A credential store that uses the same instance for registering
   * and looking up still finds such a name; a directory that stored the raw spelling of a name
   * this long under an earlier version no longer matches it.</p>
   *
   * @return the identity canonicaliser, bounded at {@link #MAX_KEY_LENGTH}
   */
  static SubjectKeyCanonicalizer exact() {
    return SubjectKeyCanonicalizer::boundedKey;
  }

  /**
   * {@link #boundedKey(String, int)} with {@link #MAX_KEY_LENGTH}: {@code key} itself when it is
   * at most {@link #MAX_KEY_LENGTH} code units long, otherwise its digest key. Both login
   * policies apply it to the output of their canonicaliser, so an application's own
   * canonicaliser cannot hand them a key of unbounded length either (SB06, CWE-770).
   *
   * @param key a key, typically the output of a canonicaliser; non-null
   * @return {@code key} or its digest key; at most {@link #MAX_KEY_LENGTH} code units
   * @since 00.84.30
   */
  static String boundedKey(String key) {
    return boundedKey(key, MAX_KEY_LENGTH);
  }

  /**
   * Returns {@code key} when it is at most {@code maxLength} UTF-16 code units long, otherwise
   * its digest key: {@link #OVERLONG_KEY_PREFIX} followed by the lower-case hexadecimal SHA-256
   * of its UTF-8 bytes ({@value #OVERLONG_KEY_LENGTH} code units). The digest key is the same for
   * the same key, different for different keys, and a fixed point of this method (SB06,
   * CWE-770).
   *
   * @param key       the key to bound; non-null
   * @param maxLength the bound; at least {@link #OVERLONG_KEY_LENGTH}, so the digest key fits
   * @return {@code key} or its digest key; at most {@code maxLength} code units
   * @throws IllegalArgumentException when {@code maxLength} is below {@link #OVERLONG_KEY_LENGTH}
   * @since 00.84.30
   */
  static String boundedKey(String key, int maxLength) {
    if (maxLength < OVERLONG_KEY_LENGTH) {
      throw new IllegalArgumentException("maxLength must be at least " + OVERLONG_KEY_LENGTH
          + " to hold a digest key: " + maxLength);
    }
    return key.length() <= maxLength ? key : overlongKey(key);
  }

  private static String nfkcLowerTrim(String raw) {
    if (raw.length() > MAX_RAW_LENGTH) {
      return overlongKey(raw);
    }
    // SC060 (CWE-176): invisible characters go before NFKC - U+034F blocks the canonical
    // reordering of combining marks, so removing it afterwards would leave a result that is no
    // longer NFKC-stable - and again after it, because NFKC maps U+3164 and U+FFA0 onto U+1160
    String visible = withoutDefaultIgnorables(raw);
    String folded = Normalizer.normalize(visible, Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
    String stable = withoutDefaultIgnorables(Normalizer.normalize(folded, Normalizer.Form.NFKC));
    int from = 0;
    int to = stable.length();
    while (from < to && isPadding(stable.charAt(from))) {
      from++;
    }
    while (to > from && isPadding(stable.charAt(to - 1))) {
      to--;
    }
    // SB06 (CWE-770): NFKC expands up to eighteenfold, so the result needs a bound of its own
    return boundedKey(stable.substring(from, to));
  }

  /** JS-SEC-123, SB06 (CWE-400, CWE-770): a bounded key for a name too long to keep. */
  private static String overlongKey(String raw) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(raw.getBytes(StandardCharsets.UTF_8));
      return OVERLONG_KEY_PREFIX + HexFormat.of().formatHex(digest);
    } catch (NoSuchAlgorithmException missing) {
      // every Java platform must provide SHA-256
      throw new IllegalStateException("SHA-256 is not available", missing);
    }
  }

  /** SC060: {@code text} without its invisible characters, see {@link DefaultIgnorables}. */
  private static String withoutDefaultIgnorables(String text) {
    StringBuilder visible = null;
    for (int i = 0; i < text.length();) {
      int codePoint = text.codePointAt(i);
      int width = Character.charCount(codePoint);
      if (DefaultIgnorables.isDefaultIgnorable(codePoint)) {
        if (visible == null) {
          visible = new StringBuilder(text.length()).append(text, 0, i);
        }
      } else if (visible != null) {
        visible.appendCodePoint(codePoint);
      }
      i += width;
    }
    return visible == null ? text : visible.toString();
  }

  /** What {@link String#trim()} removes plus Unicode whitespace it does not know. */
  private static boolean isPadding(char c) {
    return c <= ' ' || Character.isWhitespace(c) || Character.isSpaceChar(c);
  }
}
