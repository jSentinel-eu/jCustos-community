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
package eu.jsentinel.jcustos.credential.password.pepper;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reads symmetric keys from a key directory under the rules of {@link FilePepperService}, for
 * key sources other than the pepper - the key that encrypts TOTP secrets, for instance (00.86.00,
 * T2, decision TOTP-3 a: "key configuration like the pepper").
 *
 * <p>One file per key id, named like the key id, holding the key in standard Base64; white space
 * and line breaks are ignored, so {@code openssl rand -base64 32 > totp-2026} produces a valid
 * file. The directory and every key file are checked exactly as for {@link FilePepperService}:
 * no symbolic link, a regular file with a single name, on POSIX owned by the process user and
 * granting nothing to group or others ({@code 0400} or {@code 0600}), a directory that only its
 * owner or the superuser can write, and the file that was checked is the file that is read
 * (CWE-59, CWE-276, CWE-367, CWE-732). Only the named key ids are opened.</p>
 *
 * <p>Neither the key material nor the content of a key file appears in a message or a log line;
 * the messages name the file, never its content.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SecretKeyFiles {

  /** Largest key file that is read: {@value} bytes. A 32-byte key takes 44 characters. */
  public static final int MAX_KEY_FILE_BYTES = FilePepperService.MAX_KEY_FILE_BYTES;

  private SecretKeyFiles() {
  }

  /**
   * Checks the shape of a key id: 1 to 64 characters from {@code [A-Za-z0-9._-]}, not starting
   * with a dot - the rule of the pepper key ids, so that a key id can name a file and cannot
   * name {@code .}, {@code ..} or a hidden file.
   *
   * @param keyId the key id; non-null
   * @return {@code keyId}
   * @throws IllegalArgumentException when the id does not have that shape; the message does not
   *                                  repeat the value, which may be key material passed in the
   *                                  wrong place
   */
  public static String requireKeyId(String keyId) {
    return PepperSourceFiles.requireKeyId(keyId, "key id");
  }

  /**
   * Reads and decodes the key files of {@code keyIds} from {@code directory}.
   *
   * @param directory the directory that holds one file per key id; non-null
   * @param keyIds    the key ids to read, each of the shape of {@link #requireKeyId}, none twice;
   *                  non-empty
   * @param code      the stable code that starts every failure message; non-blank
   * @return the decoded keys by key id, in the order of {@code keyIds}; the caller owns the arrays
   *         and zeroes them after use
   * @throws IllegalStateException    when the directory is refused, or a key file is missing,
   *                                  refused, empty or not Base64; the keys read before the
   *                                  failure are zeroed
   * @throws IllegalArgumentException when a key id has the wrong shape or is named twice
   */
  public static Map<String, byte[]> readBase64Keys(Path directory, List<String> keyIds,
                                                   String code) {
    Objects.requireNonNull(directory, "directory");
    Objects.requireNonNull(keyIds, "keyIds");
    Objects.requireNonNull(code, "code");
    if (code.isBlank()) {
      throw new IllegalArgumentException("code must not be blank");
    }
    if (keyIds.isEmpty()) {
      throw new IllegalArgumentException("at least one key id is needed");
    }
    for (int i = 0; i < keyIds.size(); i++) {
      String keyId = requireKeyId(keyIds.get(i));
      if (keyIds.subList(0, i).contains(keyId)) {
        throw new IllegalArgumentException("key id '" + keyId + "' is named twice");
      }
    }
    Map<String, byte[]> keys = new LinkedHashMap<>();
    boolean complete = false;
    try (PepperSourceFiles.KeyDirectory keyDirectory =
             PepperSourceFiles.openDirectory(directory, code)) {
      for (String keyId : keyIds) {
        byte[] content = keyDirectory.read(keyId, MAX_KEY_FILE_BYTES);
        try {
          keys.put(keyId, decode(content, directory.resolve(keyId).toString(), code));
        } finally {
          Arrays.fill(content, (byte) 0);
        }
      }
      complete = true;
      return keys;
    } finally {
      if (!complete) {
        keys.values().forEach(key -> Arrays.fill(key, (byte) 0));
        keys.clear();
      }
    }
  }

  /**
   * Reads a key-bearing file - a PKCS12 key store, say - under the rules the pepper key files
   * are read by (SC106, CWE-732, CWE-59): the entry at {@code file} must not be a symbolic link
   * and must be a regular file with a single name (a hard link is refused where the filesystem
   * reports the link count); on POSIX it must belong to the process user and grant nothing to
   * group or others ({@code 0400} or {@code 0600}); it is opened without following a link, its
   * identity and size are compared with the ones the check saw, and at most {@code maxBytes}
   * bytes are read. On a filesystem without POSIX attributes owner and permissions cannot be
   * checked; that is logged (JS-SEC-016), and the link and identity checks still apply. The
   * rules are those of {@link FilePepperService}, not a copy of them, so a later correction
   * reaches every key source.
   *
   * @param file     the file; non-null
   * @param maxBytes the largest file that is read; positive
   * @param code     the stable code that starts every failure message; non-blank
   * @return the content; the caller owns the array and zeroes it after use
   * @throws IllegalStateException    when the file is refused or cannot be read; the message
   *                                  names the file and the violated rule, never its content
   * @throws IllegalArgumentException when {@code maxBytes} is not positive or {@code code} is
   *                                  blank
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static byte[] readTrustedFile(Path file, int maxBytes, String code) {
    Objects.requireNonNull(file, "file");
    requireCode(code);
    if (maxBytes < 1) {
      throw new IllegalArgumentException("maxBytes must be positive, was " + maxBytes);
    }
    return PepperSourceFiles.readTrusted(file, maxBytes, code);
  }

  /**
   * Refuses a PKCS12 key store that carries no integrity MAC (SC106, CWE-345). The JDK checks
   * the integrity of a PKCS12 file only through its {@code macData}; a file without it loads
   * under any password, so whoever can replace the file supplies trusted certificates without
   * knowing the password. The check reads the outer DER structure
   * {@code PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo, macData MacData OPTIONAL }}
   * and requires the {@code macData}; an indefinite length, a truncated or an unreadable
   * structure is refused as well (fail closed). Run it on the bytes of
   * {@link #readTrustedFile} before {@code KeyStore.load}, and load with a non-null password -
   * {@code KeyStore.load(in, null)} skips the MAC.
   *
   * @param pfx  the content of the key store file; non-null, not retained, not changed
   * @param code the stable code that starts the failure message; non-blank
   * @throws IllegalStateException when the content is not a PKCS12 structure with an integrity
   *                               MAC; the message names the rule, never the content
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void requirePkcs12MacData(byte[] pfx, String code) {
    requireCode(code);
    Pkcs12Structure.requireMacData(pfx, code);
  }

  private static void requireCode(String code) {
    Objects.requireNonNull(code, "code");
    if (code.isBlank()) {
      throw new IllegalArgumentException("code must not be blank");
    }
  }

  /**
   * Decodes standard Base64 after dropping white space (blank, tab, carriage return, line feed).
   * Neither the content nor the decoder's message - which names the offending character - goes
   * into the exception.
   *
   * @param content the encoded key; non-null, not retained, not changed
   * @param source  what the content came from (a file, an environment variable), for the message
   * @param code    the stable code that starts the message
   * @return the decoded key; the caller owns the array and zeroes it after use
   * @throws IllegalStateException when the content is empty or not standard Base64
   */
  public static byte[] decode(byte[] content, String source, String code) {
    Objects.requireNonNull(content, "content");
    Objects.requireNonNull(source, "source");
    Objects.requireNonNull(code, "code");
    byte[] compact = new byte[content.length];
    int length = 0;
    for (byte b : content) {
      if (b != ' ' && b != '\t' && b != '\r' && b != '\n') {
        compact[length++] = b;
      }
    }
    byte[] base64 = Arrays.copyOf(compact, length);
    try {
      if (base64.length == 0) {
        throw new IllegalStateException(code + ": " + source + " is empty");
      }
      try {
        return Base64.getDecoder().decode(base64);
      } catch (IllegalArgumentException notBase64) {
        throw new IllegalStateException(code + ": " + source + " does not hold a key in standard"
            + " Base64");
      }
    } finally {
      Arrays.fill(compact, (byte) 0);
      Arrays.fill(base64, (byte) 0);
    }
  }
}
