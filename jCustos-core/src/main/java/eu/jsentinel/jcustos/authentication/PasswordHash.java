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
package eu.jsentinel.jcustos.authentication;

import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Typed representation of a stored password hash.
 * <p>
 * Used by the {@link PasswordHasher#hashTo(char[])} /
 * {@link PasswordHasher#verify(char[], PasswordHash)} /
 * {@link PasswordHasher#needsRehash(PasswordHash)} API. The hasher
 * implementation owns the wire format used by the legacy
 * {@link PasswordHasher#hash(char[])} / {@link PasswordHasher#verify(char[], String)}
 * methods — see {@link Pbkdf2PasswordHasher#parse(String)} and
 * {@link Pbkdf2PasswordHasher#serialize(PasswordHash)} for the round-trip.
 * <p>
 * {@link #toString()} never prints the hash or the salt (SL013, CWE-532, CWE-916): it
 * shows the algorithm and the parameters on an allow-list of values that are not secret
 * (today the iteration count, {@link Pbkdf2PasswordHasher#PARAM_ITERATIONS}), and every
 * other parameter by its name with {@code <redacted>}. A parameter a future hasher adds - a pepper id, key
 * material - is therefore masked until it is allowed explicitly. Until 00.87.00 the
 * generated {@code toString()} printed {@code encoded} and the salt, so a log line or an
 * exception message that contained the object held all an offline guess at the password
 * needs. Read the values through {@link #encoded()} and {@link #parameters()}.
 *
 * @param algorithm  algorithm identifier (e.g. {@code pbkdf2})
 * @param encoded    base64-encoded hash bytes (without padding)
 * @param parameters algorithm-specific parameters required to re-derive
 *                   the hash from a candidate password (e.g. iteration
 *                   count, salt). The {@code Map} is defensively copied
 *                   so {@link PasswordHash} is fully immutable.
 */
public record PasswordHash(
    String algorithm,
    String encoded,
    Map<String, String> parameters
) {

  /** What {@link #toString()} prints in place of the hash and of every masked parameter. */
  private static final String REDACTED = "<redacted>";

  /**
   * The one parameter whose value {@link #toString()} prints (SL013): an allow-list, so that a
   * parameter not named here is masked. A plain constant, not a collection, so that it holds no
   * process-wide state.
   */
  private static final String PUBLIC_PARAMETER = Pbkdf2PasswordHasher.PARAM_ITERATIONS;

  public PasswordHash {
    Objects.requireNonNull(algorithm, "algorithm must not be null");
    if (algorithm.isBlank()) {
      throw new IllegalArgumentException("algorithm must not be blank");
    }
    Objects.requireNonNull(encoded, "encoded must not be null");
    if (encoded.isBlank()) {
      throw new IllegalArgumentException("encoded must not be blank");
    }
    parameters = Map.copyOf(Objects.requireNonNull(parameters, "parameters must not be null"));
  }

  /**
   * Convenience reader for a numeric parameter — returns the parsed
   * value or {@code defaultValue} if the key is missing or unparseable.
   *
   * @param key          parameter name
   * @param defaultValue fallback when missing/invalid
   * @return parsed integer
   */
  public int intParameter(String key, int defaultValue) {
    String value = parameters.get(key);
    if (value == null) {
      return defaultValue;
    }
    try {
      return Integer.parseInt(value);
    } catch (NumberFormatException e) {
      return defaultValue;
    }
  }

  /**
   * The algorithm, the allowed parameters with their values and every other parameter with
   * {@code <redacted>} - never the hash or the salt (SL013, CWE-532). The parameters are listed
   * in the order of their names.
   *
   * @return for example {@code PasswordHash[algorithm=pbkdf2, encoded=<redacted>,
   *         parameters={iterations=600000, salt=<redacted>}]}
   */
  @Override
  public String toString() {
    Map<String, String> shown = new TreeMap<>();
    parameters.forEach((name, value) ->
        shown.put(name, PUBLIC_PARAMETER.equals(name) ? value : REDACTED));
    return "PasswordHash[algorithm=" + algorithm + ", encoded=" + REDACTED
        + ", parameters=" + shown + "]";
  }
}
