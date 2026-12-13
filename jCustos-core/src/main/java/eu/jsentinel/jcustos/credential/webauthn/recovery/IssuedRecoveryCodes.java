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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * A new generation of recovery codes, for the holder's eyes exactly once (Architecture 3.2, 4.4
 * of 00.86.00). The service keeps only their hashes: once the caller has shown the codes it
 * calls {@link #destroy()}, and from then on only the number of remaining codes is known.
 *
 * @param codes      the codes in their displayed form ({@code K7QF-3MXA-PZ9R-TW2H}); non-empty
 * @param generation the number of the generation; at least one
 * @param issuedAt   when the generation was issued; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record IssuedRecoveryCodes(List<SecretValue> codes, long generation, Instant issuedAt) {

  /** Validates and copies the components. */
  public IssuedRecoveryCodes {
    codes = List.copyOf(Objects.requireNonNull(codes, "codes must not be null"));
    if (codes.isEmpty()) {
      throw new IllegalArgumentException("a generation holds at least one code");
    }
    if (generation < 1) {
      throw new IllegalArgumentException("generation must be >= 1, was " + generation);
    }
    Objects.requireNonNull(issuedAt, "issuedAt must not be null");
  }

  /** Destroys every code (CWE-226); call it once the codes were shown. */
  public void destroy() {
    codes.forEach(SecretValue::destroy);
  }

  /**
   * Masks the codes (CWE-532).
   *
   * @return a description without the codes
   */
  @Override
  public String toString() {
    return "IssuedRecoveryCodes[codes=" + codes.size() + "x***, generation=" + generation
        + ", issuedAt=" + issuedAt + "]";
  }
}
