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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Objects;

/**
 * Handle of one pending ceremony: 128 random bits, unpadded base64url. The adapter hands it
 * to the browser together with the options and receives it back with the response; the
 * challenge itself stays on the server. Moved from the {@code jCustos-webauthn} spike to the core
 * in S2b; the stores keep only its hash.
 *
 * @param value the encoded handle
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CeremonyId(String value) {

  private static final int RANDOM_BYTES = 16;
  private static final int MAX_LENGTH = 64;

  public CeremonyId {
    Objects.requireNonNull(value, "value must not be null");
    if (value.isBlank() || value.length() > MAX_LENGTH) {
      throw new IllegalArgumentException("a ceremony id has 1 to " + MAX_LENGTH + " characters");
    }
  }

  /**
   * A fresh random handle.
   *
   * @param random the source of randomness
   * @return the new handle
   */
  public static CeremonyId random(SecureRandom random) {
    byte[] value = new byte[RANDOM_BYTES];
    random.nextBytes(value);
    return new CeremonyId(Base64.getUrlEncoder().withoutPadding().encodeToString(value));
  }

  /**
   * Masks the handle: together with the session it finishes a ceremony, so it stays out of logs
   * (JS-SEC-127, CWE-532).
   *
   * @return a description without the handle
   */
  @Override
  public String toString() {
    return "CeremonyId[<redacted>]";
  }
}
