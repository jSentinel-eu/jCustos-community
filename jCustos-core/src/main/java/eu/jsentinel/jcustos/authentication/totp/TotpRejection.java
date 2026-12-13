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
package eu.jsentinel.jcustos.authentication.totp;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why {@link TotpVerifier} refused a presented code.
 *
 * <p>Every variant must reach the client as one and the same generic failure (CWE-203); the
 * distinction is for the audit trail and for the failure limit, where a replay counts as a failed
 * attempt and is audited on its own.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface TotpRejection
    permits TotpRejection.Malformed, TotpRejection.Mismatch, TotpRejection.Replay {

  /** Common prefix of the codes. */
  String CODE_PREFIX = "totp/";

  /** @return stable diagnostic code */
  String code();

  /** The presented value is not a string of exactly the configured number of ASCII digits. */
  record Malformed() implements TotpRejection {
    @Override
    public String code() {
      return CODE_PREFIX + "malformed";
    }
  }

  /** The code matches no step of the window: wrong, from another secret, or too old or new. */
  record Mismatch() implements TotpRejection {
    @Override
    public String code() {
      return CODE_PREFIX + "mismatch";
    }
  }

  /**
   * The code is right, but its step is not greater than the last accepted step: the same code
   * a second time, or an older code after a newer one (replay signal).
   *
   * @param step the step the code belongs to
   */
  record Replay(long step) implements TotpRejection {
    @Override
    public String code() {
      return CODE_PREFIX + "replay";
    }
  }
}
