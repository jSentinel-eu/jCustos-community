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

import java.util.Locale;
import java.util.Optional;

/**
 * How an authenticator can be reached, as reported by the client at registration. Used as a
 * hint in {@code allowCredentials} and {@code excludeCredentials}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum KeyTransport {
  USB("usb"),
  NFC("nfc"),
  BLE("ble"),
  HYBRID("hybrid"),
  INTERNAL("internal"),
  SMART_CARD("smart-card");

  private final String webAuthnValue;

  KeyTransport(String webAuthnValue) {
    this.webAuthnValue = webAuthnValue;
  }

  /**
   * The value of the WebAuthn {@code AuthenticatorTransport} enumeration.
   *
   * @return for example {@code usb}
   */
  public String webAuthnValue() {
    return webAuthnValue;
  }

  /**
   * Maps a WebAuthn transport value; values this enum does not know are absent, not an error,
   * because clients may report transports defined after this release.
   *
   * @param value the WebAuthn value, may be {@code null}
   * @return the transport, or empty for an unknown value
   */
  public static Optional<KeyTransport> fromWebAuthnValue(String value) {
    if (value == null) {
      return Optional.empty();
    }
    String normalised = value.toLowerCase(Locale.ROOT);
    for (KeyTransport transport : values()) {
      if (transport.webAuthnValue.equals(normalised)) {
        return Optional.of(transport);
      }
    }
    return Optional.empty();
  }
}
