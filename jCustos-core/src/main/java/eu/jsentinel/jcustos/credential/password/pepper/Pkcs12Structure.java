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

import java.util.Objects;

/**
 * Checks the outer DER structure of a PKCS #12 file (RFC 7292):
 * {@code PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo, macData MacData OPTIONAL }}.
 *
 * <p>The JDK checks the integrity of a PKCS12 key store only through its {@code macData}: a
 * file without it - written with {@code keystore.pkcs12.macAlgorithm=NONE} - loads under any
 * password, and one that holds only unencrypted certificates needs no password at all. Whoever
 * can replace such a file supplies trusted keys without knowing the operator's password
 * (SC106, CWE-345). This check refuses it before the store is loaded: the outer element must be
 * a {@code SEQUENCE} of definite length spanning the whole file, and after the {@code INTEGER}
 * and the {@code ContentInfo} a further {@code SEQUENCE} must follow and end exactly where the
 * outer one ends. Indefinite lengths (BER), truncated or trailing bytes are refused as well -
 * fail closed. Loading the store a second time under a deliberately wrong password is no
 * substitute: how that ends for a store with encrypted certificate bags depends on the JDK.</p>
 */
final class Pkcs12Structure {

  private static final int TAG_INTEGER = 0x02;
  private static final int TAG_SEQUENCE = 0x30;
  private static final int LENGTH_LONG_FORM = 0x80;
  private static final int MAX_LENGTH_OCTETS = 4;

  private Pkcs12Structure() {
  }

  /**
   * @param pfx  the content of the file; not retained, not changed
   * @param code the stable code that starts the message
   * @throws IllegalStateException when the file is not a PKCS #12 structure with
   *                               {@code macData}; the message names the violated rule, never
   *                               the content
   */
  static void requireMacData(byte[] pfx, String code) {
    Objects.requireNonNull(pfx, "pfx");
    Objects.requireNonNull(code, "code");
    Element outer = element(pfx, 0, pfx.length, TAG_SEQUENCE, code, "the PFX");
    if (outer.end() != pfx.length) {
      throw refused(code, "bytes follow the PFX structure");
    }
    Element version = element(pfx, outer.contentStart(), outer.end(), TAG_INTEGER, code,
        "the version");
    Element authSafe = element(pfx, version.end(), outer.end(), TAG_SEQUENCE, code,
        "the authSafe");
    if (authSafe.end() == outer.end()) {
      throw refused(code, "the PFX carries no macData, so its integrity cannot be checked;"
          + " write the key store with a MAC (the keytool default)");
    }
    Element macData = element(pfx, authSafe.end(), outer.end(), TAG_SEQUENCE, code,
        "the macData");
    if (macData.end() != outer.end()) {
      throw refused(code, "the PFX holds more than version, authSafe and macData");
    }
  }

  /** A DER element: where its content starts and where it ends (exclusive). */
  private record Element(int contentStart, int end) {
  }

  private static Element element(byte[] der, int start, int limit, int tag, String code,
                                 String what) {
    if (start >= limit) {
      throw refused(code, what + " is missing");
    }
    if ((der[start] & 0xFF) != tag) {
      throw refused(code, what + " is not of the expected type");
    }
    int position = start + 1;
    if (position >= limit) {
      throw refused(code, what + " is truncated");
    }
    int first = der[position++] & 0xFF;
    long length;
    if (first < LENGTH_LONG_FORM) {
      length = first;
    } else {
      int octets = first - LENGTH_LONG_FORM;
      if (octets == 0) {
        throw refused(code, what + " has an indefinite length (BER), which DER does not allow");
      }
      if (octets > MAX_LENGTH_OCTETS || position + octets > limit) {
        throw refused(code, what + " has an unreadable length");
      }
      length = 0;
      for (int i = 0; i < octets; i++) {
        length = (length << 8) | (der[position++] & 0xFF);
      }
    }
    if (length > limit - position) {
      throw refused(code, what + " is truncated");
    }
    return new Element(position, position + (int) length);
  }

  private static IllegalStateException refused(String code, String rule) {
    return new IllegalStateException(code + ": not a PKCS12 key store with an integrity MAC ("
        + rule + ")");
  }
}
