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
package eu.jsentinel.jcustos.demo.app.security.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SL072 (CWE-532): {@link Credentials#toString()} never prints the password. */
@DisplayName("SL072 — Credentials.toString masks the password")
class CredentialsToStringTest {

  private static final String MARKER = "synthetic-password";

  @Test
  @DisplayName("toString shows the user name and masks the password")
  void masksPassword() {
    Credentials credentials = new Credentials("alice", MARKER);
    String text = String.valueOf(credentials);
    assertFalse(text.contains(MARKER), text);
    assertTrue(text.contains("alice"), text);
    assertEquals("Credentials[username=alice, password=***]", text);
    // the accessors and equality keep the real value
    assertEquals(MARKER, credentials.password());
    assertEquals(new Credentials("alice", MARKER), credentials);
  }
}
