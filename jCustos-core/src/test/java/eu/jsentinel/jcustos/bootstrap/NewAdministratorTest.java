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
package eu.jsentinel.jcustos.bootstrap;

import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC054 (CWE-532, CWE-312): {@link NewAdministrator#toString()} prints neither the password hash
 * - the full {@code $pwh$} envelope with salt and derived key, as the bootstrap passes it on - nor
 * the e-mail address. Before the fix the generated {@code toString()} printed both. The hash is
 * built by the real hashing pipeline; no mocks.
 */
@DisplayName("SC054 - NewAdministrator.toString masks the hash and the e-mail address")
class NewAdministratorTest {

  private static final Pattern SALT = Pattern.compile("[$,]s=([^$,]+)");

  /** The salt of a {@code $pwh$} envelope. */
  static String saltOf(String envelope) {
    Matcher matcher = SALT.matcher(envelope);
    assertTrue(matcher.find(), "the envelope carries a salt: no match");
    return matcher.group(1);
  }

  /** The derived key of a {@code $pwh$} envelope. */
  static String derivedKeyOf(String envelope) {
    int at = envelope.lastIndexOf("$h=");
    assertTrue(at > 0, "the envelope carries a derived key");
    return envelope.substring(at + 3);
  }

  static void assertMasked(String text, String hash, String email) {
    assertFalse(text.contains(hash), "the hash is printed: " + text);
    assertFalse(text.contains(derivedKeyOf(hash)), "the derived key is printed: " + text);
    assertFalse(text.contains(saltOf(hash)), "the salt is printed: " + text);
    if (email != null) {
      assertFalse(text.contains(email), "the e-mail address is printed: " + text);
    }
  }

  @Test
  @DisplayName("toString, String.valueOf and an exception message carry neither hash nor address")
  void masksHashAndAddress() {
    String hash = PasswordHashingServices.defaults().hash("Synthetic-Admin-1".toCharArray())
        .encodedHash();
    NewAdministrator admin =
        new NewAdministrator("admin", "Admin", "admin@example.invalid", hash);

    for (String text : new String[] {admin.toString(), String.valueOf(admin),
        new IllegalStateException("cannot persist " + admin).getMessage()}) {
      assertMasked(text, hash, "admin@example.invalid");
      assertTrue(text.contains("username=admin"), text);
      assertTrue(text.contains("displayName=Admin"), text);
      assertTrue(text.contains("email=<present>"), text);
      assertTrue(text.contains("passwordHash=<redacted>"), text);
    }
    assertEquals(hash, admin.passwordHash(), "the accessor still returns the hash");
    assertEquals("admin@example.invalid", admin.email());
  }

  @Test
  @DisplayName("a missing e-mail address is printed as <absent>")
  void absentAddress() {
    String hash = PasswordHashingServices.defaults().hash("Synthetic-Admin-2".toCharArray())
        .encodedHash();
    String text = new NewAdministrator("root", null, null, hash).toString();
    assertEquals("NewAdministrator[username=root, displayName=null, email=<absent>, "
        + "passwordHash=<redacted>]", text);
  }
}
