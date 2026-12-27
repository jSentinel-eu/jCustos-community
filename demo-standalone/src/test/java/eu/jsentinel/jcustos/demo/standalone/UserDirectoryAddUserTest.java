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
package eu.jsentinel.jcustos.demo.standalone;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL062 (CWE-694): {@link UserDirectory#addUser} creates accounts only. Up to 00.86.00 a second
 * call with an existing name replaced password and roles of the account. Real directory, real
 * hashing.
 */
@DisplayName("SL062 — demo-standalone addUser never replaces an account")
class UserDirectoryAddUserTest {

  private static final String NAME = "sl062-demo-standalone";
  private static final String PASSWORD = "Original-pass-2026";

  @BeforeAll
  static void addOriginal() {
    UserDirectory.instance().addUser(NAME, PASSWORD,
        new User(NAME, "Original", EnumSet.of(Role.MEMBER)));
  }

  @Test
  @DisplayName("a second addUser with the same name is refused; password and roles stay")
  void existingNameIsRefused() {
    UserDirectory directory = UserDirectory.instance();
    String hashBefore = directory.storedPasswordHash(NAME).orElseThrow();

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> directory.addUser(NAME, "Takeover-pass-2026",
            new User(NAME, "Takeover", EnumSet.of(Role.ADMIN, Role.LIBRARIAN, Role.MEMBER))));

    assertTrue(refused.getMessage().contains("already exists"), refused.getMessage());
    assertEquals(hashBefore, directory.storedPasswordHash(NAME).orElseThrow());
    User kept = directory.findByCredentials(new Credentials(NAME, PASSWORD.toCharArray())).orElseThrow();
    assertEquals(EnumSet.of(Role.MEMBER), kept.roles(), "the roles stay MEMBER");
    assertEquals("Original", kept.displayName());
    assertTrue(directory.findByCredentials(new Credentials(NAME, "Takeover-pass-2026".toCharArray())).isEmpty(),
        "the takeover password does not sign in");
  }

  @Test
  @DisplayName("the seed stays idempotent")
  void seedIsIdempotent() {
    UserDirectory.instance().seedInsecureDemoAccounts();
    UserDirectory.instance().seedInsecureDemoAccounts();
    assertTrue(UserDirectory.instance().storedPasswordHash("admin").isPresent());
  }
}
