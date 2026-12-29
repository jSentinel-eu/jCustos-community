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

import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC113 (JS-SEC-123, CWE-178): {@link InMemoryDemoUserDirectory} keys its accounts like the
 * demo's default login throttle ({@code SubjectKeyCanonicalizer.defaults()}: NFKC, lower case,
 * trimmed). Until 00.86.00 names were compared exactly, so {@code Alice} could be created next
 * to {@code alice}, shared its failure counter and reset it with every sign-in of its own. Real
 * directory, real hashing pipeline; no mocks.
 */
@DisplayName("SC113 - InMemoryDemoUserDirectory keeps one account per canonical name")
class InMemoryDemoUserDirectoryCaseVariantTest {

  private static final String PASSWORD = "Alice-pass-2026";
  private static final String FULL_WIDTH_ALICE = "ａｌｉｃｅ";

  private final InMemoryDemoUserDirectory directory =
      new InMemoryDemoUserDirectory(PasswordHashingServices.defaults(), false);

  @Test
  @DisplayName("a name whose canonical form is in use is refused")
  void caseVariantIsRefused() {
    MyUser alice = new MyUser(1L, "Alice", EnumSet.of(AuthorizationRole.USER));
    directory.addUser("alice", PASSWORD, alice, DemoUserDirectory.SYSTEM_DEMO_SEED);

    long nextId = 2L;
    for (String variant : List.of("Alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      MyUser twin = new MyUser(nextId++, "Twin", EnumSet.of(AuthorizationRole.ADMIN));
      assertThrows(IllegalStateException.class, () -> directory.addUser(variant,
          "Twin-pass-2026", twin, DemoUserDirectory.SYSTEM_DEMO_SEED), variant);
      assertThrows(IllegalStateException.class,
          () -> directory.registerWithHashedPassword(variant, "irrelevant", twin), variant);
      assertEquals(UserDirectoryError.USERNAME_TAKEN, directory.createUser(variant,
              "Twin-pass-2026-long", "Twin", EnumSet.of(AuthorizationRole.ADMIN),
              DemoUserDirectory.SYSTEM_DEMO_SEED)
          .fold(user -> null, error -> error), variant);
    }
    assertEquals(List.of(alice), directory.all().toList(), "no second account was created");
  }

  @Test
  @DisplayName("every spelling signs in to the account")
  void everySpellingSignsIn() {
    MyUser alice = new MyUser(1L, "Alice", EnumSet.of(AuthorizationRole.USER));
    directory.addUser("Alice", PASSWORD, alice, DemoUserDirectory.SYSTEM_DEMO_SEED);

    for (String variant : List.of("Alice", "alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertEquals(Optional.of(alice),
          directory.findByCredentials(new Credentials(variant, PASSWORD)), variant);
      assertTrue(directory.storedPasswordHash(variant).isPresent(), variant);
    }
    assertTrue(directory.findByCredentials(new Credentials("alice", "Wrong-pass-2026")).isEmpty());
  }
}
