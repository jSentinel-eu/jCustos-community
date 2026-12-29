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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.StoredUser;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC113 (JS-SEC-123, CWE-178): {@link PersistentUserDirectory} and the default login throttle
 * agree on which spellings of a user name are one account. Until 00.86.00 the directory
 * compared names exactly, so {@code Alice} could be created next to {@code alice}, shared its
 * failure counter and reset it with every sign-in. The snapshot keeps the registered spelling;
 * a storage that already holds two such accounts refuses the start instead of merging or
 * keeping them. Real directory over the real {@link InMemoryUserDirectoryPersistence}.
 */
@DisplayName("SC113 - one account per canonical name, across restarts")
class CaseVariantAccountPersistenceTest {

  private static final String ALICE_PASSWORD = "Alice-pass-2026";
  private static final String FULL_WIDTH_ALICE = "\uFF41\uFF4C\uFF49\uFF43\uFF45";
  private static final PasswordHashingService HASHING = PasswordHashingServices.defaults();

  /**
   * The directory reaches the shared jCustos storage; without this the JVM binds to the
   * default demo storage below {@code ./data} and later tests see events from earlier runs.
   */
  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @Test
  @DisplayName("a name whose canonical form is in use is refused and nothing is stored")
  void caseVariantIsRefused() {
    InMemoryUserDirectoryPersistence persistence = new InMemoryUserDirectoryPersistence();
    PersistentUserDirectory directory = new PersistentUserDirectory(persistence, HASHING);
    User alice = create(directory, "alice", ALICE_PASSWORD);

    for (String variant : List.of("Alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertTrue(refused(directory, variant, "Twin-pass-2026"), variant);
      assertThrows(IllegalStateException.class, () -> directory.registerWithHashedPassword(
          variant, "irrelevant", new User(4711L, "Twin", EnumSet.of(AuthorizationRole.ADMIN))),
          variant);
    }
    assertEquals(List.of("alice"), List.copyOf(persistence.load().keySet()));
    assertEquals(List.of(alice), directory.all().toList());
  }

  @Test
  @DisplayName("every spelling signs in to the account; the snapshot keeps the registered one")
  void everySpellingSignsInAndTheRegisteredSpellingStays() {
    InMemoryUserDirectoryPersistence persistence = new InMemoryUserDirectoryPersistence();
    PersistentUserDirectory directory = new PersistentUserDirectory(persistence, HASHING);
    User alice = create(directory, "Alice", ALICE_PASSWORD);

    for (String variant : List.of("Alice", "alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertEquals(Optional.of(alice), signIn(directory, variant, ALICE_PASSWORD), variant);
    }
    assertTrue(signIn(directory, "alice", "Wrong-pass-2026").isEmpty());

    create(directory, "bob", "Bob-pass-2026");
    assertEquals(List.of("Alice", "bob"), List.copyOf(persistence.load().keySet()),
        "a later save writes the registered spelling, not a canonical key");

    PersistentUserDirectory restarted = new PersistentUserDirectory(persistence, HASHING);
    assertEquals(Optional.of(alice), signIn(restarted, "alice", ALICE_PASSWORD));
    assertTrue(refused(restarted, "ALICE", "Twin-pass-2026"), "the rule survives a restart");
  }

  @Test
  @DisplayName("a storage with two accounts of the same canonical name refuses the start")
  void collidingStorageRefusesTheStart() {
    InMemoryUserDirectoryPersistence persistence = new InMemoryUserDirectoryPersistence();
    String hash = HASHING.hash(ALICE_PASSWORD.toCharArray()).encodedHash();
    Map<String, StoredUser> legacy = new LinkedHashMap<>();
    legacy.put("alice", new StoredUser(
        new User(1L, "Alice", EnumSet.of(AuthorizationRole.USER)), hash));
    legacy.put("carol", new StoredUser(
        new User(2L, "Carol", EnumSet.of(AuthorizationRole.USER)), hash));
    legacy.put("Alice", new StoredUser(
        new User(3L, "Twin", EnumSet.of(AuthorizationRole.ADMIN)), hash));
    persistence.save(legacy, 3L);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> new PersistentUserDirectory(persistence, HASHING));
    assertTrue(refused.getMessage().contains("[[1, 3]]"), refused.getMessage());
    assertTrue(refused.getMessage().contains("SC113"), refused.getMessage());
    assertFalse(refused.getMessage().toLowerCase(java.util.Locale.ROOT).contains("alice"),
        "the message names account ids, not user names: " + refused.getMessage());
    assertEquals(legacy, persistence.load(), "nothing in the storage was changed");
  }

  private static User create(PersistentUserDirectory directory, String name, String password) {
    return directory.createUser(name, password, name, EnumSet.of(AuthorizationRole.USER), null)
        .getOrThrow();
  }

  private static boolean refused(PersistentUserDirectory directory, String name, String password) {
    return directory.createUser(name, password, "Twin", EnumSet.of(AuthorizationRole.ADMIN), null)
        .isFailure();
  }

  private static Optional<User> signIn(PersistentUserDirectory directory, String name,
                                       String password) {
    return directory.findByCredentials(new Credentials(name, password));
  }
}
