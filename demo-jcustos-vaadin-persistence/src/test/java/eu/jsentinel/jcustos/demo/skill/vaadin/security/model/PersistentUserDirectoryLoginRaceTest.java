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
package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.demo.skill.vaadin.InterleavingHashingService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import org.eclipse.store.storage.embedded.types.EmbeddedStorage;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * SB40 (CWE-367, CWE-362): a login verifies the password against the entry it read before the
 * key derivation, but returns and rehashes the account as the directory holds it after the
 * derivation. An administrator deletes the account or revokes a role while the derivation runs
 * ({@link InterleavingHashingService}, real hashing pipeline). Before the fix the login returned
 * the copy read before the derivation and, for an outdated hash, wrote that copy back: the
 * deleted account and the revoked role came back in memory and in the persisted snapshot.
 *
 * <p>Each case runs against the in-memory persistence and against Eclipse Store in a temporary
 * directory, including a restart from that directory.
 */
@DisplayName("SB40 — PersistentUserDirectory: a concurrent deletion or revocation wins over the running login")
class PersistentUserDirectoryLoginRaceTest {

  private static final long MALLORY_ID = 7L;
  private static final String MALLORY = "mallory";
  private static final String PASSWORD = "mallory-pass-1234";
  private static final User MALLORY_ADMIN = new User(MALLORY_ID, "Mallory",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final Set<AuthorizationRole> USER_ONLY = Set.of(AuthorizationRole.USER);
  /**
   * A second administrator: the directory refuses to delete its last administrator or to revoke
   * that role from it (SB38-B), so Mallory must not be the only one.
   */
  private static final User ROOT_ADMIN = new User(1L, "Root",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));

  /** PBKDF2 at the minimum iterations under policy version 1: what an older release stored. */
  private static final PasswordHashingService LEGACY =
      PasswordHashingServices.defaults(pbkdf2Policy(1, Pbkdf2Defaults.MIN_ITERATIONS));
  /** The policy the directory runs with now: version 2, the default iterations. */
  private static final PasswordHashingService CURRENT =
      PasswordHashingServices.defaults(pbkdf2Policy(2, Pbkdf2Defaults.DEFAULT_ITERATIONS));

  /** A PBKDF2 policy with the given version and iteration count. */
  private static PasswordHashPolicy pbkdf2Policy(int version, int iterations) {
    Map<String, String> defaults = new LinkedHashMap<>(Pbkdf2Defaults.defaultParameters());
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(version)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.minimumParameters())
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters())
        .build();
  }

  abstract class Cases {

    InterleavingHashingService hashing;
    UserDirectoryPersistence persistence;
    PersistentUserDirectory directory;

    /** Opens the storage of this case. */
    abstract UserDirectoryPersistence open();

    /** A directory over the same storage, as the next start of the application finds it. */
    abstract PersistentUserDirectory restart();

    @BeforeEach
    void setUp() {
      hashing = new InterleavingHashingService(CURRENT);
      persistence = open();
      directory = new PersistentUserDirectory(persistence, hashing);
      directory.registerWithHashedPassword("root",
          CURRENT.hash("root-pass-1234".toCharArray()).encodedHash(), ROOT_ADMIN);
    }

    @AfterEach
    void closeStorage() {
      persistence.close();
    }

    @Test
    @DisplayName("without interference: one derivation, the user, and the outdated hash upgraded")
    void baseline() {
      String legacy = registerWithOutdatedHash();

      Optional<User> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

      assertEquals(Optional.of(MALLORY_ADMIN), login);
      assertEquals(1, hashing.verifications(), "one key derivation per findByCredentials");
      assertUpgraded(legacy, persistence.load().get(MALLORY).passwordHash());
    }

    @Test
    @DisplayName("deleted during the derivation, outdated hash: the login fails and the account stays deleted")
    void deleteDuringTheDerivation() {
      registerWithOutdatedHash();
      hashing.duringNextVerification(() -> directory.deleteUser(MALLORY_ID));

      Optional<User> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

      assertEquals(Optional.empty(), login, "a deleted account must not log in");
      assertEquals(List.of(ROOT_ADMIN), directory.all().toList(), "the account must not come back");
      assertEquals(Optional.empty(), directory.findById(MALLORY_ID));
      assertFalse(persistence.load().containsKey(MALLORY),
          "the persisted snapshot must not get the account back");
      PersistentUserDirectory restarted = restart();
      assertEquals(List.of(ROOT_ADMIN), restarted.all().toList(),
          "nor the next start of the application");
      assertEquals(Optional.empty(), restarted.findById(MALLORY_ID));
    }

    @Test
    @DisplayName("ADMIN revoked during the derivation, outdated hash: the login gets USER only, the hash is upgraded on the current record")
    void revokeDuringTheDerivationWithOutdatedHash() {
      String legacy = registerWithOutdatedHash();
      hashing.duringNextVerification(
          () -> directory.revokeRole(MALLORY_ID, AuthorizationRole.ADMIN));

      Optional<User> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

      assertEquals(Optional.of(USER_ONLY), login.map(User::roles).map(Set::copyOf),
          "the login must get the roles the directory holds after the revocation");
      assertEquals(List.of(USER_ONLY), directory.all().filter(u -> u.id() == MALLORY_ID)
              .map(u -> Set.copyOf(u.roles())).toList(),
          "the user-name index must keep the revocation");
      assertEquals(Optional.of(USER_ONLY),
          directory.findById(MALLORY_ID).map(u -> Set.copyOf(u.roles())));
      assertEquals(List.of(ROOT_ADMIN), directory.all()
              .filter(u -> u.roles().contains(AuthorizationRole.ADMIN)).toList(),
          "only the second administrator is left");
      StoredUser persisted = persistence.load().get(MALLORY);
      assertEquals(USER_ONLY, Set.copyOf(persisted.user().roles()),
          "the persisted snapshot must keep the revocation");
      assertUpgraded(legacy, persisted.passwordHash());
      assertEquals(Optional.of(USER_ONLY),
          restart().findById(MALLORY_ID).map(u -> Set.copyOf(u.roles())),
          "the next start finds the revoked state as well");
    }

    @Test
    @DisplayName("ADMIN revoked during the derivation, current hash: the login gets USER only and writes nothing")
    void revokeDuringTheDerivationWithCurrentHash() {
      directory.addUser(MALLORY, PASSWORD, MALLORY_ADMIN);
      String hashBefore = persistence.load().get(MALLORY).passwordHash();
      int hashesBefore = hashing.hashes();
      hashing.duringNextVerification(
          () -> directory.revokeRole(MALLORY_ID, AuthorizationRole.ADMIN));

      Optional<User> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

      assertEquals(Optional.of(USER_ONLY), login.map(User::roles).map(Set::copyOf));
      StoredUser persisted = persistence.load().get(MALLORY);
      assertEquals(USER_ONLY, Set.copyOf(persisted.user().roles()));
      assertEquals(hashBefore, persisted.passwordHash(), "no rehash, nothing written by the login");
      assertEquals(hashesBefore, hashing.hashes(), "no new hash computed");
    }

    @Test
    @DisplayName("deleted and created again under the same name during the derivation: the login fails, the new account stays as it is")
    void recreatedDuringTheDerivation() {
      registerWithOutdatedHash();
      User successor = new User(8L, "Mallory II", EnumSet.of(AuthorizationRole.USER));
      hashing.duringNextVerification(() -> {
        directory.deleteUser(MALLORY_ID);
        directory.addUser(MALLORY, "another-pass-5678", successor);
      });

      Optional<User> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

      assertEquals(Optional.empty(), login,
          "the password was checked against the old account, not against its successor");
      assertEquals(Optional.empty(), directory.findById(MALLORY_ID));
      assertEquals(Optional.of(successor), directory.findById(8L));
      assertEquals(successor, persistence.load().get(MALLORY).user());
      assertEquals(Optional.of(successor),
          directory.findByCredentials(new Credentials(MALLORY, "another-pass-5678")),
          "the successor's password is untouched");
      assertEquals(Optional.empty(),
          directory.findByCredentials(new Credentials(MALLORY, PASSWORD)));
    }

    /** Mallory, an administrator, with a hash the current policy calls outdated. */
    private String registerWithOutdatedHash() {
      String legacy = LEGACY.hash(PASSWORD.toCharArray()).encodedHash();
      assertInstanceOf(RehashDecision.Required.class, CURRENT.needsRehash(legacy),
          "precondition: the stored hash is outdated");
      directory.registerWithHashedPassword(MALLORY, legacy, MALLORY_ADMIN);
      return legacy;
    }

    private void assertUpgraded(String legacy, String stored) {
      assertNotEquals(legacy, stored, "the outdated hash must have been replaced");
      assertFalse(CURRENT.needsRehash(stored) instanceof RehashDecision.Required,
          "the new hash follows the current policy: " + stored);
    }
  }

  @Nested
  @DisplayName("in-memory persistence")
  class InMemory extends Cases {

    private final InMemoryUserDirectoryPersistence store = new InMemoryUserDirectoryPersistence();

    @Override
    UserDirectoryPersistence open() {
      return store;
    }

    @Override
    PersistentUserDirectory restart() {
      return new PersistentUserDirectory(store, CURRENT);
    }
  }

  @Nested
  @DisplayName("Eclipse Store in a temporary directory")
  class EclipseStore extends Cases {

    @TempDir
    Path storageDirectory;

    private EmbeddedStorageManager manager;

    @Override
    UserDirectoryPersistence open() {
      manager = EmbeddedStorage.start(storageDirectory);
      return new EclipseStoreUserDirectoryPersistence(manager);
    }

    @Override
    PersistentUserDirectory restart() {
      persistence.close();
      manager.shutdown();
      persistence = open();
      return new PersistentUserDirectory(persistence, CURRENT);
    }

    @AfterEach
    void shutDownStorage() {
      if (manager.isRunning()) {
        manager.shutdown();
      }
    }
  }
}
