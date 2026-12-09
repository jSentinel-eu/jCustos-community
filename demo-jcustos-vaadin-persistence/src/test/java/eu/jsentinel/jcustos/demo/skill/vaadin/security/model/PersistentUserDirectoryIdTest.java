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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF10 (CWE-694): the directory issues user ids and never issues one twice - not after the
 * account that held the highest id was deleted, and not after a restart. The authorisation
 * service resolves a session's roles through the id the session holds, so an id that came back
 * for a new account would hand that account's roles to a session the deletion of the old account
 * missed. Real directory, real hashing pipeline, real persistence; no mocks.
 */
@DisplayName("RF10 — PersistentUserDirectory never issues a user id twice, also across a restart")
class PersistentUserDirectoryIdTest {

  private static final String PASSWORD = "Glacier-Lantern-Orbit-42";
  private static final Set<AuthorizationRole> USER = Set.of(AuthorizationRole.USER);
  private static final Set<AuthorizationRole> ADMIN =
      Set.of(AuthorizationRole.ADMIN, AuthorizationRole.USER);

  abstract static class Cases {

    UserDirectoryPersistence persistence;
    PersistentUserDirectory directory;

    abstract UserDirectoryPersistence open();

    /** A new directory over the same storage, as after a JVM restart. */
    abstract PersistentUserDirectory restart();

    @BeforeEach
    void setUp() {
      persistence = open();
      directory = new PersistentUserDirectory(persistence, ConfiguredHashingService.INSTANCE);
    }

    @Test
    @DisplayName("the highest id, deleted before a restart, is not issued again after it")
    void deletedHighestIdSurvivesRestart() {
      create("admin", ADMIN);
      create("bob", USER);
      User carol = create("carol", USER);
      assertEquals(3L, carol.id());
      directory.deleteUser(carol.id());

      directory = restart();

      assertEquals(carol.id(), directory.highestIssuedId(), "the mark survives the restart");
      User dave = create("dave", ADMIN);
      assertEquals(4L, dave.id(), "strictly above every id ever issued, not Carol's");
      assertEquals(Optional.empty(), directory.findById(carol.id()));
    }

    @Test
    @DisplayName("without a restart: deleting the highest id does not release it")
    void deletedHighestIdIsNotReissued() {
      create("admin", ADMIN);
      User carol = create("carol", USER);
      directory.deleteUser(carol.id());

      assertTrue(create("dave", ADMIN).id() > carol.id());
    }

    @Test
    @DisplayName("a caller-chosen id that is in use or was issued before is refused, nothing is written")
    void reusedCallerChosenIdIsRefused() {
      create("admin", ADMIN);
      User carol = create("carol", USER);
      directory.deleteUser(carol.id());
      directory = restart();

      User impostor = new User(carol.id(), "Mallory", EnumSet.copyOf(ADMIN));
      assertThrows(IllegalStateException.class,
          () -> directory.addUser("mallory", PASSWORD, impostor));
      assertThrows(IllegalStateException.class,
          () -> directory.registerWithHashedPassword("mallory", "irrelevant", impostor));

      assertEquals(Optional.empty(), directory.findById(carol.id()), "nothing was written");
      assertEquals(1L, directory.all().count());
      assertEquals(1L, restart().all().count(), "nothing was stored");
    }

    @Test
    @DisplayName("a taken user name is refused and the existing account stays as it is")
    void takenUsernameIsRefused() {
      User admin = create("admin", ADMIN);

      Result<User, UserDirectoryError> again =
          directory.createUser("admin", "another-pass-5678", "Impostor", USER);

      assertEquals(Optional.of(UserDirectoryError.USERNAME_TAKEN),
          again.fold(user -> Optional.empty(), Optional::of));
      assertEquals(Optional.of(admin), directory.findById(admin.id()));
      assertEquals(Optional.of(admin),
          directory.findByCredentials(new Credentials("admin", PASSWORD)), "the password stays");
      assertEquals(admin.id(), directory.highestIssuedId(), "a refused account issues no id");
    }

    User create(String username, Set<AuthorizationRole> roles) {
      return directory.createUser(username, PASSWORD, username, roles).getOrThrow();
    }
  }

  @Nested
  @DisplayName("in-memory persistence")
  class InMemory extends Cases {

    @Override
    UserDirectoryPersistence open() {
      return new InMemoryUserDirectoryPersistence();
    }

    @Override
    PersistentUserDirectory restart() {
      return new PersistentUserDirectory(persistence, ConfiguredHashingService.INSTANCE);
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
      return new PersistentUserDirectory(persistence, ConfiguredHashingService.INSTANCE);
    }

    @AfterEach
    void shutDownStorage() {
      if (manager.isRunning()) {
        manager.shutdown();
      }
    }
  }

  @Test
  @DisplayName("a persistence that keeps no mark: the directory falls back to the highest stored id")
  void persistenceWithoutMarkFallsBackToHighestStoredId() {
    UserDirectoryPersistence legacy = new UserDirectoryPersistence() {
      private Map<String, StoredUser> state = new LinkedHashMap<>();

      @Override
      public Map<String, StoredUser> load() {
        return new LinkedHashMap<>(state);
      }

      @Override
      public void save(Map<String, StoredUser> snapshot) {
        state = new LinkedHashMap<>(snapshot);
      }

      @Override
      public void close() {
      }
    };
    PersistentUserDirectory directory =
        new PersistentUserDirectory(legacy, ConfiguredHashingService.INSTANCE);
    directory.addUser("admin", PASSWORD, new User(7L, "Admin", EnumSet.copyOf(ADMIN)));

    PersistentUserDirectory restarted =
        new PersistentUserDirectory(legacy, ConfiguredHashingService.INSTANCE);

    assertEquals(7L, restarted.highestIssuedId());
    assertEquals(List.of(8L), List.of(restarted.createUser("bob", PASSWORD, "Bob", USER)
        .getOrThrow().id()));
  }
}
