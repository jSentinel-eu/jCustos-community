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

import eu.jsentinel.jcustos.bootstrap.NewAdministrator;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.AdministratorAccountStoreImpl;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import org.eclipse.store.storage.embedded.types.EmbeddedStorage;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB77 (CWE-460, CWE-755): a change the directory cannot store is not applied. Up to 00.84.30
 * every mutator changed the in-memory copy first and saved afterwards; a failed save left the
 * change in effect - a revoked ADMIN role was gone in memory, a retry returned without saving,
 * and after a restart the role and a deleted account were back. Real
 * {@link PersistentUserDirectory} with the real hashing pipeline over a real in-memory store whose
 * writes can fail ({@link FailingUserDirectoryPersistence}) and over a real Eclipse-Store storage.
 */
@DisplayName("SB77 — a change the directory cannot store is not applied")
class PersistentUserDirectoryRollbackTest {

  private FailingUserDirectoryPersistence persistence;
  private PersistentUserDirectory directory;
  private User mallory;
  private User eve;

  @BeforeEach
  void seed() {
    persistence = new FailingUserDirectoryPersistence();
    directory = new PersistentUserDirectory(persistence, ConfiguredHashingService.INSTANCE);
    directory.createUser("root", "Root-pass-2026", "Root",
        EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
    mallory = directory.createUser("mallory", "Mallory-pass-2026", "Mallory",
        EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
    eve = directory.createUser("eve", "Eve-pass-2026", "Eve",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
  }

  static Stream<Arguments> mutations() {
    Map<String, Consumer<PersistentUserDirectoryRollbackTest>> mutations = new LinkedHashMap<>();
    mutations.put("addUser", t -> t.directory.addUser("zoe", "Zoe-pass-2026",
        new User(500L, "Zoe", EnumSet.of(AuthorizationRole.ADMIN))));
    mutations.put("createUser", t -> t.directory.createUser("zoe", "Zoe-pass-2026", "Zoe",
        EnumSet.of(AuthorizationRole.ADMIN)));
    mutations.put("registerWithHashedPassword", t -> t.directory.registerWithHashedPassword("zoe",
        ConfiguredHashingService.INSTANCE.hash("Zoe-pass-2026".toCharArray()).encodedHash(),
        new User(500L, "Zoe", EnumSet.of(AuthorizationRole.ADMIN))));
    mutations.put("deleteUser", t -> t.directory.deleteUser(t.eve.id()));
    mutations.put("assignRole", t -> t.directory.assignRole(t.eve.id(), AuthorizationRole.ADMIN));
    mutations.put("revokeRole", t -> t.directory.revokeRole(t.mallory.id(), AuthorizationRole.ADMIN));
    List<Supplier<Throwable>> failures = List.of(
        () -> new IllegalStateException("simulated write failure (disk full)"),
        () -> new AssertionError("simulated write error (missing --add-exports)"));
    List<Arguments> arguments = new ArrayList<>();
    mutations.forEach((name, mutation) -> failures.forEach(failure ->
        arguments.add(Arguments.of(name, mutation, failure.get()))));
    return arguments.stream();
  }

  @ParameterizedTest(name = "{0} with {2}")
  @MethodSource("mutations")
  @DisplayName("a failed save leaves memory and storage at the state before the call")
  void failedSaveChangesNothing(String name, Consumer<PersistentUserDirectoryRollbackTest> mutation,
                                Throwable failure) {
    State before = State.of(directory);
    persistence.failNextSave(failure);

    Throwable thrown = assertThrows(Throwable.class, () -> mutation.accept(this), name);
    assertSame(failure, thrown, "the write failure propagates unchanged");
    assertEquals(1, persistence.failedSaves());

    assertEquals(before, State.of(directory), "in memory after the failed " + name);
    assertEquals(before, State.of(new PersistentUserDirectory(persistence,
        ConfiguredHashingService.INSTANCE)), "after a restart on the same storage");
    assertTrue(directory.findByCredentials(new Credentials("eve", "Eve-pass-2026")).isPresent());
    assertTrue(directory.findByCredentials(new Credentials("zoe", "Zoe-pass-2026")).isEmpty());
  }

  @Test
  @DisplayName("a retry after a failed revocation saves it, and a restart does not bring the role back")
  void retryAfterFailedRevocationIsSaved() {
    persistence.failNextSave(new IllegalStateException("simulated write failure (disk full)"));
    assertThrows(IllegalStateException.class,
        () -> directory.revokeRole(mallory.id(), AuthorizationRole.ADMIN));
    assertTrue(directory.findById(mallory.id()).orElseThrow().roles().contains(AuthorizationRole.ADMIN),
        "the failed revocation is not in effect");

    directory.revokeRole(mallory.id(), AuthorizationRole.ADMIN);

    PersistentUserDirectory restarted =
        new PersistentUserDirectory(persistence, ConfiguredHashingService.INSTANCE);
    assertEquals(EnumSet.of(AuthorizationRole.USER), restarted.findById(mallory.id()).orElseThrow().roles());
  }

  @Test
  @DisplayName("a retry after a failed deletion deletes the account for good")
  void retryAfterFailedDeletionIsSaved() {
    persistence.failNextSave(new IllegalStateException("simulated write failure (disk full)"));
    assertThrows(IllegalStateException.class, () -> directory.deleteUser(eve.id()));
    assertTrue(directory.findById(eve.id()).isPresent(), "the retry still finds the account");

    directory.deleteUser(eve.id());

    PersistentUserDirectory restarted =
        new PersistentUserDirectory(persistence, ConfiguredHashingService.INSTANCE);
    assertTrue(restarted.findById(eve.id()).isEmpty());
    assertTrue(restarted.findByCredentials(new Credentials("eve", "Eve-pass-2026")).isEmpty());
  }

  @Test
  @DisplayName("first administrator: a failed save leaves no administrator, so the setup guard stays")
  void firstAdministratorIsNotCreatedWithoutASave() {
    FailingUserDirectoryPersistence empty = new FailingUserDirectoryPersistence();
    PersistentUserDirectory fresh = new PersistentUserDirectory(empty, ConfiguredHashingService.INSTANCE);
    AdministratorAccountStoreImpl store = new AdministratorAccountStoreImpl(fresh);
    NewAdministrator admin = new NewAdministrator("admin", "Admin", null,
        ConfiguredHashingService.INSTANCE.hash("Admin-pass-2026".toCharArray()).encodedHash());
    empty.failNextSave(new IllegalStateException("simulated write failure (disk full)"));

    assertThrows(IllegalStateException.class, () -> store.createAdministrator(admin));

    assertFalse(store.hasAnyAdministrator());
    assertEquals(0L, fresh.all().count());
    assertEquals(0L, fresh.highestIssuedId(), "the failed setup issued no id");
    assertFalse(new PersistentUserDirectory(empty, ConfiguredHashingService.INSTANCE).hasAnyAdministrator());
  }

  @Test
  @DisplayName("Eclipse-Store: a commit that fails leaves the directory and the storage's root unchanged")
  void eclipseStoreCommitFailureChangesNothing(@TempDir Path storageDirectory) {
    EmbeddedStorageManager manager = EmbeddedStorage.start(storageDirectory);
    try {
      EclipseStoreUserDirectoryPersistence store = new EclipseStoreUserDirectoryPersistence(manager);
      PersistentUserDirectory dir = new PersistentUserDirectory(store, ConfiguredHashingService.INSTANCE);
      dir.createUser("root", "Root-pass-2026", "Root",
          EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
      User admin = dir.createUser("mallory", "Mallory-pass-2026", "Mallory",
          EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
      State before = State.of(dir);
      Map<String, StoredUser> storedBefore = store.load();
      long markBefore = store.loadHighestIssuedId();

      // The storage stops underneath the persistence: the commit itself fails.
      manager.shutdown();
      assertThrows(RuntimeException.class, () -> dir.revokeRole(admin.id(), AuthorizationRole.ADMIN));
      assertThrows(RuntimeException.class, () -> dir.deleteUser(admin.id()));

      assertEquals(before, State.of(dir));
      assertEquals(storedBefore, store.load(), "load() in this process still returns the stored state");
      assertEquals(markBefore, store.loadHighestIssuedId());
    } finally {
      if (manager.isRunning()) {
        manager.shutdown();
      }
    }
  }

  /** Everything a caller can read from the directory without a password. */
  private record State(List<User> users, boolean anyAdministrator, long highestIssuedId,
                       Map<Long, Optional<User>> byId) {

    static State of(PersistentUserDirectory directory) {
      List<User> users = directory.all().sorted(Comparator.comparing(User::id)).toList();
      Map<Long, Optional<User>> byId = new LinkedHashMap<>();
      for (long id = 1; id <= 5; id++) {
        byId.put(id, directory.findById(id));
      }
      byId.put(500L, directory.findById(500L));
      return new State(users, directory.hasAnyAdministrator(), directory.highestIssuedId(), byId);
    }
  }
}
