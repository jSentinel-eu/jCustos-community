package eu.jsentinel.jcustos.demo.skill.rest.security.model;

import eu.jsentinel.jcustos.bootstrap.NewAdministrator;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.AdministratorAccountStoreImpl;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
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
 * change in effect - a revoked ADMIN role was gone in memory, a retry answered "done" without
 * saving, and after a restart the role and a deleted account were back. Real
 * {@link PersistentUserDirectory} over a real in-memory store whose writes can fail
 * ({@link FailingUserDirectoryPersistence}) and over a real Eclipse-Store storage.
 */
@DisplayName("SB77 — a change the directory cannot store is not applied")
class PersistentUserDirectoryRollbackTest {

  private static final PasswordHashingService HASHING = PasswordHashingServices.defaults();

  private FailingUserDirectoryPersistence persistence;
  private PersistentUserDirectory directory;
  private User root;
  private User mallory;
  private User eve;

  @BeforeEach
  void seed() {
    persistence = new FailingUserDirectoryPersistence();
    directory = new PersistentUserDirectory(persistence, HASHING);
    root = directory.createUser("root", "Root-pass-2026", "Root",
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
        HASHING.hash("Zoe-pass-2026".toCharArray()).encodedHash(),
        new User(500L, "Zoe", EnumSet.of(AuthorizationRole.ADMIN))));
    mutations.put("changePassword", t -> t.directory.changePassword(t.eve.id(), "Eve-new-pass-2026"));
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
    assertEquals(before, State.of(new PersistentUserDirectory(persistence, HASHING)),
        "after a restart on the same storage");
    assertTrue(directory.findByCredentials(new Credentials("eve", "Eve-pass-2026")).isPresent(),
        "the old password still signs in");
    assertTrue(directory.findByCredentials(new Credentials("eve", "Eve-new-pass-2026")).isEmpty());
    User next = directory.createUser("yara", "Yara-pass-2026", "Yara",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    assertEquals(eve.id() + 1, next.id(), "the id mark of the failed call was not kept either");
  }

  @Test
  @DisplayName("a retry after a failed revocation saves it, and a restart does not bring the role back")
  void retryAfterFailedRevocationIsSaved() {
    persistence.failNextSave(new IllegalStateException("simulated write failure (disk full)"));
    assertThrows(IllegalStateException.class,
        () -> directory.revokeRole(mallory.id(), AuthorizationRole.ADMIN));
    assertTrue(directory.findById(mallory.id()).orElseThrow().roles().contains(AuthorizationRole.ADMIN),
        "the failed revocation is not in effect");

    User changed = directory.revokeRole(mallory.id(), AuthorizationRole.ADMIN).getOrThrow();
    assertFalse(changed.roles().contains(AuthorizationRole.ADMIN), "the retry is not a no-op");

    PersistentUserDirectory restarted = new PersistentUserDirectory(persistence, HASHING);
    assertEquals(EnumSet.of(AuthorizationRole.USER), restarted.findById(mallory.id()).orElseThrow().roles());
  }

  @Test
  @DisplayName("a retry after a failed deletion deletes the account for good")
  void retryAfterFailedDeletionIsSaved() {
    persistence.failNextSave(new IllegalStateException("simulated write failure (disk full)"));
    assertThrows(IllegalStateException.class, () -> directory.deleteUser(eve.id()));
    assertTrue(directory.findById(eve.id()).isPresent(), "the retry finds the account, no 404");

    assertTrue(directory.deleteUser(eve.id()).isSuccess());
    PersistentUserDirectory restarted = new PersistentUserDirectory(persistence, HASHING);
    assertTrue(restarted.findById(eve.id()).isEmpty());
    assertTrue(restarted.storedPasswordHash("eve").isEmpty());
  }

  @Test
  @DisplayName("first administrator: a failed save leaves no administrator, so the setup guard stays")
  void firstAdministratorIsNotCreatedWithoutASave() {
    FailingUserDirectoryPersistence empty = new FailingUserDirectoryPersistence();
    PersistentUserDirectory fresh = new PersistentUserDirectory(empty, HASHING);
    AdministratorAccountStoreImpl store = new AdministratorAccountStoreImpl(fresh);
    NewAdministrator admin = new NewAdministrator("admin", "Admin", null,
        HASHING.hash("Admin-pass-2026".toCharArray()).encodedHash());
    empty.failNextSave(new IllegalStateException("simulated write failure (disk full)"));

    assertThrows(IllegalStateException.class, () -> store.createAdministrator(admin));

    assertFalse(store.hasAnyAdministrator());
    assertFalse(fresh.hasAnyAdministrator());
    assertEquals(0L, fresh.all().count());
    assertTrue(fresh.storedPasswordHash("admin").isEmpty());
    assertFalse(new PersistentUserDirectory(empty, HASHING).hasAnyAdministrator());
  }

  @Test
  @DisplayName("Eclipse-Store: a commit that fails leaves the directory and the storage's root unchanged")
  void eclipseStoreCommitFailureChangesNothing(@TempDir Path appStorage) {
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      EclipseStoreUserDirectoryPersistence store = new EclipseStoreUserDirectoryPersistence(pair.app());
      PersistentUserDirectory dir = new PersistentUserDirectory(store, HASHING);
      dir.createUser("root", "Root-pass-2026", "Root",
          EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
      User admin = dir.createUser("mallory", "Mallory-pass-2026", "Mallory",
          EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
      State before = State.of(dir);
      Map<String, StoredUser> storedBefore = store.load();
      long markBefore = store.loadHighestIssuedId();

      // The storage stops underneath the persistence: the commit itself fails.
      pair.app().shutdown();
      assertThrows(RuntimeException.class, () -> dir.revokeRole(admin.id(), AuthorizationRole.ADMIN));
      assertThrows(RuntimeException.class, () -> dir.deleteUser(admin.id()));

      assertEquals(before, State.of(dir));
      assertEquals(storedBefore, store.load(), "load() in this process still returns the stored state");
      assertEquals(markBefore, store.loadHighestIssuedId());
    }
  }

  @Test
  @DisplayName("Eclipse-Store: after close() every change fails and leaves the directory unchanged")
  void closedPersistenceChangesNothing(@TempDir Path appStorage) {
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      EclipseStoreUserDirectoryPersistence store = new EclipseStoreUserDirectoryPersistence(pair.app());
      PersistentUserDirectory dir = new PersistentUserDirectory(store, HASHING);
      dir.createUser("root", "Root-pass-2026", "Root",
          EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
      User admin = dir.createUser("mallory", "Mallory-pass-2026", "Mallory",
          EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
      State before = State.of(dir);
      store.close();

      assertThrows(IllegalStateException.class,
          () -> dir.revokeRole(admin.id(), AuthorizationRole.ADMIN));
      assertEquals(before, State.of(dir));
    }
  }

  /** Everything a caller can read from the directory: the users, the administrator flag, the hashes. */
  private record State(List<User> users, boolean anyAdministrator, Map<String, Optional<String>> hashes,
                       Map<Long, Optional<User>> byId) {

    static State of(PersistentUserDirectory directory) {
      List<User> users = directory.all().sorted(Comparator.comparing(User::id)).toList();
      Map<String, Optional<String>> hashes = new LinkedHashMap<>();
      for (String name : List.of("root", "mallory", "eve", "zoe", "admin")) {
        hashes.put(name, directory.storedPasswordHash(name));
      }
      Map<Long, Optional<User>> byId = new LinkedHashMap<>();
      for (long id = 1; id <= 5; id++) {
        byId.put(id, directory.findById(id));
      }
      byId.put(500L, directory.findById(500L));
      return new State(users, directory.hasAnyAdministrator(), hashes, byId);
    }
  }
}
