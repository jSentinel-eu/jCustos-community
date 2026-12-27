package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.bootstrap.NewAdministrator;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.AdministratorAccountStoreImpl;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.standalone.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.EnumSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL061 / SL062: {@link PersistentUserDirectory#addUser} applies the directory's password policy
 * and creates accounts only; the id high-water mark is stored with the accounts and survives a
 * restart. Up to 00.86.00 the directory took any password and replaced an existing account, and
 * the first administrator's id came from a counter that started at 1000 in every process. Real
 * directory over a real in-memory store and over a real Eclipse-Store storage.
 */
@DisplayName("SL061 / SL062 — accounts are created under the policy and never replaced")
class PersistentAccountContractTest {

  private static final PasswordHashingService HASHING = PasswordHashingServices.defaults();
  private static final String STRONG = "Correct-horse-2026";

  /** No HaveIBeenPwned calls from tests; the local block list stays active. */
  @BeforeAll
  static void offlinePreflight() {
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
  }

  @AfterAll
  static void restorePreflight() {
    PasswordPreflight.useOnlineChecker(null);
  }

  @Test
  @DisplayName("SL061: a short password is refused with the policy's reason; nothing is stored")
  void shortPasswordIsRefused() {
    InMemoryUserDirectoryPersistence persistence = new InMemoryUserDirectoryPersistence();
    PersistentUserDirectory directory = new PersistentUserDirectory(persistence, HASHING);
    char[] password = "short".toCharArray();

    Result<User, PasswordRejected> result = directory.addUser("short", password,
        new User(10L, "Short", EnumSet.of(AuthorizationRole.ADMIN)));

    assertTrue(result.isFailure());
    assertEquals("", new String(password).replace("\0", ""), "the password is overwritten");
    assertTrue(persistence.load().isEmpty(), "nothing was saved");
    assertEquals(0L, directory.highestIssuedId());
    assertFalse(directory.hasAnyAdministrator());
  }

  @Test
  @DisplayName("SL061: the default policy is the account policy the first administrator uses as well")
  void defaultPolicyIsTheAccountPolicy() {
    PersistentUserDirectory directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH, directory.passwordPolicy().minLength().orElseThrow());
    assertTrue(directory.addUser("strong", STRONG,
        new User(11L, "Strong", EnumSet.of(AuthorizationRole.USER))).isSuccess());
    assertTrue(directory.storedPasswordHash("strong").orElseThrow().startsWith("$pwh$"));
    assertTrue(directory.findByCredentials(new Credentials("strong", STRONG.toCharArray())).isPresent());
  }

  @Test
  @DisplayName("SL061: addUser runs the PasswordPreflight - a listed password is refused with its generic reason")
  void preflightAppliesToAddUser() {
    PersistentUserDirectory directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    Result<User, PasswordRejected> refused = directory.addUser("listed", "administrator",
        new User(12L, "Listed", EnumSet.of(AuthorizationRole.USER)));
    assertTrue(refused.isFailure(), "'administrator' is on the local block list");
    assertEquals(PasswordPreflight.REJECTION_REASON, refused.fold(user -> "", PasswordRejected::reason));
    assertTrue(directory.storedPasswordHash("listed").isEmpty());
    assertTrue(directory.addUser("unlisted", STRONG,
        new User(13L, "Unlisted", EnumSet.of(AuthorizationRole.USER))).isSuccess());
    assertTrue(directory.storedPasswordHash("unlisted").orElseThrow().startsWith("$pwh$"));
  }

  @Test
  @DisplayName("SL062: an existing name or a used id is refused; the stored account stays as it was")
  void existingAccountIsNotReplaced() {
    InMemoryUserDirectoryPersistence persistence = new InMemoryUserDirectoryPersistence();
    PersistentUserDirectory directory = new PersistentUserDirectory(persistence, HASHING);
    User original = new User(20L, "Original", EnumSet.of(AuthorizationRole.USER));
    directory.addUser("original", STRONG, original);
    String hashBefore = directory.storedPasswordHash("original").orElseThrow();

    assertThrows(IllegalStateException.class, () -> directory.addUser("original", "Attacker-pass-2026",
        new User(21L, "Takeover", EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER))));
    assertThrows(IllegalStateException.class, () -> directory.addUser("other", STRONG,
        new User(20L, "Same id", EnumSet.of(AuthorizationRole.ADMIN))));
    assertThrows(IllegalStateException.class, () -> directory.registerWithHashedPassword("original",
        hashBefore, new User(22L, "Again", EnumSet.of(AuthorizationRole.ADMIN))));

    assertEquals(hashBefore, directory.storedPasswordHash("original").orElseThrow());
    assertEquals(original, directory.findById(20L).orElseThrow());
    assertFalse(directory.hasAnyAdministrator());
    PersistentUserDirectory restarted = new PersistentUserDirectory(persistence, HASHING);
    assertEquals(original, restarted.findById(20L).orElseThrow(), "the storage holds the original");
    assertEquals(1L, restarted.all().count());
  }

  @Test
  @DisplayName("SL062: Eclipse-Store keeps the id mark, so a deleted account's id is not issued again")
  void markSurvivesARestart(@TempDir Path appStorage) {
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      PersistentUserDirectory directory = new PersistentUserDirectory(
          new EclipseStoreUserDirectoryPersistence(pair.app()), HASHING);
      directory.addUser("first", STRONG, new User(30L, "First", EnumSet.of(AuthorizationRole.USER)));
      directory.addUser("highest", STRONG, new User(40L, "Highest", EnumSet.of(AuthorizationRole.ADMIN)));
      directory.deleteUser(40L);
      assertEquals(40L, directory.highestIssuedId());
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      PersistentUserDirectory restarted = new PersistentUserDirectory(
          new EclipseStoreUserDirectoryPersistence(pair.app()), HASHING);
      assertEquals(40L, restarted.highestIssuedId(), "the mark came back from the storage");
      assertThrows(IllegalStateException.class, () -> restarted.addUser("reborn", STRONG,
          new User(40L, "Reborn", EnumSet.of(AuthorizationRole.ADMIN))));
      assertTrue(restarted.findById(40L).isEmpty());
    }
  }

  @Test
  @DisplayName("SL062: a failed save does not move the mark")
  void failedSaveKeepsTheMark() {
    FailingUserDirectoryPersistence persistence = new FailingUserDirectoryPersistence();
    PersistentUserDirectory directory = new PersistentUserDirectory(persistence, HASHING);
    directory.addUser("first", STRONG, new User(50L, "First", EnumSet.of(AuthorizationRole.USER)));
    persistence.failNextSave(new IllegalStateException("simulated write failure (disk full)"));
    assertThrows(IllegalStateException.class, () -> directory.addUser("second", STRONG,
        new User(60L, "Second", EnumSet.of(AuthorizationRole.USER))));
    assertEquals(50L, directory.highestIssuedId());
    assertEquals(50L, new PersistentUserDirectory(persistence, HASHING).highestIssuedId());
    assertTrue(directory.addUser("second", STRONG,
        new User(60L, "Second", EnumSet.of(AuthorizationRole.USER))).isSuccess(), "the retry works");
  }

  @Test
  @DisplayName("SL062: the first administrator's id lies above every id ever issued")
  void firstAdministratorIdIsAboveTheMark() {
    PersistentUserDirectory directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(), HASHING);
    directory.addUser("early", STRONG, new User(1500L, "Early", EnumSet.of(AuthorizationRole.USER)));
    directory.deleteUser(1500L);
    AdministratorAccountStoreImpl store = new AdministratorAccountStoreImpl(directory);

    store.createAdministrator(new NewAdministrator("root", "Root", null,
        HASHING.hash("Root-admin-pass-2026".toCharArray()).encodedHash()));

    User root = directory.all().findFirst().orElseThrow();
    assertEquals(1501L, root.id());
    assertTrue(store.hasAnyAdministrator());

    PersistentUserDirectory fresh = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(), HASHING);
    new AdministratorAccountStoreImpl(fresh).createAdministrator(new NewAdministrator("root", "Root", null,
        HASHING.hash("Root-admin-pass-2026".toCharArray()).encodedHash()));
    assertEquals(1000L, fresh.all().findFirst().orElseThrow().id(), "an empty directory starts at 1000");
  }
}
