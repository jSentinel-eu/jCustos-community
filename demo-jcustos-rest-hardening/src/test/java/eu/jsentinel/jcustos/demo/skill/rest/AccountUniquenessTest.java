package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.EclipseStoreUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.StoredUser;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.svenruppert.dependencies.core.net.HttpStatus.CONFLICT;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.NOT_FOUND;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNPROCESSABLE_CONTENT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB38: creating a user never replaces an account. Up to 00.84.20 a second
 * {@code POST /api/users} with a name in use replaced the account in the list
 * while the old record kept resolving its open tokens, and with the only
 * administrator's name it removed the last administrator, and the bootstrap
 * guard answered 503 on every route. End to end over the real JDK
 * {@code HttpServer} on loopback with the real {@link PersistentUserDirectory};
 * the directory rules are also checked against the directory itself, with a
 * real Eclipse-Store storage in a temporary directory for the restart cases.
 */
@DisplayName("SB38 — an account is never replaced, ids are never reused")
class AccountUniquenessTest {

  private static final String ADMIN = "root-admin";
  private static final String ADMIN_PASSWORD = "Root-admin-pass-2026";
  private static final Pattern WHOAMI_ID = Pattern.compile("\"id\":\"(\\d+)\"");

  @TempDir
  static Path serverStorage;

  private static RestServer server;
  private static DemoHttp http;
  private static PersistentUserDirectory directory;
  private static JCustosStoragePair storage;
  private static long adminId;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    // No HaveIBeenPwned calls from tests; the local blocklist stays active.
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    storage = JCustosStorageFactory.openAt(serverStorage);
    JCustosStorageProvider.setPair(storage);
    directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    UserDirectoryProvider.setDirectory(directory);
    AtomicReference<String> bootstrapToken = new AtomicReference<>();
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (token, configuration) -> bootstrapToken.set(token.value())));
    server = RestServer.start(0);
    http = new DemoHttp(server.port());
    DemoHttp.Response setup = http.post("/api/setup", "{\"token\":\"" + bootstrapToken.get()
        + "\",\"username\":\"" + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\"}", null);
    assertEquals(CREATED.code(), setup.status(), setup.body());
    adminId = idOf(http.get("/api/whoami", http.login(ADMIN, ADMIN_PASSWORD)).body());
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    PasswordPreflight.useOnlineChecker(null);
    storage.close();
  }

  @Test
  @DisplayName("a second POST /api/users with a name in use answers 409 and keeps the account")
  void duplicateNameIsRefused() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long eve = http.createUser(admin, "eve-dup", "Eve-pass-2026", "USER");
    String eveToken = http.login("eve-dup", "Eve-pass-2026");

    DemoHttp.Response again = http.post("/api/users",
        "{\"username\":\"eve-dup\",\"password\":\"Eve-new-pass-2026\",\"role\":\"ADMIN\"}", admin);
    assertEquals(CONFLICT.code(), again.status(), again.body());
    assertEquals("{\"error\":\"user already exists\"}", again.body());

    assertEquals(OK.code(),
        loginStatus("eve-dup", "Eve-pass-2026"), "the old password still signs in");
    assertEquals(UNAUTHORIZED.code(),
        loginStatus("eve-dup", "Eve-new-pass-2026"), "the new password was not stored");
    DemoHttp.Response whoami = http.get("/api/whoami", eveToken);
    assertEquals(OK.code(), whoami.status());
    assertEquals(eve, idOf(whoami.body()), "the open token still names the original account");
    String users = http.get("/api/users", admin).body();
    assertEquals(1, occurrences(users, "\"name\":\"eve-dup\""), users);
    assertTrue(users.contains("{\"id\":" + eve + ",\"name\":\"eve-dup\",\"roles\":[\"USER\"]}"), users);
  }

  @Test
  @DisplayName("POST /api/users with the only administrator's name answers 409; no 503 lock-out follows")
  void lastAdministratorCannotBeReplaced() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    DemoHttp.Response replace = http.post("/api/users",
        "{\"username\":\"" + ADMIN + "\",\"password\":\"Other-pass-2026\",\"role\":\"USER\"}", admin);
    assertEquals(CONFLICT.code(), replace.status(), replace.body());

    assertTrue(directory.hasAnyAdministrator());
    assertEquals(OK.code(), http.get("/api/whoami", admin).status(), "no bootstrap guard 503");
    String users = http.get("/api/users", admin).body();
    assertTrue(users.contains("{\"id\":" + adminId + ",\"name\":\"" + ADMIN
        + "\",\"roles\":[\"ADMIN\",\"USER\"]}"), users);
  }

  @Test
  @DisplayName("PUT /api/users/{id}/password passes the preflight, keeps the id and ends the open sessions")
  void passwordChangeKeepsTheIdAndRevokesTokens() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long bob = http.createUser(admin, "bob-reset", "Bob-pass-2026", "USER");
    String bobToken = http.login("bob-reset", "Bob-pass-2026");
    assertEquals(UNPROCESSABLE_CONTENT.code(),
        http.send("PUT", "/api/users/" + bob + "/password", admin,
        "{\"password\":\"password123\"}").status(), "a known-bad password is refused");
    assertEquals(OK.code(),
        http.get("/api/whoami", bobToken).status(), "a refused change ends nothing");

    DemoHttp.Response change = http.send("PUT", "/api/users/" + bob + "/password",
        admin, "{\"password\":\"Bob-new-pass-2026\"}");
    assertEquals(OK.code(), change.status(), change.body());

    // Version bump and token revocation: the token no longer resolves at all.
    assertEquals(UNAUTHORIZED.code(),
        http.get("/api/whoami", bobToken).status(), "the old token is revoked");
    assertTrue(TokenStore.INSTANCE.resolve(bobToken).isEmpty());
    assertEquals(UNAUTHORIZED.code(), loginStatus("bob-reset", "Bob-pass-2026"));
    String fresh = http.login("bob-reset", "Bob-new-pass-2026");
    assertEquals(bob, idOf(http.get("/api/whoami", fresh).body()), "the id is kept");
    assertEquals(NOT_FOUND.code(), http.send("PUT", "/api/users/999999/password", admin,
        "{\"password\":\"Bob-new-pass-2026\"}").status());
  }

  @Test
  @DisplayName("the directory refuses a taken name or id and leaves the account and its hash alone")
  void directoryRefusesTakenNameAndId() {
    PersistentUserDirectory dir = transientDirectory();
    User grace = dir.createUser("grace", "Grace-pass-2026", "Grace",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    String hash = dir.storedPasswordHash("grace").orElseThrow();

    assertEquals(UserDirectoryError.USERNAME_TAKEN, errorOf(dir.addUser("grace", "Other-pass-2026",
        new User(4711L, "Other", EnumSet.of(AuthorizationRole.ADMIN)))));
    assertEquals(UserDirectoryError.USERNAME_TAKEN, errorOf(dir.createUser("grace", "Other-pass-2026",
        "Other", EnumSet.of(AuthorizationRole.ADMIN))));
    assertEquals(UserDirectoryError.ID_TAKEN, errorOf(dir.addUser("heidi", "Heidi-pass-2026",
        new User(grace.id(), "Heidi", EnumSet.of(AuthorizationRole.USER)))));

    assertEquals(hash, dir.storedPasswordHash("grace").orElseThrow());
    assertEquals(grace, dir.findById(grace.id()).orElseThrow());
    assertTrue(dir.findById(4711L).isEmpty());
    assertTrue(dir.storedPasswordHash("heidi").isEmpty());
    assertEquals(List.of(grace), dir.all().toList());
    assertTrue(dir.findByCredentials(new Credentials("grace", "Grace-pass-2026")).isPresent());
  }

  @Test
  @DisplayName("the directory itself refuses to delete or demote the last administrator")
  void directoryKeepsTheLastAdministrator() {
    PersistentUserDirectory dir = transientDirectory();
    User root = dir.createUser("root", "Root-pass-2026", "Root",
        EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
    User user = dir.createUser("ivan", "Ivan-pass-2026", "Ivan",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    List<User> before = dir.all().sorted((a, b) -> Long.compare(a.id(), b.id())).toList();

    assertEquals(UserDirectoryError.LAST_ADMINISTRATOR, errorOf(dir.deleteUser(root.id())));
    assertEquals(UserDirectoryError.LAST_ADMINISTRATOR,
        errorOf(dir.revokeRole(root.id(), AuthorizationRole.ADMIN)));

    assertEquals(before, dir.all().sorted((a, b) -> Long.compare(a.id(), b.id())).toList());
    assertEquals(root, dir.findById(root.id()).orElseThrow());
    assertEquals(user, dir.findById(user.id()).orElseThrow());
    assertTrue(dir.hasAnyAdministrator());
    assertEquals(UserDirectoryError.UNKNOWN_USER, errorOf(dir.deleteUser(999L)));
  }

  @Test
  @DisplayName("ids are never reused: a new account gets an id above every id ever issued")
  void idsAreNeverReused() {
    PersistentUserDirectory dir = transientDirectory();
    dir.createUser("root", "Root-pass-2026", "Root", EnumSet.of(AuthorizationRole.ADMIN)).getOrThrow();
    dir.createUser("judy", "Judy-pass-2026", "Judy", EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    User highest = dir.createUser("ken", "Ken-pass-2026", "Ken",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    assertTrue(dir.deleteUser(highest.id()).isSuccess());

    User next = dir.createUser("lena", "Lena-pass-2026", "Lena",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    assertTrue(next.id() > highest.id(), next.id() + " must be above " + highest.id());
  }

  @Test
  @DisplayName("Eclipse-Store: refusals survive a reload, and the id counter does not go down after a restart")
  void restartKeepsTheRulesAndTheCounter(@TempDir Path appStorage) {
    long highest;
    User root;
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      PersistentUserDirectory dir = new PersistentUserDirectory(
          new EclipseStoreUserDirectoryPersistence(pair.app()), PasswordHashingServices.defaults());
      root = dir.createUser("root", "Root-pass-2026", "Root",
          EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
      dir.createUser("mia", "Mia-pass-2026", "Mia", EnumSet.of(AuthorizationRole.USER)).getOrThrow();
      highest = dir.createUser("nina", "Nina-pass-2026", "Nina",
          EnumSet.of(AuthorizationRole.USER)).getOrThrow().id();
      assertTrue(dir.deleteUser(highest).isSuccess());
      assertEquals(UserDirectoryError.LAST_ADMINISTRATOR, errorOf(dir.deleteUser(root.id())));
      assertEquals(UserDirectoryError.LAST_ADMINISTRATOR,
          errorOf(dir.revokeRole(root.id(), AuthorizationRole.ADMIN)));
      assertEquals(UserDirectoryError.USERNAME_TAKEN, errorOf(dir.createUser("mia", "Other-pass-2026",
          "Other", EnumSet.of(AuthorizationRole.ADMIN))));
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(appStorage)) {
      PersistentUserDirectory reloaded = new PersistentUserDirectory(
          new EclipseStoreUserDirectoryPersistence(pair.app()), PasswordHashingServices.defaults());
      assertEquals(root, reloaded.findById(root.id()).orElseThrow());
      assertTrue(reloaded.hasAnyAdministrator());
      assertEquals(2L, reloaded.all().count());
      assertTrue(reloaded.findByCredentials(new Credentials("mia", "Mia-pass-2026")).isPresent());
      User next = reloaded.createUser("olga", "Olga-pass-2026", "Olga",
          EnumSet.of(AuthorizationRole.USER)).getOrThrow();
      assertTrue(next.id() > highest, next.id() + " must be above the deleted " + highest);
    }
  }

  @Test
  @DisplayName("a persistence without the id high-water mark falls back to the highest stored id")
  void legacyPersistenceFallsBackToTheHighestStoredId() {
    // A custom persistence written before 00.84.30: it implements only load() and save(Map),
    // so loadHighestIssuedId() answers 0 and the id of a deleted account is not kept.
    LegacyPersistence legacy = new LegacyPersistence();
    PersistentUserDirectory first = new PersistentUserDirectory(legacy, PasswordHashingServices.defaults());
    first.createUser("root", "Root-pass-2026", "Root", EnumSet.of(AuthorizationRole.ADMIN)).getOrThrow();
    long stored = first.createUser("pia", "Pia-pass-2026", "Pia",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow().id();
    assertEquals(0L, legacy.loadHighestIssuedId());

    PersistentUserDirectory reloaded = new PersistentUserDirectory(legacy, PasswordHashingServices.defaults());
    User next = reloaded.createUser("quinn", "Quinn-pass-2026", "Quinn",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    assertTrue(next.id() > stored, next.id() + " must be above the stored " + stored);
    assertEquals(stored, reloaded.findByCredentials(new Credentials("pia", "Pia-pass-2026"))
        .orElseThrow().id());
  }

  /** A real map-backed persistence that keeps only the pre-00.84.30 contract. */
  private static final class LegacyPersistence implements UserDirectoryPersistence {
    private final Map<String, StoredUser> stored = new HashMap<>();

    @Override
    public synchronized Map<String, StoredUser> load() {
      return Map.copyOf(stored);
    }

    @Override
    public synchronized void save(Map<String, StoredUser> snapshot) {
      stored.clear();
      stored.putAll(snapshot);
    }

    @Override
    public void close() {
      // nothing to release
    }
  }

  @Test
  @DisplayName("twenty concurrent creations get twenty different ids")
  void concurrentCreationsGetDistinctIds() throws Exception {
    PersistentUserDirectory dir = transientDirectory();
    ExecutorService pool = Executors.newFixedThreadPool(20);
    try {
      List<Callable<Long>> tasks = new ArrayList<>();
      for (int i = 0; i < 20; i++) {
        String name = "parallel-" + i;
        tasks.add(() -> dir.createUser(name, "Parallel-pass-2026", name,
            EnumSet.of(AuthorizationRole.USER)).getOrThrow().id());
      }
      Set<Long> ids = new TreeSet<>();
      for (Future<Long> id : pool.invokeAll(tasks)) {
        ids.add(id.get());
      }
      assertEquals(20, ids.size(), ids.toString());
      assertEquals(20L, dir.all().count());
    } finally {
      pool.shutdownNow();
    }
  }

  private static PersistentUserDirectory transientDirectory() {
    return new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(),
        PasswordHashingServices.defaults());
  }

  private static int loginStatus(String username, String password) throws Exception {
    return http.post("/api/auth/login",
        "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}", null).status();
  }

  private static long idOf(String whoami) {
    Matcher m = WHOAMI_ID.matcher(whoami);
    assertTrue(m.find(), whoami);
    return Long.parseLong(m.group(1));
  }

  private static int occurrences(String text, String part) {
    int count = 0;
    for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + 1)) {
      count++;
    }
    return count;
  }

  private static UserDirectoryError errorOf(Result<User, UserDirectoryError> result) {
    return result.fold(user -> null, error -> error);
  }
}
