package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.RehashReason;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.NOT_FOUND;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * RF07 (CWE-400): no key derivation of the user directory blocks the logins of
 * other users. SB38-C made every login read its account under the directory's
 * lock, and SB78 let the handlers run in parallel - but {@code addUser},
 * {@code createUser} and {@code changePassword} still hashed while holding that
 * lock, so one user creation or password change made every sign-in wait for a
 * full KDF run; a login that replaced an outdated hash derived it and saved it
 * under the lock as well.
 *
 * <p>Deriving the hash outside the lock opens a window, and the tests close it:
 * a password change whose account is deleted meanwhile, or deleted and added
 * again under the same id and name, is refused with 404 and neither revives
 * the account nor changes the password of its successor; a role assigned
 * meanwhile does not refuse it.
 *
 * <p>End to end over the real {@link RestServer} on loopback, after the real
 * first-administrator bootstrap, with the real {@link PersistentUserDirectory}
 * and an Eclipse-Store storage in a temporary directory. The directory hashes through a JDK dynamic
 * proxy around the configured pipeline that holds one {@code hash} call - the
 * one for a chosen password - at a latch until the test releases it, and that
 * reports chosen hashes as outdated, so a login replaces them.
 * HaveIBeenPwned is not called; the local blocklist stays active. No mocks.
 */
@DisplayName("RF07 — the user directory derives keys outside its lock, so sign-ins do not wait")
class KeyDerivationOutsideTheLockTest {

  private static final String ADMIN = "root-admin";
  private static final String ADMIN_PASSWORD = "Root-admin-pass-2026";
  private static final Duration ANSWER_WITHIN = Duration.ofSeconds(1);
  private static final Duration RELEASE_WITHIN = Duration.ofSeconds(10);

  private static final AtomicReference<Gate> gate = new AtomicReference<>();
  private static final AtomicReference<Gate> lastArmed = new AtomicReference<>();
  private static final Set<String> outdatedHashes = ConcurrentHashMap.newKeySet();

  @TempDir
  static Path serverStorage;

  private static RestServer server;
  private static DemoHttp http;
  private static PersistentUserDirectory directory;
  private static JCustosStoragePair storage;
  private static ExecutorService clients;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    storage = JCustosStorageFactory.openAt(serverStorage);
    JCustosStorageProvider.setPair(storage);
    directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(), gatedHashing());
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
    clients = Executors.newVirtualThreadPerTaskExecutor();
  }

  @AfterAll
  static void stopServer() {
    clients.shutdownNow();
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    AuthHandler.useLoginRateLimit(null);
    PasswordPreflight.useOnlineChecker(null);
    storage.close();
  }

  @AfterEach
  void openTheGate() {
    gate.set(null);
    Gate held = lastArmed.getAndSet(null);
    if (held != null) {
      held.release.countDown();
    }
    outdatedHashes.clear();
  }

  @Test
  @DisplayName("POST /api/users holds its hash: another login is answered within 1 s, the account exists once")
  void userCreationBlocksNoLogin() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    http.createUser(admin, "olga-lock", "Olga-pass-2026", "USER");
    Gate held = arm("Nora-held-pass-2026");

    Future<DemoHttp.Response> creation = clients.submit(() -> http.post("/api/users",
        "{\"username\":\"nora-lock\",\"password\":\"Nora-held-pass-2026\",\"name\":\"nora-lock\","
            + "\"role\":\"USER\"}", admin));
    awaitHeld(held, creation);

    assertEquals(OK.code(), loginWithin("olga-lock", "Olga-pass-2026").status(),
        "the login is answered while the creation derives its key");

    held.release.countDown();
    DemoHttp.Response created = creation.get(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS);
    assertEquals(CREATED.code(), created.status(), created.body());
    assertEquals(1, directory.all().filter(user -> "nora-lock".equals(user.name())).count(),
        "the account exists exactly once");
    assertEquals(OK.code(), login("nora-lock", "Nora-held-pass-2026").status());
  }

  @Test
  @DisplayName("PUT /api/users/{id}/password holds its hash: another login is answered within 1 s")
  void passwordChangeBlocksNoLogin() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    http.createUser(admin, "paul-lock", "Paul-pass-2026", "USER");
    long quinn = http.createUser(admin, "quinn-lock", "Quinn-pass-2026", "USER");
    Gate held = arm("Quinn-held-pass-2026");

    Future<DemoHttp.Response> change = clients.submit(() -> http.send("PUT",
        "/api/users/" + quinn + "/password", admin, "{\"password\":\"Quinn-held-pass-2026\"}"));
    awaitHeld(held, change);

    assertEquals(OK.code(), loginWithin("paul-lock", "Paul-pass-2026").status(),
        "the login is answered while the password change derives its key");

    held.release.countDown();
    DemoHttp.Response changed = change.get(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS);
    assertEquals(OK.code(), changed.status(), changed.body());
    assertEquals(OK.code(), login("quinn-lock", "Quinn-held-pass-2026").status(),
        "the new password signs in");
  }

  @Test
  @DisplayName("PUT /api/users/{id}/password whose account is deleted while it hashes: 404, the account stays deleted")
  void passwordChangeOfADeletedAccountIsRefused() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long tara = http.createUser(admin, "tara-lock", "Tara-pass-2026", "USER");
    Gate held = arm("Tara-held-pass-2026");

    Future<DemoHttp.Response> change = clients.submit(() -> http.send("PUT",
        "/api/users/" + tara + "/password", admin, "{\"password\":\"Tara-held-pass-2026\"}"));
    awaitHeld(held, change);

    DemoHttp.Response deleted = http.send("DELETE", "/api/users/" + tara, admin, null);
    assertEquals(OK.code(), deleted.status(), deleted.body());

    held.release.countDown();
    DemoHttp.Response changed = change.get(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS);
    assertEquals(NOT_FOUND.code(), changed.status(), changed.body());
    assertTrue(directory.findById(tara).isEmpty(), "the deleted account does not come back");
    assertTrue(directory.storedPasswordHash("tara-lock").isEmpty(), "no hash is stored for the deleted name");
    assertEquals(UNAUTHORIZED.code(), login("tara-lock", "Tara-pass-2026").status(),
        "the old password signs in no more");
    assertEquals(UNAUTHORIZED.code(), login("tara-lock", "Tara-held-pass-2026").status(),
        "the password of the refused change does not sign in");
  }

  @Test
  @DisplayName("PUT /api/users/{id}/password whose account is replaced under the same id and name: 404, the new account keeps its password")
  void passwordChangeOfAReplacedAccountIsRefused() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long uma = http.createUser(admin, "uma-lock", "Uma-pass-2026", "USER");
    Gate held = arm("Uma-held-pass-2026");

    Future<DemoHttp.Response> change = clients.submit(() -> http.send("PUT",
        "/api/users/" + uma + "/password", admin, "{\"password\":\"Uma-held-pass-2026\"}"));
    awaitHeld(held, change);

    DemoHttp.Response deleted = http.send("DELETE", "/api/users/" + uma, admin, null);
    assertEquals(OK.code(), deleted.status(), deleted.body());
    User successor = new User(uma, "uma-lock", EnumSet.of(AuthorizationRole.USER));
    assertTrue(directory.addUser("uma-lock", "Uma-successor-pass-2026", successor).isSuccess(),
        "the same id and name are added again");

    held.release.countDown();
    DemoHttp.Response changed = change.get(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS);
    assertEquals(NOT_FOUND.code(), changed.status(), changed.body());
    assertEquals(OK.code(), login("uma-lock", "Uma-successor-pass-2026").status(),
        "the new account keeps its own password");
    assertEquals(UNAUTHORIZED.code(), login("uma-lock", "Uma-held-pass-2026").status(),
        "the change meant for the deleted account is not applied to the new one");
    assertEquals(UNAUTHORIZED.code(), login("uma-lock", "Uma-pass-2026").status(),
        "the password of the deleted account signs in no more");
  }

  @Test
  @DisplayName("PUT /api/users/{id}/password whose account gets a role while it hashes: the change is applied")
  void passwordChangeSurvivesARoleChange() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long vera = http.createUser(admin, "vera-lock", "Vera-pass-2026", "USER");
    Gate held = arm("Vera-held-pass-2026");

    Future<DemoHttp.Response> change = clients.submit(() -> http.send("PUT",
        "/api/users/" + vera + "/password", admin, "{\"password\":\"Vera-held-pass-2026\"}"));
    awaitHeld(held, change);

    DemoHttp.Response assigned = http.post("/api/users/" + vera + "/roles/ADMIN", null, admin);
    assertEquals(OK.code(), assigned.status(), assigned.body());

    held.release.countDown();
    DemoHttp.Response changed = change.get(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS);
    assertEquals(OK.code(), changed.status(), changed.body());
    assertEquals(OK.code(), login("vera-lock", "Vera-held-pass-2026").status(),
        "the new password signs in");
    assertTrue(directory.findById(vera).orElseThrow().roles().contains(AuthorizationRole.ADMIN),
        "the role assigned meanwhile is kept");
  }

  @Test
  @DisplayName("a login that replaces an outdated hash holds it: another login is answered within 1 s")
  void rehashBlocksNoLogin() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    http.createUser(admin, "rita-lock", "Rita-pass-2026", "USER");
    http.createUser(admin, "sam-lock", "Sam-pass-2026", "USER");
    String outdated = directory.storedPasswordHash("rita-lock").orElseThrow();
    outdatedHashes.add(outdated);
    Gate held = arm("Rita-pass-2026");

    Future<DemoHttp.Response> rehashing = clients.submit(() -> login("rita-lock", "Rita-pass-2026"));
    awaitHeld(held, rehashing);

    assertEquals(OK.code(), loginWithin("sam-lock", "Sam-pass-2026").status(),
        "the login is answered while the other one replaces its hash");

    held.release.countDown();
    assertEquals(OK.code(), rehashing.get(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS).status());
    assertNotEquals(outdated, directory.storedPasswordHash("rita-lock").orElseThrow(),
        "the outdated hash was replaced");
    assertTrue(directory.verifyCredentials(new Credentials("rita-lock", "Rita-pass-2026")).isPresent());
  }

  private static Gate arm(String password) {
    Gate held = new Gate(password);
    lastArmed.set(held);
    gate.set(held);
    return held;
  }

  private static void awaitHeld(Gate held, Future<?> request) throws Exception {
    if (!held.entered.await(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS)) {
      fail("the request never reached the key derivation: "
          + (request.isDone() ? request.get() : "still running"));
    }
  }

  private static DemoHttp.Response loginWithin(String username, String password) throws Exception {
    long started = System.nanoTime();
    Future<DemoHttp.Response> login = clients.submit(
        (Callable<DemoHttp.Response>) () -> login(username, password));
    try {
      return login.get(ANSWER_WITHIN.toMillis(), TimeUnit.MILLISECONDS);
    } catch (TimeoutException waiting) {
      login.cancel(true);
      return fail("the login of " + username + " waited "
          + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
          + " ms for the key derivation of another request");
    }
  }

  private static DemoHttp.Response login(String username, String password) throws Exception {
    return http.post("/api/auth/login",
        "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}", null);
  }

  /**
   * The configured pipeline behind a JDK dynamic proxy: the first {@code hash}
   * of the armed password waits for the release, and every hash in
   * {@link #outdatedHashes} needs a rehash. Every other call goes straight
   * through.
   */
  private static PasswordHashingService gatedHashing() {
    return (PasswordHashingService) Proxy.newProxyInstance(
        PasswordHashingService.class.getClassLoader(),
        new Class<?>[]{PasswordHashingService.class}, (proxy, method, args) -> {
          if ("hash".equals(method.getName()) && args[0] instanceof char[] password) {
            holdIfArmed(password);
          }
          if ("needsRehash".equals(method.getName()) && outdatedHashes.contains(args[0])) {
            return new RehashDecision.Required(RehashReason.PARAMETERS_OUTDATED, 1);
          }
          return invoke(JCustosServiceResolver.credentialHashingService(), method, args);
        });
  }

  private static void holdIfArmed(char[] password) throws InterruptedException {
    Gate held = gate.get();
    if (held != null && Arrays.equals(password, held.password) && gate.compareAndSet(held, null)) {
      held.entered.countDown();
      if (!held.release.await(RELEASE_WITHIN.toSeconds(), TimeUnit.SECONDS)) {
        throw new IllegalStateException("the test did not release the key derivation");
      }
    }
  }

  private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }

  /** One held {@code hash} call: the password it waits for, its arrival and its release. */
  private static final class Gate {
    private final char[] password;
    private final CountDownLatch entered = new CountDownLatch(1);
    private final CountDownLatch release = new CountDownLatch(1);

    private Gate(String password) {
      this.password = password.toCharArray();
    }
  }
}
