package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.FailingUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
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

import java.nio.file.Path;
import java.util.EnumSet;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.INTERNAL_SERVER_ERROR;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB77: over HTTP, a change the directory cannot store answers 500 every time and is not in
 * effect; a deletion that fails that way still revokes the account's tokens and bumps its
 * version. Up to 00.84.30 the
 * second {@code DELETE /api/users/{id}/roles/ADMIN} answered 200 without saving anything, the
 * role came back with the next restart, and a failed {@code DELETE /api/users/{id}} kept the
 * account's tokens valid. Real JDK {@code HttpServer} on loopback, real
 * {@link PersistentUserDirectory} over a real in-memory store whose writes can fail.
 */
@DisplayName("SB77 — a change the directory cannot store answers 500 and is not in effect")
class UserDirectoryRollbackHttpTest {

  private static final String ADMIN = "root-admin";
  private static final String ADMIN_PASSWORD = "Root-admin-pass-2026";

  @TempDir
  static Path serverStorage;

  private static RestServer server;
  private static DemoHttp http;
  private static FailingUserDirectoryPersistence persistence;
  private static JCustosStoragePair storage;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    // No HaveIBeenPwned calls from tests; the local blocklist stays active.
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    storage = JCustosStorageFactory.openAt(serverStorage);
    JCustosStorageProvider.setPair(storage);
    persistence = new FailingUserDirectoryPersistence();
    UserDirectoryProvider.setDirectory(new PersistentUserDirectory(persistence));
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
  }

  @AfterEach
  void heal() {
    persistence.heal();
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    PasswordPreflight.useOnlineChecker(null);
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    storage.close();
  }

  @Test
  @DisplayName("DELETE /api/users/{id}/roles/ADMIN answers 500 twice; the role stays until a save succeeds")
  void failedRevocationStaysVisibleAndIsRetried() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long mallory = http.createUser(admin, "mallory", "Mallory-pass-2026", "ADMIN");
    String malloryToken = http.login("mallory", "Mallory-pass-2026");
    persistence.failEverySave(new IllegalStateException("simulated write failure (disk full)"));

    assertEquals(INTERNAL_SERVER_ERROR.code(),
        http.send("DELETE", "/api/users/" + mallory + "/roles/ADMIN", admin, null).status());
    assertEquals(INTERNAL_SERVER_ERROR.code(),
        http.send("DELETE", "/api/users/" + mallory + "/roles/ADMIN", admin, null).status(),
        "the retry is not answered as done");

    assertEquals(OK.code(), http.get("/api/users", malloryToken).status(),
        "the account still holds admin:roles - memory shows what is stored");
    assertTrue(http.get("/api/users", admin).body().contains("{\"id\":" + mallory
        + ",\"name\":\"mallory\",\"roles\":[\"ADMIN\",\"USER\"]}"));

    persistence.heal();
    assertEquals(OK.code(),
        http.send("DELETE", "/api/users/" + mallory + "/roles/ADMIN", admin, null).status());
    PersistentUserDirectory restarted = new PersistentUserDirectory(persistence,
        PasswordHashingServices.defaults());
    assertEquals(EnumSet.of(AuthorizationRole.USER),
        restarted.findById(mallory).orElseThrow().roles(), "the revocation survives a restart");
  }

  @Test
  @DisplayName("DELETE /api/users/{id} that cannot be stored keeps the account and revokes its tokens")
  void failedDeletionRevokesTheTokens() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long eve = http.createUser(admin, "eve", "Eve-pass-2026", "USER");
    String eveToken = http.login("eve", "Eve-pass-2026");
    assertEquals(OK.code(), http.get("/api/whoami", eveToken).status());
    persistence.failEverySave(new IllegalStateException("simulated write failure (disk full)"));

    assertEquals(INTERNAL_SERVER_ERROR.code(),
        http.send("DELETE", "/api/users/" + eve, admin, null).status());

    assertEquals(UNAUTHORIZED.code(), http.get("/api/whoami", eveToken).status(),
        "the token of the account the administrator meant to delete is revoked");
    assertTrue(TokenStore.INSTANCE.resolve(eveToken).isEmpty());
    assertTrue(UserDirectoryProvider.directory().findById(eve).isPresent(),
        "the account stays, as stored");
    assertEquals(INTERNAL_SERVER_ERROR.code(),
        http.send("DELETE", "/api/users/" + eve, admin, null).status(),
        "the retry finds the account and fails again, no 404");

    persistence.heal();
    assertEquals(OK.code(), http.send("DELETE", "/api/users/" + eve, admin, null).status());
    assertTrue(new PersistentUserDirectory(persistence, PasswordHashingServices.defaults())
        .findById(eve).isEmpty(), "the deletion survives a restart");
  }
}
