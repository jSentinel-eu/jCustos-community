package eu.jsentinel.jcustos.demo.skill.rest;

import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.SERVICE_UNAVAILABLE;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNPROCESSABLE_CONTENT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL095 (CWE-636, CWE-521) end to end: the first-administrator set-up of the REST hardening demo
 * runs through the real wiring - {@code BootstrapWiring} builds the policy with
 * {@code BootstrapBuilder.initialAdminPasswordPolicy}, the {@code HardeningBootstrapExtension}
 * hands it to {@code PasswordPreflight.firstAdministratorPolicy} - while the HaveIBeenPwned range
 * API is down. The API is a JDK {@code HttpServer} on loopback that answers every query with
 * {@code 503}; the checker in front of it is the real {@link HaveIBeenPwnedCompromisedPasswordChecker}.
 * The demo server itself is the real {@link RestServer} on loopback, the user directory the real
 * {@link PersistentUserDirectory}.
 *
 * <p>With {@code PasswordPreflight.policy(base)} - the wiring before SL095 - the failed check
 * counts as clean and the administrator is created on the length rule alone.
 */
class FirstAdministratorBreachCheckOutageTest {

  private static final String ADMIN = "outage-admin";
  private static final String STRONG_PASSWORD = "Glacier-Lantern-Orbit-42";
  private static final String DEV_PROPERTY = "jcustos.dev";

  @TempDir
  Path storageDir;

  private final AtomicInteger queries = new AtomicInteger();
  private final AtomicReference<String> bootstrapToken = new AtomicReference<>();
  private HttpServer hibp;
  private RestServer server;
  private DemoHttp http;
  private PersistentUserDirectory directory;
  private JCustosStoragePair storage;

  @BeforeEach
  void startServer() throws Exception {
    hibp = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    hibp.createContext("/range/", exchange -> {
      queries.incrementAndGet();
      exchange.sendResponseHeaders(SERVICE_UNAVAILABLE.code(), -1);
      exchange.close();
    });
    hibp.start();
    PasswordPreflight.useOnlineChecker(hibpCheckerAgainst(hibp));

    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    UserDirectoryProvider.setDirectory(directory);
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (token, configuration) -> bootstrapToken.set(token.value())));
    server = RestServer.start(0);
    http = new DemoHttp(server.port());
  }

  @AfterEach
  void stopServer() {
    if (server != null) {
      server.stop();
    }
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    PasswordPreflight.useOnlineChecker(null);
    if (storage != null) {
      storage.close();
    }
    if (hibp != null) {
      hibp.stop(0);
    }
  }

  @Test
  @DisplayName("SL095: during an HIBP outage POST /api/setup refuses with 'try again later' and creates no administrator")
  void setupIsRefusedDuringTheOutage() throws Exception {
    DemoHttp.Response refused = http.post("/api/setup", setupBody(), null);

    assertEquals(UNPROCESSABLE_CONTENT.code(), refused.status(), refused.body());
    assertTrue(refused.body().contains(PasswordPreflight.RETRY_LATER_REASON), refused.body());
    assertTrue(queries.get() >= 1, "the range API was asked");
    assertFalse(directory.hasAnyAdministrator(), "no administrator in the real store");
    assertEquals(0, directory.all().count());
    assertTrue(BootstrapWiring.instance().stateService().bootstrapRequired(),
        "the set-up stays open");
  }

  @Test
  @DisplayName("SL095: once the check answers again the same set-up creates the administrator")
  void setupCanBeRepeatedAfterTheOutage() throws Exception {
    assertEquals(UNPROCESSABLE_CONTENT.code(), http.post("/api/setup", setupBody(), null).status());

    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    DemoHttp.Response created = http.post("/api/setup", setupBody(), null);

    assertEquals(CREATED.code(), created.status(), created.body());
    assertTrue(directory.hasAnyAdministrator());
    http.login(ADMIN, STRONG_PASSWORD);
  }

  private String setupBody() {
    return "{\"token\":\"" + bootstrapToken.get() + "\",\"username\":\"" + ADMIN
        + "\",\"password\":\"" + STRONG_PASSWORD + "\"}";
  }

  /**
   * The real HIBP checker against {@code server}. Loopback http is accepted only with
   * {@code -Djcustos.dev=true}, which the checker reads at construction.
   */
  private static CompromisedPasswordChecker hibpCheckerAgainst(HttpServer server) {
    URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
    String previous = System.getProperty(DEV_PROPERTY);
    System.setProperty(DEV_PROPERTY, "true");
    try {
      return HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(endpoint,
          Duration.ofSeconds(5));
    } finally {
      if (previous == null) {
        System.clearProperty(DEV_PROPERTY);
      } else {
        System.setProperty(DEV_PROPERTY, previous);
      }
    }
  }
}
