package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitPolicy;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB37 (CWE-348, CWE-645): {@link RestServer} registers its client-address resolver explicitly.
 * Behind a reverse proxy named in {@code -Djcustos.demo.trusted-proxies} every client keeps its
 * own login bucket and its own address in the audit trail; without the property the connection
 * peer is the client and the start warns; an invalid proxy list refuses the start.
 *
 * <p>Real {@code RestServer.start(0)} on loopback, real {@code InMemoryRateLimitPolicy}, real
 * audit service; requests through {@link HttpClient}.
 */
@DisplayName("SB37 — the persistence REST skill demo keys its login limit on the forwarded client address")
class TrustedProxyLoginTest {

  private static final String ADMIN = "sb37-admin";
  private static final String ADMIN_PASSWORD = "Sb37-admin-pass-2026";
  private static final String USER = "user";
  private static final String USER_PASSWORD = "User-pass-2026";
  private static final String ATTACKER = "203.0.113.1";
  private static final String LEGITIMATE = "198.51.100.20";

  private final HttpClient client = HttpClient.newHttpClient();
  private RestServer server;
  private PersistentUserDirectory directory;
  private JCustosStoragePair storage;
  private String previousProperty;

  @TempDir
  Path storageDir;

  @BeforeEach
  void prepare() {
    previousProperty = System.getProperty(RestServer.TRUSTED_PROXIES_PROPERTY);
    TokenStore.INSTANCE.clear();
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    UserDirectoryProvider.setDirectory(directory);
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (token, configuration) -> { }));
  }

  @AfterEach
  void restore() {
    if (server != null) {
      server.stop();
    }
    if (previousProperty == null) {
      System.clearProperty(RestServer.TRUSTED_PROXIES_PROPERTY);
    } else {
      System.setProperty(RestServer.TRUSTED_PROXIES_PROPERTY, previousProperty);
    }
    AuthHandler.useLoginRateLimit(null);
    JCustosServiceResolver.setClientAddressResolver(null);
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    storage.close();
  }

  /** An administrator ends the bootstrap guard; the user is the one who signs in. */
  private void addAccounts() {
    directory.addUser(ADMIN, ADMIN_PASSWORD, new User(9001L, ADMIN, EnumSet.of(AuthorizationRole.ADMIN)));
    directory.addUser(USER, USER_PASSWORD, new User(9002L, USER, EnumSet.of(AuthorizationRole.USER)));
  }

  @Test
  @DisplayName("behind a trusted proxy each forwarded client has its own bucket and its own audit address")
  void trustedProxySeparatesTheClients() throws Exception {
    System.setProperty(RestServer.TRUSTED_PROXIES_PROPERTY, "127.0.0.1,::1");
    server = RestServer.start(0);
    addAccounts();
    AuthHandler.useLoginRateLimit(new InMemoryRateLimitPolicy(new InMemoryRateLimitStore(),
        JCustosServiceResolver.securityAuditService(), 3, Duration.ofMinutes(1)));

    for (int i = 1; i <= 3; i++) {
      assertEquals(UNAUTHORIZED.code(),
          login("sb37-nobody" + i, "guess-" + i, ATTACKER).statusCode(), "attempt " + i);
    }
    HttpResponse<String> legitimate = login(USER, USER_PASSWORD, LEGITIMATE);
    assertEquals(OK.code(), legitimate.statusCode(),
        "the attacker's three failures must not use up the bucket of another client: "
            + legitimate.body());

    List<AuditEvent> events = auditEvents();
    for (int i = 1; i <= 3; i++) {
      String username = "sb37-nobody" + i;
      assertTrue(events.stream().anyMatch(e -> e instanceof LoginFailed f
          && username.equals(f.username()) && ATTACKER.equals(f.clientAddress())), username);
    }
    assertTrue(events.stream().anyMatch(e -> e instanceof LoginSucceeded s
        && USER.equals(s.username()) && LEGITIMATE.equals(s.clientAddress())));

    HttpResponse<String> fourth = login("sb37-nobody4", "guess-4", ATTACKER);
    assertEquals(TOO_MANY_REQUESTS.code(), fourth.statusCode(), fourth.body());
    assertTrue(auditEvents().stream().anyMatch(e -> e instanceof RateLimitExceeded r
        && ("login:ip:" + ATTACKER).equals(r.scope())));
  }

  @Test
  @DisplayName("without a proxy list the start warns, the connection peer is the client and X-Forwarded-For is ignored")
  void withoutProxyListThePeerIsTheClient() throws Exception {
    System.clearProperty(RestServer.TRUSTED_PROXIES_PROPERTY);
    // left over from an earlier start behind a proxy: the new start must replace it
    JCustosServiceResolver.setClientAddressResolver(ClientAddressResolver.trustedProxies("127.0.0.1"));
    String log = capturingStandardError(() -> server = RestServer.start(0));
    addAccounts();

    assertTrue(log.contains("WARN") && log.contains(RestServer.NO_TRUSTED_PROXY_WARNING), log);
    assertFalse(log.contains("bruteforce/address-limit-without-resolver"), log);
    assertSame(ClientAddressResolver.remoteAddress(), JCustosServiceResolver.clientAddressResolver(),
        "the connection peer is chosen explicitly");

    assertEquals(OK.code(), login(USER, USER_PASSWORD, LEGITIMATE).statusCode());
    String peer = InetAddress.getLoopbackAddress().getHostAddress();
    List<AuditEvent> events = auditEvents();
    assertTrue(events.stream().anyMatch(e -> e instanceof LoginSucceeded s
        && USER.equals(s.username()) && peer.equals(s.clientAddress())), events.toString());
    assertTrue(events.stream().noneMatch(e -> e instanceof LoginSucceeded s
        && LEGITIMATE.equals(s.clientAddress())), "X-Forwarded-For must not be honoured");
  }

  @Test
  @DisplayName("an invalid proxy list refuses the start; no server listens")
  void invalidProxyListRefusesTheStart() {
    System.setProperty(RestServer.TRUSTED_PROXIES_PROPERTY, "not-an-ip");
    assertThrows(IllegalArgumentException.class, () -> server = RestServer.start(0));
    assertEquals(null, server, "no server may have been started");
  }

  private HttpResponse<String> login(String username, String password, String forwardedFor)
      throws IOException, InterruptedException {
    return client.send(HttpRequest.newBuilder(URI.create("http://"
                + InetAddress.getLoopbackAddress().getHostAddress() + ":" + server.port()
                + "/api/auth/login"))
            .header("Content-Type", MediaType.APPLICATION_JSON.mime())
            .header("X-Forwarded-For", forwardedFor)
            .POST(HttpRequest.BodyPublishers.ofString(
                "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static List<AuditEvent> auditEvents() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.all());
  }

  /** Runs {@code action} with standard error captured; slf4j-simple writes there. */
  private static String capturingStandardError(ThrowingAction action) throws Exception {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  @FunctionalInterface
  private interface ThrowingAction {
    void run() throws Exception;
  }
}
