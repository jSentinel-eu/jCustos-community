package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BootstrapAdminCreated;
import eu.jsentinel.jcustos.audit.BootstrapSetupRejected;
import eu.jsentinel.jcustos.audit.BootstrapTokenRejected;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.BootstrapToken;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.UNPROCESSABLE_CONTENT;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL001 (CWE-778, CWE-223): every attempt at {@code POST /api/setup} that reaches the token check
 * leaves an audit event carrying the client address the adapter resolved - a wrong token, a valid
 * token with a password the policy refuses, and the successful set-up.
 *
 * <p>Real {@code RestServer.start(0)} on loopback behind a trusted proxy ({@code 127.0.0.1}), real
 * {@code InitialAdminBootstrapService} and audit service, an in-memory token store whose token the
 * output hands to the test; requests through {@link HttpClient}.
 */
@DisplayName("SL001 - the REST set-up endpoint audits every attempt with the client address")
class BootstrapSetupAuditHttpTest {

  private static final String CLIENT = "203.0.113.9";
  private static final String ADMIN = "sl001-admin";
  private static final String GOOD_PASSWORD = "Sl001-admin-pass-2026";

  private final HttpClient client = HttpClient.newHttpClient();
  private final AtomicReference<BootstrapToken> issued = new AtomicReference<>();
  private RestServer server;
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
    UserDirectoryProvider.setDirectory(
        new PersistentUserDirectory(new InMemoryUserDirectoryPersistence()));
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (token, configuration) -> issued.set(token)));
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
    JCustosServiceResolver.setClientAddressResolver(null);
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    storage.close();
  }

  @Test
  @DisplayName("wrong token, refused password and success each carry the forwarded client address")
  void everySetupAttemptCarriesTheClientAddress() throws Exception {
    System.setProperty(RestServer.TRUSTED_PROXIES_PROPERTY, "127.0.0.1,::1");
    server = RestServer.start(0);
    BootstrapToken token = issued.get();
    assertNotNull(token, "the start must have issued a bootstrap token");

    HttpResponse<String> wrongToken = setup("WRONG-TOKEN-VALUE", ADMIN, GOOD_PASSWORD);
    assertEquals(UNAUTHORIZED.code(), wrongToken.statusCode(), wrongToken.body());
    assertTrue(auditEvents().stream().anyMatch(e -> e instanceof BootstrapTokenRejected r
            && CLIENT.equals(r.clientAddress())),
        "the rejected token must name the client: " + auditEvents());

    HttpResponse<String> weakPassword = setup(token.value(), ADMIN, "short");
    assertEquals(UNPROCESSABLE_CONTENT.code(), weakPassword.statusCode(), weakPassword.body());
    List<BootstrapSetupRejected> rejected = auditEvents().stream()
        .filter(BootstrapSetupRejected.class::isInstance)
        .map(BootstrapSetupRejected.class::cast)
        .toList();
    assertEquals(1, rejected.size(), "a refused set-up with a valid token leaves one event: " + rejected);
    assertEquals(BootstrapSetupRejected.REASON_PASSWORD_POLICY_VIOLATION, rejected.getFirst().reason());
    assertEquals(CLIENT, rejected.getFirst().clientAddress());
    assertFalse(rejected.getFirst().toString().contains(ADMIN),
        "the event must not carry the user name");

    HttpResponse<String> created = setup(token.value(), ADMIN, GOOD_PASSWORD);
    assertEquals(CREATED.code(), created.statusCode(), created.body());
    assertTrue(auditEvents().stream().anyMatch(e -> e instanceof BootstrapAdminCreated c
            && CLIENT.equals(c.clientAddress())),
        "the created administrator must name the client: " + auditEvents());
  }

  private HttpResponse<String> setup(String token, String username, String password)
      throws IOException, InterruptedException {
    return client.send(HttpRequest.newBuilder(URI.create("http://"
                + InetAddress.getLoopbackAddress().getHostAddress() + ":" + server.port()
                + "/api/setup"))
            .header("Content-Type", MediaType.APPLICATION_JSON.mime())
            .header("X-Forwarded-For", CLIENT)
            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token
                + "\",\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static List<AuditEvent> auditEvents() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.all());
  }
}
