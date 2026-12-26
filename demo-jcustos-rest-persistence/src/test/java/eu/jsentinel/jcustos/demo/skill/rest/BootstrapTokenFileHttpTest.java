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
package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BootstrapAdminCreated;
import eu.jsentinel.jcustos.audit.BootstrapTokenDiscarded;
import eu.jsentinel.jcustos.audit.BootstrapTokenRejected;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapToken;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenGenerator;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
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
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SL002 and SL004 end to end: the demo's {@link BootstrapWiring} with the real
 * {@link FileBootstrapTokenStore} in {@code PERSISTENT_FILE} mode behind the demo's
 * {@code RestServer} - a JDK {@code HttpServer} on loopback - and requests to
 * {@code POST /api/setup} through {@link HttpClient}.
 *
 * <ul>
 *   <li>SL002 (CWE-613, CWE-459): a token left behind when an administrator appeared by
 *       another route is removed by the next start, so it does not open the set-up again once
 *       no administrator is left and the set-up has been re-opened.</li>
 *   <li>SL004 (CWE-367, CWE-732): a token file planted in a directory that others may write
 *       is not adopted; the set-up with its token is refused and creates no administrator.</li>
 * </ul>
 *
 * <p>No mocks: real stores, real start-up, real audit service; the token output hands each
 * announced token to the test.
 */
@DisplayName("SL002, SL004 - POST /api/setup with a stale or a planted bootstrap token file")
class BootstrapTokenFileHttpTest {

  private static final String ADMIN = "sl-admin";
  private static final String GOOD_PASSWORD = "Sl-token-file-pass-2026";
  private static final String TOKEN_FILE_NAME = "bootstrap.token";
  private static final String PRIVATE_DIRECTORY = "rwx------";

  private final HttpClient client = HttpClient.newHttpClient();
  private RestServer server;
  private JCustosStoragePair storage;
  private Path tokenDirectory;
  private Path tokenFile;
  private BootstrapConfiguration config;

  @TempDir
  Path root;

  @BeforeEach
  void prepare() throws IOException {
    TokenStore.INSTANCE.clear();
    storage = JCustosStorageFactory.openAt(Files.createDirectory(root.resolve("storage")));
    JCustosStorageProvider.setPair(storage);
    UserDirectoryProvider.setDirectory(
        new PersistentUserDirectory(new InMemoryUserDirectoryPersistence()));
    tokenDirectory = posix()
        ? Files.createDirectory(root.resolve("tokens"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(PRIVATE_DIRECTORY)))
        : Files.createDirectory(root.resolve("tokens"));
    tokenFile = tokenDirectory.resolve(TOKEN_FILE_NAME);
    config = BootstrapConfiguration.persistent(tokenFile);
  }

  @AfterEach
  void restore() throws IOException {
    if (server != null) {
      server.stop();
    }
    if (posix()) {
      Files.setPosixFilePermissions(tokenDirectory, PosixFilePermissions.fromString(PRIVATE_DIRECTORY));
    }
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    storage.close();
  }

  @Test
  @DisplayName("SL002: the old token is refused once the last administrator is gone, after a start removed it")
  void staleTokenRemovedAtTheStartDoesNotReopenTheSetup() throws Exception {
    BootstrapToken oldToken = start();
    assertNotNull(oldToken, "the first start must issue a bootstrap token");
    assertTrue(Files.exists(tokenFile));
    server = RestServer.start(0);

    // the administrator appears by another route (seed, import) - the token file stays behind
    assertTrue(UserDirectoryProvider.directory()
        .createUser("seeded", GOOD_PASSWORD, "Seeded", EnumSet.of(AuthorizationRole.ADMIN))
        .isSuccess());

    // restart: the set-up is closed, the stale token is removed and the removal audited
    assertNull(start(), "no banner while an administrator exists");
    assertFalse(Files.exists(tokenFile), "the start must remove the stale token file");
    assertTrue(auditEvents().stream().anyMatch(e -> e instanceof BootstrapTokenDiscarded d
            && BootstrapTokenDiscarded.REASON_STALE_AFTER_SETUP.equals(d.reason())),
        "the removal must be audited: " + auditEvents());

    // later no administrator is left - the user data are lost - and the operator re-opens the
    // set-up by removing the completion record (ER38); the next start issues a token again
    UserDirectoryProvider.setDirectory(
        new PersistentUserDirectory(new InMemoryUserDirectoryPersistence()));
    JCustosStorageProvider.framework().bootstrapStateStore().delete(TenantId.DEFAULT);
    BootstrapToken fresh = start();
    assertNotNull(fresh, "without an administrator the start issues a token again");
    assertNotEquals(oldToken.value(), fresh.value(), "the old token must not be handed out again");

    HttpResponse<String> replay = setup(oldToken.value());
    assertEquals(UNAUTHORIZED.code(), replay.statusCode(), replay.body());
    assertFalse(BootstrapWiring.instance().stateService().hasAdministrator(),
        "the old token must not create an administrator");
    assertTrue(auditEvents().stream().anyMatch(BootstrapTokenRejected.class::isInstance),
        "the refused token must be audited: " + auditEvents());
  }

  @Test
  @DisplayName("SL004: a token file planted in a writable directory is not adopted by POST /api/setup")
  void plantedTokenInWritableDirectoryIsRefused() throws Exception {
    assumeTrue(posix(), "needs POSIX permissions to open the directory up");
    assertNotNull(start(), "the start must issue a bootstrap token in the private directory");
    server = RestServer.start(0);

    // the directory becomes writable for everybody, and somebody replaces the token file
    Files.setPosixFilePermissions(tokenDirectory, PosixFilePermissions.fromString("rwxrwxrwx"));
    BootstrapToken planted = plantTokenFile();

    HttpResponse<String> refused = setup(planted.value());
    assertEquals(UNAUTHORIZED.code(), refused.statusCode(), refused.body());
    assertFalse(BootstrapWiring.instance().stateService().hasAdministrator(),
        "the planted token must not create an administrator");
    assertTrue(auditEvents().stream().anyMatch(e -> e instanceof BootstrapTokenRejected r
            && "Unknown".equals(r.reason())),
        "a token file in an untrusted directory counts as absent: " + auditEvents());
    assertTrue(auditEvents().stream().noneMatch(BootstrapAdminCreated.class::isInstance));

    // control: the same file in the directory made private again is adopted, so the refusal
    // above is the directory test and nothing else on the HTTP path
    Files.setPosixFilePermissions(tokenDirectory, PosixFilePermissions.fromString(PRIVATE_DIRECTORY));
    HttpResponse<String> adopted = setup(planted.value());
    assertEquals(CREATED.code(), adopted.statusCode(), adopted.body());
  }

  // ── fixtures ───────────────────────────────────────────────────

  /** Runs the demo's start-up and installs the wiring; returns the token it announced. */
  private BootstrapToken start() {
    AtomicReference<BootstrapToken> announced = new AtomicReference<>();
    BootstrapTokenOutput output = (token, configuration) -> announced.set(token);
    BootstrapWiring.setInstance(
        BootstrapWiring.create(config, new FileBootstrapTokenStore(tokenFile), output));
    return announced.get();
  }

  /** Replaces the token file with one in the store's format, owner-only, as an intruder would. */
  private BootstrapToken plantTokenFile() throws IOException {
    BootstrapToken planted = new BootstrapTokenGenerator().generate();
    Files.deleteIfExists(tokenFile);
    Files.createFile(tokenFile,
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    Files.writeString(tokenFile, "token=" + planted.value() + System.lineSeparator()
        + "createdAt=" + Instant.now() + System.lineSeparator());
    return planted;
  }

  private HttpResponse<String> setup(String token) throws IOException, InterruptedException {
    return client.send(HttpRequest.newBuilder(URI.create("http://"
                + InetAddress.getLoopbackAddress().getHostAddress() + ":" + server.port()
                + "/api/setup"))
            .header("Content-Type", MediaType.APPLICATION_JSON.mime())
            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token
                + "\",\"username\":\"" + ADMIN + "\",\"password\":\"" + GOOD_PASSWORD + "\"}"))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static boolean posix() {
    return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
  }

  private static List<AuditEvent> auditEvents() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.all());
  }
}
