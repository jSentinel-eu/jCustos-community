package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.BootstrapStateService;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.StoreBackedBootstrapStateService;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.EclipseStoreUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER38 (CWE-284) through the shipped demo wiring: {@link BootstrapWiring} keeps the completion
 * record of the first-administrator set-up in the framework storage, so a restart after the
 * last administrator is lost does not offer the token flow again. Every {@link #start} does
 * what a new process does: it forgets the resolver, reopens the Eclipse-Store storage on the
 * same directory and installs the security stack again. Real storage, real set-up flow, real
 * demo classes.
 *
 * <p>Before the fix the wiring built {@link BootstrapStateService} without a store; the record
 * was never written, and an empty administrator store re-opened the set-up for whoever reached
 * it first.
 */
class BootstrapCompletionRestartTest {

  private static final String ADMIN = "bootstrap-admin";
  private static final String ADMIN_PASSWORD = "Bootstrap-admin-pass-2026";
  private static final String SETUP_PROMPT = "System uninitialised";

  @TempDir
  Path storageDir;

  private JCustosStoragePair storage;
  private final AtomicReference<String> token = new AtomicReference<>();

  @BeforeEach
  void setUp() throws IOException {
    start(true);
    assertNotNull(token.get(), "a fresh installation emits a bootstrap token");
    String setup = run(token.get() + "\n" + ADMIN + "\n" + ADMIN_PASSWORD + "\n");
    assertTrue(setup.contains("Created admin " + ADMIN), setup);
    assertTrue(stateService().completionRecorded(), "the set-up records its completion");
  }

  @AfterEach
  void tearDown() {
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    if (storage != null) {
      storage.close();
    }
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("ER38: after a restart without any administrator the set-up stays closed and no token is emitted")
  void lostAdministratorDoesNotReopenTheSetUp() throws IOException {
    start(false);

    assertFalse(stateService().hasAdministrator(), "the restarted installation has no administrator");
    assertTrue(stateService().completionRecorded(), "the record survives the restart");
    assertFalse(stateService().bootstrapRequired());
    assertNull(token.get(), "no bootstrap token after a recorded completion");
    String out = run(ADMIN + "\n" + ADMIN_PASSWORD + "\n");
    assertFalse(out.contains(SETUP_PROMPT), out);
  }

  @Test
  @DisplayName("ER38: an audited reset of the record re-opens the set-up at the next start")
  void deliberateResetReopensTheSetUp() throws IOException {
    StoreBackedBootstrapStateService recovery = new StoreBackedBootstrapStateService(
        JCustosStorageProvider.framework().bootstrapStateStore(), TenantId.DEFAULT,
        BootstrapMode.TRANSIENT_CONSOLE, Clock.systemUTC());
    assertTrue(recovery.reset(), "the record written by the set-up is removed");

    start(false);

    assertTrue(stateService().bootstrapRequired());
    assertNotNull(token.get(), "the re-opened set-up emits a fresh token");
    String out = run("");
    assertTrue(out.contains(SETUP_PROMPT), out);
  }

  @Test
  @DisplayName("ER38: an installation with an administrator but without the record gains it at the next start")
  void existingAdministratorGainsTheRecord() {
    // an installation set up before 00.87.00: administrator present, no record
    assertTrue(JCustosStorageProvider.framework().bootstrapStateStore().delete(TenantId.DEFAULT));

    start(true);

    assertTrue(stateService().hasAdministrator());
    assertTrue(stateService().completionRecorded(), "the start records the existing completion");
    assertNull(token.get(), "no bootstrap token while an administrator exists");
  }

  /**
   * What a new process does: empty resolver, storage reopened, stack installed again. With
   * {@code keepUsers == false} the user directory starts empty, as after the loss of every
   * administrator; the framework storage, and the completion record in it, stay.
   */
  private void start(boolean keepUsers) {
    JCustosServiceResolver.resetAll();
    if (storage != null) {
      storage.close();
    }
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    UserDirectory directory = keepUsers
        ? new PersistentUserDirectory(new EclipseStoreUserDirectoryPersistence(storage.app()))
        : new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    UserDirectoryProvider.setDirectory(directory);
    token.set(null);
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (bootstrapToken, configuration) -> token.set(bootstrapToken.value())));
    Main.installSecurity();
  }

  private static BootstrapStateService stateService() {
    return BootstrapWiring.instance().stateService();
  }

  private static String run(String input) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      BufferedReader reader = new BufferedReader(new StringReader(input));
      // SL108: piped test input is read visibly; the terminal path is SecretPromptTest's
      new Main(reader, out, SecretPrompt.visibleInput(reader, out)).run();
    }
    return bytes.toString(StandardCharsets.UTF_8);
  }
}
