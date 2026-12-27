package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.PersistenceBootstrapExtension;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.EclipseStoreUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.PersistentUserDirectory;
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
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB80 (CWE-307): the persistence-layer CLI keeps its login throttle in the framework storage,
 * so a lockout survives the end of the process. Every {@link #start()} does what a new process
 * does: it forgets the resolver, reopens the Eclipse-Store storage on the same directory and
 * installs the security stack again. Real storage, real login flow, real demo classes.
 *
 * <p>Before SB80 the resolver's in-memory default began every start at zero, and a CLI started
 * once per guess was never locked.
 */
class LoginThrottleRestartTest {

  private static final String ADMIN = "throttle-admin";
  private static final String ADMIN_PASSWORD = "Throttle-admin-pass-2026";
  private static final Instant T0 = Instant.parse("2026-12-10T10:00:00Z");

  @TempDir
  Path storageDir;

  private JCustosStoragePair storage;
  private final MutableClock clock = new MutableClock(T0);
  private final AtomicReference<String> token = new AtomicReference<>();

  @BeforeEach
  void setUp() throws IOException {
    PersistenceBootstrapExtension.useClock(clock);
    start();
    String setup = run(token.get() + "\n" + ADMIN + "\n" + ADMIN_PASSWORD + "\n");
    assertTrue(setup.contains("Created admin " + ADMIN), setup);
  }

  @AfterEach
  void tearDown() {
    PersistenceBootstrapExtension.useClock(null);
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    if (storage != null) {
      storage.close();
    }
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("SB80: one wrong password per process - the sixth start is locked, and so is the correct password after it")
  void lockoutSurvivesRestarts() throws IOException {
    for (int failure = 1; failure <= 5; failure++) {
      start();
      String out = run(ADMIN + "\nwrong-" + failure + "\n");
      assertTrue(out.contains("Login failed"), "start " + failure + ": " + out);
      assertFalse(out.contains("Locked"), "start " + failure + ": " + out);
    }
    start();
    String sixth = run(ADMIN + "\nwrong-6\n");
    assertTrue(sixth.contains("Locked. Try again in"), sixth);

    start();
    String correct = run(ADMIN + "\n" + ADMIN_PASSWORD + "\nquit\n");
    assertTrue(correct.contains("Locked. Try again in"), correct);
    assertFalse(correct.contains("Welcome"), correct);
  }

  @Test
  @DisplayName("SB80: every prompt of a start wrong - the second start reaches the lockout")
  void allPromptsWrongAcrossRestarts() throws IOException {
    start();
    String first = run(wrongPrompts(Main.MAX_LOGIN_PROMPTS));
    assertEquals(Main.MAX_LOGIN_PROMPTS, count(first, "Username: "), first);
    assertFalse(first.contains("Locked"), first);

    start();
    String second = run(wrongPrompts(Main.MAX_LOGIN_PROMPTS));
    assertTrue(second.contains("Locked. Try again in"), second);
    assertTrue(second.contains("Login failed"), second);
  }

  @Test
  @DisplayName("SB80: once no failure has been recorded for lockout and window, the correct password logs in after a restart")
  void lockoutAndCounterLapse() throws IOException {
    for (int failure = 1; failure <= 5; failure++) {
      start();
      run(ADMIN + "\nwrong-" + failure + "\n");
    }
    start();
    assertTrue(run(ADMIN + "\n" + ADMIN_PASSWORD + "\nquit\n").contains("Locked"));

    // default limits: a 15-minute lockout after the last failure, a 15-minute window
    clock.set(T0.plus(Duration.ofMinutes(15 + 15 + 1)));
    start();
    String out = run(ADMIN + "\n" + ADMIN_PASSWORD + "\nquit\n");
    assertTrue(out.contains("Welcome, " + ADMIN), out);
  }

  @Test
  @DisplayName("SB80: one start asks up to three times; a correct password on a later prompt logs in")
  void promptsWithinOneStart() throws IOException {
    start();
    String failed = run(wrongPrompts(Main.MAX_LOGIN_PROMPTS) + ADMIN + "\n" + ADMIN_PASSWORD + "\n");
    assertEquals(Main.MAX_LOGIN_PROMPTS, count(failed, "Username: "), failed);
    assertTrue(failed.contains("Login failed"), failed);
    assertFalse(failed.contains("Welcome"), failed);

    // the window lapses, so the three earlier failures no longer count
    clock.set(T0.plus(Duration.ofHours(1)));
    start();
    String retried = run(ADMIN + "\nwrong-a\n" + ADMIN + "\nwrong-b\n"
        + ADMIN + "\n" + ADMIN_PASSWORD + "\nquit\n");
    assertEquals(2, count(retried, "Login rejected."), retried);
    assertTrue(retried.contains("Welcome, " + ADMIN), retried);
  }

  /** What a new process does: empty resolver, storage reopened, stack installed again. */
  private void start() {
    JCustosServiceResolver.resetAll();
    if (storage != null) {
      storage.close();
    }
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    UserDirectoryProvider.setDirectory(new PersistentUserDirectory(
        new EclipseStoreUserDirectoryPersistence(storage.app())));
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (bootstrapToken, configuration) -> token.set(bootstrapToken.value())));
    Main.installSecurity();
  }

  private static String wrongPrompts(int prompts) {
    StringBuilder input = new StringBuilder();
    for (int prompt = 1; prompt <= prompts; prompt++) {
      input.append(ADMIN).append('\n').append("wrong-").append(prompt).append('\n');
    }
    return input.toString();
  }

  private static int count(String text, String needle) {
    int count = 0;
    for (int at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
      count++;
    }
    return count;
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

  /** A clock the test moves forward; read by the login throttle of every start. */
  private static final class MutableClock extends Clock {
    private volatile Instant now;

    private MutableClock(Instant now) {
      this.now = now;
    }

    void set(Instant instant) {
      this.now = instant;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
