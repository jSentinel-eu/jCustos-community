package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.EnumSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Drives the layer-1 standalone CLI through {@link Main#run()} with the real
 * security stack: login outcomes (JS-SEC-123/126), the login prompts and the
 * process-scoped throttle (SB80), deny-by-default and the seed switch (JS-SEC-137).
 */
class StandaloneSkillDemoTest {

  private static InMemoryUserDirectory directory;

  @BeforeAll
  static void install() {
    directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(directory);
    Main.installSecurity();
    directory.seedInsecureDemoAccounts();
  }

  @AfterAll
  static void reset() {
    UserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("A seeded user logs in; deny-by-default and the permission checks hold")
  void loginAndPermissionChecks() throws IOException {
    String out = run("user\nuser\nlist\ncreate notes\nquit\n");
    assertTrue(out.contains("Welcome, Regular User"), out);
    assertTrue(out.contains("DENIED"), "user lacks doc:create: " + out);
  }

  @Test
  @DisplayName("SL178: the audit contains LogoutPerformed after loginFlow.logout() on quit")
  void logoutIsAudited() throws IOException {
    long before = logoutEvents();
    String out = run("user\nuser\nquit\n");
    assertTrue(out.contains("Welcome, Regular User"), out);
    assertEquals(before + 1, logoutEvents(), "one LogoutPerformed per logout");

    long afterLogout = logoutEvents();
    run("nobody-logout\nguess\n");
    assertEquals(afterLogout, logoutEvents(), "a failed login ends without a logout event");
  }

  @Test
  @DisplayName("JS-SEC-126: a shed verification is 'try again later' and counts as no failure")
  void shedVerificationIsTryAgainLater() throws Exception {
    KdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(1, Duration.ofMillis(20)));
    InMemoryUserDirectory shedding = new InMemoryUserDirectory(
        PasswordHashingServices.defaults(Pbkdf2Defaults.referencePolicy(), limiter));
    shedding.addUser("judy-shed", "Judy-pass-2026",
        new User(77L, "Judy", EnumSet.of(AuthorizationRole.USER)));
    UserDirectoryProvider.setDirectory(shedding);
    try {
      KdfExecutionLimiter.Lease held = limiter.acquire().orElseThrow();
      try {
        for (int i = 0; i < 6; i++) {
          String out = run("judy-shed\nJudy-pass-2026\nquit\n");
          assertTrue(out.contains("Login temporarily unavailable"), out);
        }
      } finally {
        held.close();
      }
      // Six shed attempts counted as failures would have locked the key (threshold 5).
      assertTrue(run("judy-shed\nJudy-pass-2026\nquit\n").contains("Welcome, Judy"));
    } finally {
      UserDirectoryProvider.setDirectory(directory);
    }
  }

  @Test
  @DisplayName("JS-SEC-124 / SB80: the in-memory throttle locks within one process only; a lockout ends the prompts at once")
  void inProcessLockoutEndsThePrompts() throws IOException {
    // The runs share the JVM and with it the resolver's in-memory counters - a real restart of
    // this layer would begin at zero, as its accounts do (SB80).
    String first = run(wrongPrompts("nobody-lockout", Main.MAX_LOGIN_PROMPTS));
    assertEquals(Main.MAX_LOGIN_PROMPTS, count(first, "Username: "), first);
    assertFalse(first.contains("Locked"), first);

    String second = run(wrongPrompts("nobody-lockout", Main.MAX_LOGIN_PROMPTS));
    assertTrue(second.contains("Locked. Try again in"), "failures 4 and 5 lock: " + second);

    String third = run(wrongPrompts("nobody-lockout", Main.MAX_LOGIN_PROMPTS));
    assertEquals(1, count(third, "Username: "), "a lockout ends the prompts: " + third);
    assertTrue(third.contains("Locked. Try again in"), third);
    assertTrue(third.contains("Login failed"), third);
  }

  @Test
  @DisplayName("SB80: one run asks up to three times; a correct password on a later prompt logs in")
  void promptsWithinOneRun() throws IOException {
    directory.addUser("kim-prompts", "Kim-pass-2026",
        new User(78L, "Kim", EnumSet.of(AuthorizationRole.USER)));
    String failed = run(wrongPrompts("kim-prompts", Main.MAX_LOGIN_PROMPTS)
        + "kim-prompts\nKim-pass-2026\n");
    assertEquals(Main.MAX_LOGIN_PROMPTS, count(failed, "Username: "), failed);
    assertTrue(failed.contains("Login failed"), failed);
    assertFalse(failed.contains("Welcome"), failed);

    String retried = run("kim-prompts\nwrong-a\nkim-prompts\nKim-pass-2026\nquit\n");
    assertEquals(1, count(retried, "Login rejected."), retried);
    assertTrue(retried.contains("Welcome, Kim"), retried);
  }

  @Test
  @DisplayName("SB80: the banner says that lockouts last as long as the process")
  void bannerNamesTheProcessScope() throws IOException {
    assertTrue(run("").contains("Login lockouts last as long as this process"));
  }

  @Test
  @DisplayName("JS-SEC-137: without the development switch the directory has no fixed-password accounts")
  void noSeedAccountsByDefault() {
    assertFalse(InMemoryUserDirectory.insecureSeedAccountsRequested());
    UserDirectoryProvider.reset();
    try {
      assertEquals(0L, UserDirectoryProvider.directory().all().count());
    } finally {
      UserDirectoryProvider.setDirectory(directory);
    }
  }

  /** SL178: the {@code LogoutPerformed} events the installed audit service retains. */
  private static long logoutEvents() {
    return JCustosServiceResolver.securityAuditService()
        .query(AuditQuery.ofType(LogoutPerformed.class)).size();
  }

  private static String wrongPrompts(String username, int prompts) {
    StringBuilder input = new StringBuilder();
    for (int prompt = 1; prompt <= prompts; prompt++) {
      input.append(username).append('\n').append("guess-").append(prompt).append('\n');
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
}
