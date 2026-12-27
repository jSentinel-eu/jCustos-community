package eu.jsentinel.jcustos.demo.skill.standalone;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneSecurity;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.standalone.SecuredProxy;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.services.AuditReader;
import eu.jsentinel.jcustos.demo.skill.standalone.services.DocumentService;
import eu.jsentinel.jcustos.demo.skill.standalone.services.InMemoryDocumentService;
import eu.jsentinel.jcustos.demo.skill.standalone.services.SecurityAuditReader;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.ServiceLoader;

/**
 * Interactive CLI demoing the standalone adapter. Login binds the
 * subject to a thread-local; every command method on
 * {@link DocumentService} is gated by {@code SecuredProxy.wrap(...)},
 * with deny-by-default on.
 *
 * <p>The user directory starts empty; for a local try-out start with
 * {@code -Djcustos.demo.insecure-seed-accounts=true} to get the
 * fixed-password accounts {@code admin/admin} and {@code user/user}
 * (refused outside {@code DEVELOPMENT} mode, JS-SEC-137).
 *
 * <p>Login (SB80, CWE-307): up to {@link #MAX_LOGIN_PROMPTS} attempts per
 * start; a lockout, a shed check or the end of the input ends them at
 * once. The login throttle here is the resolver default, an
 * {@code InMemoryLoginAttemptPolicy}: its counters end with the process,
 * and so do the accounts of this layer, so a restart gains an attacker
 * nothing. Accounts that outlive the process need a throttle that does
 * too — the persistence layer ({@code jcustos-standalone-persistence})
 * contributes one over the framework storage.
 *
 * <p>Mode: {@link #MODE} {@code DEVELOPMENT} is for local try-outs only and not fit
 * for production - findings that refuse the start elsewhere are only warnings here, and
 * the seed switch depends on it. The hardening layer runs {@code STRICT} (SL086).
 * {@link #installSecurity()} refuses a start with an ERROR finding in any mode.
 *
 * <p>Logout (SL092, CWE-778, since 00.87.00): the bootstrap registers a
 * {@link SubjectClearingLogoutService}; {@code loginFlow.logout()} hands every end of
 * the session to it, and it audits {@code LogoutPerformed}.
 *
 * <p>Secrets (SL108, CWE-549, CWE-226, since 00.87.00): the login password is read
 * through a {@link SecretPrompt} - on a terminal without echo, into a {@code char[]}
 * that is overwritten after the login. Without a terminal the CLI refuses to read it
 * unless {@code -D}{@value #VISIBLE_SECRET_INPUT_PROPERTY}{@code =true} is set.
 */
public final class Main implements HasLogger {

  /**
   * Bootstrap mode of this CLI. {@code DEVELOPMENT} is not fit for production (SL086): the
   * findings that refuse the start in {@code STRICT} are only reported here.
   */
  public static final JCustosBootstrapMode MODE = JCustosBootstrapMode.DEVELOPMENT;

  /**
   * System property that allows the password to be read from piped standard input, visibly,
   * when there is no terminal (SL108): {@value}. Unset, the CLI refuses to read a secret
   * without a terminal.
   *
   * @since 00.87.00
   */
  public static final String VISIBLE_SECRET_INPUT_PROPERTY = "jcustos.demo.visible-secret-input";

  /** Message of {@link #requireNoErrors(JCustosRuntime)}, followed by the finding codes. */
  static final String STARTUP_REFUSED = "security bootstrap reported ERROR findings, start refused: ";

  /** Login prompts per start; a lockout ends them earlier (SB80). */
  public static final int MAX_LOGIN_PROMPTS = 3;

  /** The most events the {@code audit} command shows - the newest of the last hour (SL069). */
  public static final int AUDIT_LIMIT = 50;

  private final BufferedReader in;
  private final PrintStream out;
  private final StandaloneLoginFlow<Credentials, User> loginFlow;
  private final DocumentService documents;
  private final AuditReader auditReader;
  private final SecretPrompt secrets;

  /**
   * The CLI over {@code in} and {@code out}; the password comes from the terminal without
   * echo, or - with {@value #VISIBLE_SECRET_INPUT_PROPERTY} set - visibly from {@code in}
   * (SL108).
   */
  public Main(BufferedReader in, PrintStream out) {
    this(in, out, secretPrompt(in, out));
  }

  /**
   * The CLI with the given source of secrets (SL108) - tests pass
   * {@link SecretPrompt#visibleInput(BufferedReader, PrintStream)}.
   *
   * @since 00.87.00
   */
  public Main(BufferedReader in, PrintStream out, SecretPrompt secrets) {
    this.in = in;
    this.out = out;
    this.secrets = secrets;
    this.loginFlow = new StandaloneLoginFlow<>();
    this.documents = SecuredProxy.wrap(DocumentService.class, new InMemoryDocumentService());
    // SL069: audit:read is checked like every document command - by the role table, audited
    this.auditReader = SecuredProxy.wrap(AuditReader.class, new SecurityAuditReader());
  }

  public static void main(String[] args) throws Exception {
    if (InMemoryUserDirectory.insecureSeedAccountsRequested()
        && MODE != JCustosBootstrapMode.DEVELOPMENT) {
      throw new IllegalStateException(InMemoryUserDirectory.INSECURE_SEED_ACCOUNTS_PROPERTY
          + " is a development switch and is refused in " + MODE + " mode");
    }
    installSecurity();
    BufferedReader reader = new BufferedReader(
        new InputStreamReader(System.in, StandardCharsets.UTF_8));
    new Main(reader, System.out).run();
  }

  /**
   * Installs the security stack; {@link #main} calls it before the CLI starts.
   *
   * @return the installed runtime, free of ERROR findings
   * @throws IllegalStateException when the runtime carries an ERROR finding (SL086)
   */
  static JCustosRuntime installSecurity() {
    AuthenticationService<?, ?> authn = ServiceLoader.load(AuthenticationService.class)
        .findFirst().orElseThrow();
    AuthorizationService<?> authz = ServiceLoader.load(AuthorizationService.class)
        .findFirst().orElseThrow();
    JCustosRuntime runtime = eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapBuilder.apply(
        StandaloneSecurity.bootstrap()
            .mode(MODE)
            .denyByDefault(true)
            .authentication(authn)
            .authorization(authz)
            // SL092: the logout is audited (LogoutPerformed) and logout/missing-service is gone
            .logout(logoutService(authn))
    ).install();
    HasLogger.staticLogger().info("{}", runtime.log());
    // SL086: an ERROR refuses the start in every mode, not only where install() throws
    requireNoErrors(runtime);
    return runtime;
  }

  /**
   * Refuses a start with an ERROR finding (SL086). The bootstrap throws in {@code STRICT} on its
   * own; in {@code PRODUCTION} it returns a runtime in the state {@code FAILED}, which must not
   * start either.
   *
   * @param runtime the installed runtime
   * @throws IllegalStateException naming the codes of the ERROR findings
   */
  static void requireNoErrors(JCustosRuntime runtime) {
    List<String> errors = runtime.warnings().stream()
        .filter(warning -> warning.severity() == Severity.ERROR)
        .map(JCustosBootstrapWarning::code)
        .toList();
    if (!errors.isEmpty() || runtime.healthCheck().hasErrors()) {
      throw new IllegalStateException(STARTUP_REFUSED + errors);
    }
  }

  /** SL092: ends the subject's session and audits it as {@code LogoutPerformed}. */
  private static <U> LogoutService logoutService(AuthenticationService<?, U> authn) {
    return new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), authn.subjectType());
  }

  /** SL108: the terminal without echo; visible piped input only when the property allows it. */
  private static SecretPrompt secretPrompt(BufferedReader in, PrintStream out) {
    return Boolean.getBoolean(VISIBLE_SECRET_INPUT_PROPERTY)
        ? SecretPrompt.terminalOrVisibleInput(in, out)
        : SecretPrompt.terminal(in, out);
  }

  void run() throws IOException {
    out.println("=== jCustos Standalone Demo ===");
    if (InMemoryUserDirectory.insecureSeedAccountsRequested()) {
      out.println("Seeded users: admin/admin (full), user/user (doc:list only)");
    } else {
      out.println("No users yet. For a local try-out restart with -D"
          + InMemoryUserDirectory.INSECURE_SEED_ACCOUNTS_PROPERTY + "=true (DEVELOPMENT only).");
    }
    // SB80: the throttle is the in-memory default - it ends with the process, as the accounts do.
    out.println("Login lockouts last as long as this process; for accounts that outlive it, "
        + "use the persistence layer.");
    Optional<User> loggedIn = login();
    if (loggedIn.isEmpty()) {
      out.println("Login failed. Bye.");
      return;
    }
    User subject = loggedIn.get();
    out.println("Welcome, " + subject.name() + " — roles=" + subject.roles());
    printHelp();
    try {
      loop(subject);
    } finally {
      // SL178 / SL092: reaches the registered LogoutService (listeners, LogoutPerformed), then
      // clears the subject binding and the token slot - on quit, at the end of the input and
      // when the loop is aborted by a failure
      loginFlow.logout();
    }
    out.println("Bye.");
  }

  /**
   * Asks up to {@link #MAX_LOGIN_PROMPTS} times (SB80). A rejected
   * attempt asks again; a lockout, a shed check or the end of the input
   * stops at once.
   *
   * @return the logged-in subject, or empty when the login failed
   */
  private Optional<User> login() throws IOException {
    for (int prompt = 0; prompt < MAX_LOGIN_PROMPTS; prompt++) {
      switch (promptLogin()) {
        case LoginStep.LoggedIn(User subject) -> {
          return Optional.of(subject);
        }
        case LoginStep.Retry() -> out.println("Login rejected.");
        case LoginStep.Stop() -> {
          return Optional.empty();
        }
      }
    }
    return Optional.empty();
  }

  /** Outcome of one login prompt. */
  private sealed interface LoginStep {
    record LoggedIn(User subject) implements LoginStep {
    }

    record Retry() implements LoginStep {
    }

    record Stop() implements LoginStep {
    }
  }

  private LoginStep promptLogin() throws IOException {
    out.print("Username: ");
    out.flush();
    String username = in.readLine();
    if (username == null) return new LoginStep.Stop();
    // SL108: no echo, no String - the array is overwritten once the login has run
    char[] password = readSecret("Password");
    if (password == null) return new LoginStep.Stop();
    StandaloneLoginFlow.LoginResult<User> result;
    try {
      result = loginFlow.login(new Credentials(username, password), username);
    } catch (CredentialVerificationUnavailableException shed) {
      // JS-SEC-126: the check was shed under load - nothing was counted; not a wrong password.
      out.println("Login temporarily unavailable. Try again later.");
      return new LoginStep.Stop();
    } finally {
      Arrays.fill(password, '\0');
    }
    // LockedOut is also the answer when the account was locked while the
    // password was being checked (JS-SEC-123): no subject is bound then.
    return switch (result) {
      case StandaloneLoginFlow.LoginResult.Success<User> s -> new LoginStep.LoggedIn(s.subject());
      case StandaloneLoginFlow.LoginResult.Rejected<User> ignored -> new LoginStep.Retry();
      case StandaloneLoginFlow.LoginResult.LockedOut<User> l -> {
        out.println("Locked. Try again in "
            + l.decision().remaining().toSeconds() + " s.");
        yield new LoginStep.Stop();
      }
    };
  }

  /**
   * SL108: one secret through the {@link SecretPrompt}; the caller overwrites it. A refusal
   * (no terminal, input too long) is shown, the end of the input is silent.
   *
   * @return the secret, or {@code null} when none was read
   */
  private char[] readSecret(String label) {
    Result<char[], String> read = secrets.read(label);
    if (read instanceof Result.Failure<char[], String> failed) {
      if (!SecretPrompt.END_OF_INPUT.equals(failed.error())) {
        out.println(failed.error());
      }
      return null;
    }
    return read.getOrThrow();
  }

  private void printHelp() {
    out.println("""
        Commands:
          list             list documents       (doc:list)
          create <title>   create a document    (doc:create)
          delete <title>   delete a document    (doc:delete)
          audit            show latest events   (audit:read)
          whoami           display subject info
          help             this help
          quit             exit
        """);
  }

  private void loop(User subject) throws IOException {
    String line;
    while (true) {
      out.print("> ");
      out.flush();
      line = in.readLine();
      if (line == null || line.equalsIgnoreCase("quit")) return;
      line = line.trim();
      if (line.isEmpty()) continue;
      String[] parts = line.split("\\s+", 2);
      String cmd = parts[0].toLowerCase();
      String arg = parts.length > 1 ? parts[1] : "";
      try {
        dispatch(subject, cmd, arg);
      } catch (AccessDeniedException denied) {
        out.println("DENIED — " + denied.getMessage());
      } catch (RuntimeException failure) {
        out.println("ERROR — " + failure.getMessage());
      }
    }
  }

  private void dispatch(User subject, String cmd, String arg) {
    switch (cmd) {
      case "list" -> documents.list().forEach(d -> out.println("  - " + d));
      case "create" -> {
        documents.create(arg);
        out.println("OK — created " + arg);
      }
      case "delete" -> {
        documents.delete(arg);
        out.println("OK — deleted " + arg);
      }
      case "audit" -> {
        // SL069: the proxy checks audit:read; a refusal reaches the catch in loop()
        for (AuditEvent event : auditReader.recent(AUDIT_LIMIT)) {
          out.println("  " + event.timestamp() + " " + event.getClass().getSimpleName());
        }
      }
      case "whoami" -> out.println("id=" + subject.id()
          + " name=" + subject.name() + " roles=" + subject.roles());
      case "help" -> printHelp();
      default -> out.println("Unknown. Try 'help'.");
    }
  }
}
