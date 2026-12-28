package eu.jsentinel.jcustos.demo.skill.standalone;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bootstrap.CreateInitialAdminCommand;
import eu.jsentinel.jcustos.bootstrap.InitialAdminCreationResult;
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
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.storage.AppStoragePaths;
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
 * Persistence-layer replacement for the standalone CLI. Opens the
 * Eclipse-Store backend before login, wires the audit + session
 * stores into the bootstrap chain, and routes the user through the
 * setup-token flow on first start.
 *
 * <p>Login (SB80, CWE-307): up to {@link #MAX_LOGIN_PROMPTS} attempts per
 * start; a lockout, a shed check or the end of the input ends them at
 * once. The login throttle counts in the framework storage
 * ({@code PersistenceBootstrapExtension#loginAttemptPolicy()}), so
 * failures and lockouts carry over to the next start — a CLI that is
 * started once per guess is locked out like one that asks repeatedly.
 *
 * <p>Mode (SL086, CWE-1188, since 00.87.00): the CLI starts in {@link #MODE}
 * {@code STRICT}, so a finding of severity ERROR - a {@code NoopLoginAttemptPolicy}
 * registered later, a missing logout service - refuses the start
 * ({@code JCustosBootstrapException}). {@link #installSecurity()} checks the
 * returned runtime as well and refuses a start with an ERROR in any mode, so
 * switching {@link #MODE} to {@code PRODUCTION} does not turn the refusal into a
 * log line. Until 00.87.00 the reference ran in {@code DEVELOPMENT}, where those
 * findings are only warnings, and started whatever the bootstrap reported.
 *
 * <p>Logout (SL092, CWE-778, since 00.87.00): the bootstrap registers a
 * {@link SubjectClearingLogoutService}. {@code loginFlow.logout()} hands every end
 * of the session - {@code quit}, the end of the input, an aborted command loop -
 * to it, and it audits {@code LogoutPerformed}; {@code logout/missing-service} is
 * no longer reported.
 *
 * <p>Secrets (SL108, CWE-549, CWE-226, since 00.87.00): the bootstrap token, the
 * first administrator's password and the login password are read through a
 * {@link SecretPrompt} - on a terminal without echo, into a {@code char[]} that is
 * overwritten after use. Without a terminal (input piped in) the CLI refuses to
 * read a secret unless {@code -D}{@value #VISIBLE_SECRET_INPUT_PROPERTY}{@code =true}
 * is set; the label then says that the input is visible.
 */
public final class Main implements HasLogger {

  /**
   * Bootstrap mode of this CLI: {@code STRICT} (SL086) - an ERROR finding refuses the start.
   * Until 00.87.00 {@code DEVELOPMENT}.
   */
  public static final JCustosBootstrapMode MODE = JCustosBootstrapMode.STRICT;

  /**
   * System property that allows secrets to be read from piped standard input, visibly, when
   * there is no terminal (SL108): {@value}. Unset, the CLI refuses to read a secret without a
   * terminal.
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
   * The CLI over {@code in} and {@code out}; secrets come from the terminal without echo, or -
   * with {@value #VISIBLE_SECRET_INPUT_PROPERTY} set - visibly from {@code in} (SL108).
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
    installSecurity();
    BufferedReader reader = new BufferedReader(
        new InputStreamReader(System.in, StandardCharsets.UTF_8));
    new Main(reader, System.out).run();
  }

  /**
   * Installs the security stack; {@link #main} calls it before the CLI starts.
   *
   * @return the installed runtime, free of ERROR findings
   * @throws eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException when the
   *         {@code STRICT} bootstrap refuses the start
   * @throws IllegalStateException when the runtime carries an ERROR finding (SL086)
   */
  static JCustosRuntime installSecurity() {
    // SL096: a relative storage base is refused in PRODUCTION and STRICT, warned about otherwise
    AppStoragePaths.requireSafeBaseDir(MODE);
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
    // After install(): the first administrator is hashed with the configured pipeline.
    BootstrapWiring.instance();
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
    out.println("=== jCustos Standalone Demo (persistence) ===");
    if (BootstrapWiring.instance().stateService().bootstrapRequired()) {
      out.println("System uninitialised — running setup.");
      if (!runSetup()) {
        out.println("Setup failed. Bye.");
        return;
      }
    }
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

  /** Returns true iff the bootstrap succeeded. */
  private boolean runSetup() throws IOException {
    // SL081: the token is only in the file - the console and the log carry its path at most
    out.println("Bootstrap token (read it from "
        + BootstrapWiring.DEFAULT_TOKEN_FILE.toAbsolutePath() + "):");
    // SL108: neither the token nor the password is echoed or kept as a String of the CLI
    char[] token = readSecret("Token");
    if (token == null) return false;
    InitialAdminCreationResult result;
    try {
      out.print("Admin username: ");
      out.flush();
      String username = in.readLine();
      if (username == null) return false;
      char[] password = readSecret("Admin password");
      if (password == null) return false;
      result = createInitialAdmin(token, username, password);
    } finally {
      // the token also when the input ends before the password was read
      Arrays.fill(token, '\0');
    }
    return switch (result) {
      case InitialAdminCreationResult.Created created -> {
        out.println("Created admin " + created.username() + ".");
        yield true;
      }
      case InitialAdminCreationResult.AlreadyInitialized ignored -> true;
      case InitialAdminCreationResult.InvalidBootstrapToken ignored -> {
        out.println("Invalid token.");
        yield false;
      }
      case InitialAdminCreationResult.PasswordPolicyViolation policy -> {
        out.println("Password policy: " + policy.reason());
        yield false;
      }
      case InitialAdminCreationResult.InvalidUsername invalid -> {
        out.println("Invalid username: " + invalid.reason());
        yield false;
      }
      case InitialAdminCreationResult.InternalError ignored -> {
        out.println("Internal error.");
        yield false;
      }
    };
  }

  /**
   * Creates the first administrator from the secrets the set-up read (SL108) and overwrites both
   * arrays before it returns, whatever the outcome - also when the policy refuses the password or
   * the token is wrong. {@code CreateInitialAdminCommand} takes the one-time token as a
   * {@code String}; it is spent by this call.
   *
   * @param token    the one-time bootstrap token as entered; overwritten
   * @param username the administrator's user name
   * @param password the administrator's password as entered; overwritten
   * @return the outcome of the set-up
   */
  static InitialAdminCreationResult createInitialAdmin(char[] token, String username,
                                                       char[] password) {
    try {
      return BootstrapWiring.instance().bootstrapService()
          .createInitialAdmin(new CreateInitialAdminCommand(
              new String(token), username, password, null, null));
    } finally {
      Arrays.fill(token, '\0');
      Arrays.fill(password, '\0');
    }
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
      // SL108: the password lives only as long as the login takes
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
    out.println("Commands: list, create <title>, delete <title>, audit, whoami, help, quit");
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
        out.println("OK");
      }
      case "delete" -> {
        documents.delete(arg);
        out.println("OK");
      }
      case "audit" -> {
        // SL069: the proxy checks audit:read; a refusal reaches the catch in loop()
        for (AuditEvent event : auditReader.recent(AUDIT_LIMIT)) {
          out.println("  " + event.timestamp() + " " + event.getClass().getSimpleName());
        }
      }
      case "whoami" -> out.println("id=" + subject.id() + " name=" + subject.name()
          + " roles=" + subject.roles());
      case "help" -> printHelp();
      default -> out.println("Unknown.");
    }
  }
}
