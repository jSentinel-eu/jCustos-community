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
package eu.jsentinel.jcustos.demo.standalone;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.dx.diagnostics.JCustosDiagnostics;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneSecurity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.standalone.SecuredProxy;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;

import java.util.Arrays;
import java.util.Optional;
import java.util.ServiceLoader;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * Minimal interactive CLI demonstrating the standalone security
 * adapter. Showcases both enforcement paths side by side:
 *
 * <ul>
 *   <li><b>Runtime / dynamic proxy</b>: {@link LibraryService} is an
 *       interface; {@code SecuredProxy.wrap(LibraryService.class,
 *       impl)} produces a proxy that consults the framework
 *       evaluators on every call.</li>
 *   <li><b>Compile-time / annotation processor</b>:
 *       {@link MemberDirectory} is a concrete class annotated with
 *       {@code @Secured}; the {@code security-processor} module
 *       emits a {@code MemberDirectorySecured} subclass during
 *       compilation, the demo instantiates that subclass, and every
 *       guarded method calls into {@code JCustosEnforcer} before
 *       delegating to {@code super}.</li>
 * </ul>
 *
 * <p>Flow:
 * <ol>
 *   <li>Prompt for username + password.</li>
 *   <li>Authenticate via the SPI-resolved
 *       {@code AuthenticationService}; on success the
 *       {@code StandaloneLoginFlow} binds the subject into the
 *       thread-local {@code SubjectStore}.</li>
 *   <li>Read CLI commands. Both wrappers throw
 *       {@link AccessDeniedException} when an action is not allowed —
 *       the loop catches it and prints a denial message.</li>
 * </ol>
 *
 * <p>Login (SB80, CWE-307): up to {@link #MAX_LOGIN_PROMPTS} attempts per
 * start; a lockout, a shed check or the end of the input ends them at
 * once. The login throttle is the resolver default, an
 * {@code InMemoryLoginAttemptPolicy}: its counters end with the process,
 * and so do the accounts of this demo, so a restart gains an attacker
 * nothing. Accounts that outlive the process need a throttle that does
 * too, such as a {@code StoreBackedLoginAttemptPolicy} over a persistent
 * {@code LoginAttemptStore} - see the {@code demo-jcustos-standalone-persistence}
 * module.
 *
 * <p>Deny-by-default (SL078, JS-SEC-085, CWE-862): {@link #installSecurity()}
 * sets {@code .denyByDefault(true)}, as the skill demos do since SA37. A
 * method of a secured type without a security annotation - one added to
 * {@link LibraryService} and forgotten, say - is refused with
 * {@link AccessDeniedException} ("Denied by default") and audited, instead
 * of running for any caller, signed in or not. A method meant to be open
 * carries {@code @PublicRoute}; today there is none. Until 00.86.00 the demo
 * started without the switch, and in {@code DEVELOPMENT} mode not even the
 * finding {@code authorization/allow-by-omission} said so.
 *
 * <p>Logout (SL092, CWE-778, since 00.87.00): the bootstrap registers a
 * {@link SubjectClearingLogoutService}; {@code loginFlow.logout()} hands every end of the
 * session - {@code quit}, the end of the input, an aborted command loop - to it, and it
 * audits {@code LogoutPerformed}. The start no longer reports {@code logout/missing-service}.
 *
 * <p>Secrets (SL108, CWE-549, CWE-226, since 00.87.00): the login password is read through a
 * {@link SecretPrompt} - on a terminal without echo, into a {@code char[]} that is overwritten
 * after the login. Without a terminal the CLI refuses to read it unless
 * {@code -D}{@value #VISIBLE_SECRET_INPUT_PROPERTY}{@code =true} is set.
 *
 * <p>Mode: {@link #MODE} {@code DEVELOPMENT} is for local try-outs only and not fit for
 * production (SL086); the seed switch depends on it.
 *
 * <p>Run with: {@code mvn -pl demo-standalone exec:java -Dexec.mainClass=...}
 * or just from your IDE.
 */
public final class DemoApp {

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

  /** Login prompts per start; a lockout ends them earlier (SB80). */
  public static final int MAX_LOGIN_PROMPTS = 3;

  private final BufferedReader in;
  private final java.io.PrintStream out;
  private final StandaloneLoginFlow<Credentials, User> loginFlow;
  private final LibraryService library;
  private final MemberDirectory members;
  private final SecretPrompt secrets;

  /**
   * The CLI over {@code in} and {@code out}; the password comes from the terminal without
   * echo, or - with {@value #VISIBLE_SECRET_INPUT_PROPERTY} set - visibly from {@code in}
   * (SL108).
   */
  public DemoApp(BufferedReader in, java.io.PrintStream out) {
    this(in, out, Boolean.getBoolean(VISIBLE_SECRET_INPUT_PROPERTY)
        ? SecretPrompt.terminalOrVisibleInput(in, out)
        : SecretPrompt.terminal(in, out));
  }

  /**
   * The CLI with the given source of secrets (SL108) - tests pass
   * {@link SecretPrompt#visibleInput(BufferedReader, java.io.PrintStream)}.
   *
   * @since 00.87.00
   */
  public DemoApp(BufferedReader in, java.io.PrintStream out, SecretPrompt secrets) {
    this.in = in;
    this.out = out;
    this.secrets = secrets;
    this.loginFlow = new StandaloneLoginFlow<>();
    // Runtime path: dynamic-proxy enforcement on an interface.
    this.library = SecuredProxy.wrap(LibraryService.class, new InMemoryLibraryService());
    // Compile-time path: annotation-processor-generated subclass on a
    // concrete class. Instantiating MemberDirectorySecured wires every
    // guarded method through JCustosEnforcer.
    this.members = new MemberDirectorySecured();
  }

  public static void main(String[] args) throws Exception {
    JCustosRuntime runtime = installSecurity();
    // Startup banner goes through the framework's SLF4J pipeline so the
    // operator can route it like every other log line. The interactive
    // CLI prompts below stay on System.out because they're the program's
    // user interface, not a log stream.
    HasLogger.staticLogger().info("{}", runtime.log());
    printDiagnostics();

    BufferedReader reader = new BufferedReader(
        new InputStreamReader(System.in, StandardCharsets.UTF_8));
    new DemoApp(reader, System.out).run();
  }

  /**
   * Installs the security stack - {@link #main} calls it before the CLI
   * starts, tests call it to run the same chain. Deny-by-default is on
   * (SL078).
   *
   * @return the installed runtime
   * @throws IllegalStateException when the seed switch is set outside
   *         {@code DEVELOPMENT} mode, or no authentication or authorisation
   *         service is registered
   */
  static JCustosRuntime installSecurity() {
    // V00.72 fluent bootstrap. The AuthN/AuthZ services are discovered
    // through @JCustosAutoService and pulled here so the bootstrap can
    // wire them explicitly into JCustosServiceResolver and produce a
    // JCustosRuntime that lists every active service.
    var authn = ServiceLoader.load(
            eu.jsentinel.jcustos.authentication.AuthenticationService.class)
        .findFirst().orElseThrow(() -> new IllegalStateException(
            "No AuthenticationService registered (expected DemoAuthenticationService via @JCustosAutoService)"));
    var authz = ServiceLoader.load(
            eu.jsentinel.jcustos.authorization.api.AuthorizationService.class)
        .findFirst().orElseThrow(() -> new IllegalStateException(
            "No AuthorizationService registered (expected DemoAuthorizationService via @JCustosAutoService)"));

    // V00.73 fluent bootstrap. The .audit(...) sub-builder adds an
    // in-memory RingBuffer + a LoggingAuditSink so the CLI demo's
    // diagnose command can show audit events end-to-end without any
    // additional wiring on the consumer side.
    if (UserDirectory.insecureSeedAccountsRequested() && MODE != JCustosBootstrapMode.DEVELOPMENT) {
      throw new IllegalStateException(UserDirectory.INSECURE_SEED_ACCOUNTS_PROPERTY
          + " is a development switch and is refused in " + MODE + " mode");
    }
    return StandaloneSecurity.bootstrap()
        .mode(MODE)
        // SL078: a method without a security annotation is refused, not open to every caller
        .denyByDefault(true)
        .authentication(authn)
        .authorization(authz)
        .audit(a -> a.ringBuffer(256).logging())
        // SL092: the logout is audited (LogoutPerformed) and logout/missing-service is gone
        .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), User.class))
        .install();
  }

  /** Prints what the diagnostics found - missing or duplicate services, processor entries. */
  private static void printDiagnostics() {
    // Inspect the broader diagnostics surface (DiagnosticContributor SPI).
    var report = JCustosDiagnostics.inspect();
    var processorReport = report.processorReport();
    boolean hasProcessorEntries = !processorReport.wrappers().isEmpty()
        || !processorReport.warnings().isEmpty();
    if (!report.missing().isEmpty() || !report.duplicates().isEmpty()
        || !report.warnings().isEmpty() || hasProcessorEntries) {
      System.out.println("--- JCustosDiagnostics ---");
      report.missing().forEach(m -> System.out.println("  missing: " + m.spi().getSimpleName() + " — " + m.reason()));
      report.duplicates().forEach(d -> System.out.println("  duplicate: " + d.spi().getSimpleName()));
      report.warnings().forEach(w -> System.out.println("  " + w.code() + ": " + w.message()));
      // V00.73: wrapper-index reader now sees the entries the
      // security-processor wrote at compile time.
      processorReport.wrappers().forEach(w -> System.out.println(
          "  wrapper: " + w.sourceType().getName()
              + "\n           -> " + w.generatedType().getName()
              + "\n           methods=" + w.delegatedMethods()));
      processorReport.warnings().forEach(w -> System.out.println(
          "  processor-warning: " + w.code() + ": " + w.message()));
    }
  }

  void run() throws Exception {
    out.println("=== Library CLI ===");
    if (UserDirectory.insecureSeedAccountsRequested()) {
      out.println("Seeded users: admin/admin, librarian/librarian, alice/alice");
    } else {
      out.println("No users yet. For a local try-out restart with -D"
          + UserDirectory.INSECURE_SEED_ACCOUNTS_PROPERTY + "=true (DEVELOPMENT only).");
    }
    // SB80: the throttle is the in-memory default - it ends with the process, as the accounts do.
    out.println("Login lockouts last as long as this process; for accounts that outlive it, "
        + "see demo-jcustos-standalone-persistence.");
    Optional<User> loggedIn = login();
    if (loggedIn.isEmpty()) {
      out.println("Login failed. Goodbye.");
      return;
    }
    User user = loggedIn.get();
    out.println("Welcome, " + user.displayName() + ". Roles: " + user.roles());
    printHelp();
    try {
      loop();
    } finally {
      // SL178 / SL092: reaches the registered LogoutService (listeners, LogoutPerformed), then
      // clears the subject binding and the token slot - on quit, at the end of the input and
      // when the loop is aborted by a failure
      loginFlow.logout();
    }
    out.println("Logged out. Bye.");
  }

  /**
   * Asks up to {@link #MAX_LOGIN_PROMPTS} times (SB80). A rejected
   * attempt asks again; a lockout, a shed check or the end of the input
   * stops at once.
   *
   * @return the logged-in user, or empty when the login failed
   */
  private Optional<User> login() throws java.io.IOException {
    for (int prompt = 0; prompt < MAX_LOGIN_PROMPTS; prompt++) {
      switch (promptLogin()) {
        case LoginStep.LoggedIn(User user) -> {
          return Optional.of(user);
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
    record LoggedIn(User user) implements LoginStep {
    }

    record Retry() implements LoginStep {
    }

    record Stop() implements LoginStep {
    }
  }

  private LoginStep promptLogin() throws java.io.IOException {
    out.print("Username: "); out.flush();
    String username = in.readLine();
    if (username == null) return new LoginStep.Stop();
    // SL108: no echo, no String - the array is overwritten once the login has run
    Result<char[], String> read = secrets.read("Password");
    if (read instanceof Result.Failure<char[], String> failed) {
      if (!SecretPrompt.END_OF_INPUT.equals(failed.error())) {
        out.println(failed.error());
      }
      return new LoginStep.Stop();
    }
    char[] password = read.getOrThrow();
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
        out.println("Account locked. Try again in "
            + l.decision().remaining().toSeconds() + " s.");
        yield new LoginStep.Stop();
      }
    };
  }

  private void printHelp() {
    out.println("""
        Commands:
          list                       -- list books
          borrow <title>             -- borrow a book
          return <title>             -- return a book
          add <title>                -- add a book to the catalog (LIBRARIAN+)
          remove <title>             -- remove a book from the catalog (ADMIN)
          members                    -- list registered members
          invite <name> <email>      -- register/invite a member (LIBRARIAN+)
          remove-member <name>       -- remove a member (ADMIN, audited)
          reset-members              -- drop every member (ADMIN)
          help                       -- this help
          quit                       -- exit
        """);
  }

  private void loop() throws java.io.IOException {
    String line;
    while (true) {
      out.print("> "); out.flush();
      line = in.readLine();
      if (line == null || line.equalsIgnoreCase("quit")) return;
      line = line.trim();
      if (line.isEmpty()) continue;
      String[] parts = line.split("\\s+", 2);
      String cmd = parts[0].toLowerCase();
      String arg = parts.length > 1 ? parts[1] : "";
      try {
        dispatch(cmd, arg);
      } catch (AccessDeniedException denied) {
        out.println("DENIED — " + denied.getMessage());
      } catch (RuntimeException failure) {
        out.println("ERROR — " + failure.getMessage());
      }
    }
  }

  private void dispatch(String cmd, String arg) {
    switch (cmd) {
      case "list" -> library.listBooks().forEach(b -> out.println("  - " + b));
      case "borrow" -> {
        library.borrowBook(arg);
        out.println("OK — borrowed " + arg);
      }
      case "return" -> {
        library.returnBook(arg);
        out.println("OK — returned " + arg);
      }
      case "add" -> {
        library.addBook(arg);
        out.println("OK — added " + arg);
      }
      case "remove" -> {
        library.removeBook(arg);
        out.println("OK — removed " + arg);
      }
      case "members" -> members.listMembers().forEach(m -> out.println("  - " + m));
      case "invite" -> {
        String[] parts = arg.split("\\s+", 2);
        if (parts.length < 2 || parts[0].isEmpty() || parts[1].isEmpty()) {
          out.println("usage: invite <name> <email>");
          return;
        }
        members.addMember(parts[0], parts[1]);
        out.println("OK — invited " + parts[0] + " <" + parts[1] + ">");
      }
      case "remove-member" -> {
        members.removeMember(arg);
        out.println("OK — removed member " + arg);
      }
      case "reset-members" -> {
        members.resetAll();
        out.println("OK — member directory reset");
      }
      case "help" -> printHelp();
      default -> out.println("Unknown command. Try 'help'.");
    }
  }
}
