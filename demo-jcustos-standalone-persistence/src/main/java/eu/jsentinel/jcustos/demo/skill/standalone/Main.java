package eu.jsentinel.jcustos.demo.skill.standalone;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.bootstrap.CreateInitialAdminCommand;
import eu.jsentinel.jcustos.bootstrap.InitialAdminCreationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneSecurity;
import eu.jsentinel.jcustos.standalone.SecuredProxy;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.Credentials;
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
 */
public final class Main implements HasLogger {

  /** Bootstrap mode of this CLI. */
  public static final JCustosBootstrapMode MODE = JCustosBootstrapMode.DEVELOPMENT;

  /** Login prompts per start; a lockout ends them earlier (SB80). */
  public static final int MAX_LOGIN_PROMPTS = 3;

  /** The most events the {@code audit} command shows - the newest of the last hour (SL069). */
  public static final int AUDIT_LIMIT = 50;

  private final BufferedReader in;
  private final PrintStream out;
  private final StandaloneLoginFlow<Credentials, User> loginFlow;
  private final DocumentService documents;
  private final AuditReader auditReader;

  public Main(BufferedReader in, PrintStream out) {
    this.in = in;
    this.out = out;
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

  /** Installs the security stack; {@link #main} calls it before the CLI starts. */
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
    ).install();
    HasLogger.staticLogger().info("{}", runtime.log());
    // After install(): the first administrator is hashed with the configured pipeline.
    BootstrapWiring.instance();
    return runtime;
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
    loop(subject);
    // SL178: reaches the registered LogoutService (listeners, LogoutPerformed), then clears
    // the subject binding and the token slot
    loginFlow.logout();
    out.println("Bye.");
  }

  /** Returns true iff the bootstrap succeeded. */
  private boolean runSetup() throws IOException {
    out.println("Bootstrap token (look at " + BootstrapWiring.DEFAULT_TOKEN_FILE
        + " or the startup log):");
    out.print("Token: ");
    out.flush();
    String token = in.readLine();
    out.print("Admin username: ");
    out.flush();
    String username = in.readLine();
    out.print("Admin password: ");
    out.flush();
    String password = in.readLine();
    if (token == null || username == null || password == null) return false;
    InitialAdminCreationResult result = BootstrapWiring.instance().bootstrapService()
        .createInitialAdmin(new CreateInitialAdminCommand(
            token, username, password.toCharArray(), null, null));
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
    out.print("Password: ");
    out.flush();
    String password = in.readLine();
    if (password == null) return new LoginStep.Stop();
    StandaloneLoginFlow.LoginResult<User> result;
    try {
      result = loginFlow.login(new Credentials(username, password), username);
    } catch (CredentialVerificationUnavailableException shed) {
      // JS-SEC-126: the check was shed under load - nothing was counted; not a wrong password.
      out.println("Login temporarily unavailable. Try again later.");
      return new LoginStep.Stop();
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
