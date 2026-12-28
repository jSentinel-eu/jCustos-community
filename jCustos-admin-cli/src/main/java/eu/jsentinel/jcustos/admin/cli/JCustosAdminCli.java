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
package eu.jsentinel.jcustos.admin.cli;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.admin.emergency.ConsolePukOutput;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackend;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackendFactory;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessError;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessService;
import eu.jsentinel.jcustos.admin.emergency.EmergencyGrant;
import eu.jsentinel.jcustos.admin.emergency.FilePukOutput;
import eu.jsentinel.jcustos.admin.emergency.IssuedPuk;
import eu.jsentinel.jcustos.admin.emergency.PukOutput;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptCounter;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher;

import java.io.PrintStream;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;

/**
 * The host command of the emergency access (Architecture-WebAuthn 8.2 of 00.86.00, decision
 * WebAuthn-7 a, S12), working name {@code jcustos-admin}:
 *
 * <pre>
 * jcustos-admin emergency-puk-setup [--tenant ID] [--puk-output console|file --puk-file PATH]
 * jcustos-admin emergency-enrolment --account NAME [--tenant ID] [--puk-input terminal|stdin]
 *                                   [--puk-output console|file --puk-file PATH]
 * </pre>
 *
 * <ul>
 *   <li>{@value #COMMAND_SET_UP} generates the first PUK of the tenant and shows it once.</li>
 *   <li>{@value #COMMAND_ENROLMENT} reads the PUK from the terminal - never from the command
 *       line - and prints a single-use enrolment link of 30 minutes for the named
 *       administrator together with the PUK that replaces the used one.</li>
 * </ul>
 *
 * <p><strong>The PUK is read without echo, or not at all (SC005, since 00.87.00).</strong> By
 * default ({@code --puk-input terminal}) the PUK is read from the console without echo
 * ({@link PukReader#terminal()}). Without a console - under JDK 26 already when standard output
 * is redirected, {@code | tee} or {@code > file} - the command refuses with exit code
 * {@value #EXIT_USAGE} before anything is checked or counted, instead of reading the PUK with
 * the terminal's echo on. Automated runs that pipe the PUK in pass {@code --puk-input stdin}
 * ({@link PukReader#terminalOrStandardInput()}); typed on a terminal, the input is then not
 * hidden. Keep standard output on the terminal and keep the new PUK with
 * {@code --puk-output file --puk-file PATH} (an owner-only file) instead of a redirection: when
 * the PUK goes to the console while standard output is no terminal, the command says so on
 * standard error.</p>
 *
 * <p><strong>Local only.</strong> The command runs on the host, with the operating-system
 * account that owns the application's configuration and data store, and opens no network port.
 * The application's {@link EmergencyAccessBackendFactory} - found through
 * {@link ServiceLoader}, exactly one - opens the same stores the application uses. Before it
 * changes anything, the command checks that the new PUK can be shown
 * ({@link PukOutput#prepare()}); a PUK that cannot be written to its file is shown on the
 * console instead, because a PUK shown nowhere would be lost.</p>
 *
 * <p>Exit codes: {@value #EXIT_OK} done, {@value #EXIT_USAGE} usage error,
 * {@value #EXIT_REFUSED} refused (PUK, account, PUK already set up), {@value #EXIT_THROTTLED}
 * attempt limit, {@value #EXIT_UNAVAILABLE} backend or store unavailable. When the PUK was
 * replaced but no link was issued ({@code emergency/link-failed}), or when it is unknown
 * whether it was replaced ({@code emergency/puk-uncertain}), the new or candidate PUK is shown
 * all the same and the exit code is {@value #EXIT_UNAVAILABLE}. A stored PUK hash the current
 * password pipeline cannot verify ({@code emergency/puk-unverifiable}, SC003) is refused with
 * {@value #EXIT_UNAVAILABLE} as well, without counting a failed attempt.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class JCustosAdminCli implements HasLogger {

  /** Command that sets up the first PUK. */
  public static final String COMMAND_SET_UP = "emergency-puk-setup";
  /** Command that issues an emergency enrolment link. */
  public static final String COMMAND_ENROLMENT = "emergency-enrolment";

  /** Exit code: done. */
  public static final int EXIT_OK = 0;
  /** Exit code: usage error, nothing changed. */
  public static final int EXIT_USAGE = 2;
  /** Exit code: refused. */
  public static final int EXIT_REFUSED = 3;
  /** Exit code: the attempt limit of the host refused. */
  public static final int EXIT_THROTTLED = 4;
  /** Exit code: backend or store unavailable; nothing issued. */
  public static final int EXIT_UNAVAILABLE = 5;

  static final String OPTION_ACCOUNT = "--account";
  static final String OPTION_TENANT = "--tenant";
  static final String OPTION_PUK_OUTPUT = "--puk-output";
  static final String OPTION_PUK_FILE = "--puk-file";
  /** Where {@value #COMMAND_ENROLMENT} reads the PUK from (SC005). */
  static final String OPTION_PUK_INPUT = "--puk-input";
  /* The command that prints the usage, and the values of --puk-output and --puk-input. */
  static final String COMMAND_HELP = "help";
  static final String PUK_OUTPUT_CONSOLE = "console";
  static final String PUK_OUTPUT_FILE = "file";
  static final String PUK_INPUT_TERMINAL = "terminal";
  static final String PUK_INPUT_STDIN = "stdin";
  /** The refusal of every {@code --puk...} option that could carry the PUK; never echoes it. */
  static final String PUK_NOT_ON_COMMAND_LINE =
      "The PUK is never accepted on the command line; the command asks for it.";
  /** SC005: the PUK goes to a standard output that is no terminal. */
  static final String PUK_OUTPUT_REDIRECTED = "Standard output is not a terminal: the new PUK"
      + " is written wherever it is redirected, with the permissions of the shell. Prefer"
      + " --puk-output file --puk-file PATH (an owner-only file).";
  /**
   * SC090 (CWE-598, CWE-532): the enrolment URL of the backend carries the token in its query; the
   * warning does not repeat the URL.
   */
  static final String WARNING_TOKEN_IN_QUERY = "Warning: the enrolment link carries its token in"
      + " the query string (?token=), which reaches the access logs of every proxy and container"
      + " on the way. Let enrolmentUrlOf build the fragment form (#token=) instead.";
  private static final Set<String> OPTIONS = Set.of(OPTION_ACCOUNT, OPTION_TENANT,
      OPTION_PUK_OUTPUT, OPTION_PUK_FILE, OPTION_PUK_INPUT);

  static final String USAGE = String.join(System.lineSeparator(),
      "Usage: jcustos-admin <command> [options]",
      "  " + COMMAND_SET_UP + "   [--tenant ID] [--puk-output console|file --puk-file PATH]",
      "      sets up the first PUK of the emergency access and shows it once",
      "  " + COMMAND_ENROLMENT + "   --account NAME [--tenant ID] [--puk-input terminal|stdin]"
          + " [--puk-output console|file --puk-file PATH]",
      "      issues a single-use enrolment link (30 minutes) for an administrator;",
      "      the PUK is read from the terminal without echo, never from the command line;",
      "      without a terminal (standard output redirected) the command refuses unless",
      "      --puk-input stdin is given, which reads a piped PUK that is not hidden");

  private final EmergencyAccessBackend backend;
  private final PukReader pukReader;
  private final PukReader standardInputReader;
  private final PrintStream out;
  private final PrintStream err;
  private final String host;

  /**
   * A command that reads the PUK with {@code pukReader} whatever {@code --puk-input} says.
   *
   * @param backend   the application's stores and configuration; non-null
   * @param pukReader reads the PUK on the host; non-null
   * @param out       the console for results; non-null
   * @param err       the console for errors and prompts; non-null
   * @param host      the name of this host, for the attempt counter and the audit trail;
   *                  see {@link EmergencyAttemptCounter#requireHost}
   */
  public JCustosAdminCli(EmergencyAccessBackend backend, PukReader pukReader, PrintStream out,
                         PrintStream err, String host) {
    this(backend, pukReader, pukReader, out, err, host);
  }

  /**
   * A command that reads the PUK with {@code pukReader}, or with {@code standardInputReader}
   * when {@code --puk-input stdin} is given (SC005).
   *
   * @param backend             the application's stores and configuration; non-null
   * @param pukReader           reads the PUK on the host by default, as
   *                            {@link PukReader#terminal()} does; non-null
   * @param standardInputReader reads the PUK for {@code --puk-input stdin}, as
   *                            {@link PukReader#terminalOrStandardInput()} does; non-null
   * @param out                 the console for results; non-null
   * @param err                 the console for errors and prompts; non-null
   * @param host                the name of this host; see {@link EmergencyAttemptCounter#requireHost}
   * <p>Experimental like the class.</p>
   * @since 00.87.00
   */
  public JCustosAdminCli(EmergencyAccessBackend backend, PukReader pukReader,
                         PukReader standardInputReader, PrintStream out, PrintStream err,
                         String host) {
    this.backend = Objects.requireNonNull(backend, "backend must not be null");
    this.pukReader = Objects.requireNonNull(pukReader, "pukReader must not be null");
    this.standardInputReader = Objects.requireNonNull(standardInputReader,
        "standardInputReader must not be null");
    this.out = Objects.requireNonNull(out, "out must not be null");
    this.err = Objects.requireNonNull(err, "err must not be null");
    this.host = EmergencyAttemptCounter.requireHost(host);
  }

  /**
   * Runs the command with the application's {@link EmergencyAccessBackendFactory} and exits
   * with its exit code.
   *
   * @param args the command line
   */
  public static void main(String[] args) {
    System.exit(launch(args, ServiceLoader.load(EmergencyAccessBackendFactory.class),
        PukReader.terminal(), PukReader.terminalOrStandardInput(), System.out, System.err,
        localHost()));
  }

  /**
   * Parses the command line, opens the one registered backend, runs the command and closes the
   * backend; {@code pukReader} reads the PUK whatever {@code --puk-input} says.
   *
   * @param args      the command line; non-null
   * @param factories the registered backend factories; exactly one is required
   * @param pukReader reads the PUK; non-null
   * @param out       the console for results; non-null
   * @param err       the console for errors; non-null
   * @param host      the name of this host; non-null
   * @return the exit code
   */
  public static int launch(String[] args, Iterable<EmergencyAccessBackendFactory> factories,
                           PukReader pukReader, PrintStream out, PrintStream err, String host) {
    return launch(args, factories, pukReader, pukReader, out, err, host);
  }

  /**
   * Parses the command line, opens the one registered backend, runs the command and closes the
   * backend (SC005).
   *
   * @param args                the command line; non-null
   * @param factories           the registered backend factories; exactly one is required
   * @param pukReader           reads the PUK by default; non-null
   * @param standardInputReader reads the PUK for {@code --puk-input stdin}; non-null
   * @param out                 the console for results; non-null
   * @param err                 the console for errors; non-null
   * @param host                the name of this host; non-null
   * @return the exit code
   * @since 00.87.00
   */
  public static int launch(String[] args, Iterable<EmergencyAccessBackendFactory> factories,
                           PukReader pukReader, PukReader standardInputReader, PrintStream out,
                           PrintStream err, String host) {
    Objects.requireNonNull(args, "args must not be null");
    Result<Invocation, String> parsed = parse(args);
    if (parsed instanceof Result.Failure<Invocation, String> wrong) {
      err.println(wrong.error());
      err.println(USAGE);
      return EXIT_USAGE;
    }
    if (parsed.getOrThrow().command().equals(COMMAND_HELP)) {
      out.println(USAGE);
      return EXIT_OK;
    }
    List<EmergencyAccessBackendFactory> found = new ArrayList<>();
    try {
      factories.forEach(found::add);
    } catch (RuntimeException | java.util.ServiceConfigurationError loadFailure) {
      err.println("The emergency access backend could not be loaded: "
          + loadFailure.getClass().getName());
      return EXIT_UNAVAILABLE;
    }
    if (found.size() != 1) {
      err.println("Exactly one EmergencyAccessBackendFactory must be registered, found "
          + found.size() + ".");
      return EXIT_UNAVAILABLE;
    }
    Result<EmergencyAccessBackend, String> opened;
    try {
      opened = found.getFirst().open();
    } catch (RuntimeException openFailure) {
      opened = Result.failure(openFailure.getClass().getName());
    }
    if (opened instanceof Result.Failure<EmergencyAccessBackend, String> notOpened) {
      err.println("The emergency access backend could not be opened: " + notOpened.error());
      return EXIT_UNAVAILABLE;
    }
    try (EmergencyAccessBackend backend = opened.getOrThrow()) {
      return new JCustosAdminCli(backend, pukReader, standardInputReader, out, err, host)
          .run(args);
    } catch (Exception closeFailure) {
      err.println("The emergency access backend could not be closed: "
          + closeFailure.getClass().getName());
      return EXIT_UNAVAILABLE;
    }
  }

  /**
   * Runs one command.
   *
   * @param args the command line; non-null
   * @return the exit code
   */
  public int run(String[] args) {
    Result<Invocation, String> parsed = parse(Objects.requireNonNull(args, "args"));
    if (parsed instanceof Result.Failure<Invocation, String> wrong) {
      err.println(wrong.error());
      err.println(USAGE);
      return EXIT_USAGE;
    }
    Invocation invocation = parsed.getOrThrow();
    if (invocation.command().equals(COMMAND_HELP)) {
      out.println(USAGE);
      return EXIT_OK;
    }
    TenantId tenant;
    try {
      tenant = invocation.tenant().map(TenantId::of).orElseGet(backend::defaultTenant);
    } catch (IllegalArgumentException wrongTenant) {
      err.println("The tenant is not valid.");
      return EXIT_USAGE;
    }
    PukOutput output = invocation.pukFile()
        .<PukOutput>map(file -> new FilePukOutput(file, out))
        .orElseGet(() -> new ConsolePukOutput(out));
    Result<Boolean, String> ready = output.prepare();
    if (ready instanceof Result.Failure<Boolean, String> notReady) {
      err.println("The new PUK could not be shown: " + notReady.error());
      return EXIT_USAGE;
    }
    if (invocation.pukFile().isEmpty() && System.console() == null) {
      // SC005: the PUK and the link go wherever standard output was redirected
      err.println(PUK_OUTPUT_REDIRECTED);
    }
    EmergencyAccessService service;
    try {
      service = service();
    } catch (RuntimeException wiringFailure) {
      err.println("The emergency access could not be prepared: "
          + wiringFailure.getClass().getName());
      return EXIT_UNAVAILABLE;
    }
    return invocation.command().equals(COMMAND_SET_UP)
        ? setUp(service, tenant, output)
        : enrol(service, tenant, invocation.account().orElseThrow(),
            invocation.pukFromStandardInput() ? standardInputReader : pukReader, output);
  }

  private EmergencyAccessService service() {
    return new EmergencyAccessService(backend.emergencyAccessStore(), backend.enrolmentLinks(),
        new EmergencyPukHasher(backend.pukHashing()), backend.accounts(),
        backend.securityKeyPolicy(), backend.rpId())
        .withClock(backend.clock())
        // SC011: every record goes to the audit service of the tenant the command acts in
        .withTenantAudit(backend::audit)
        .withAlarm(backend.alarm())
        .withAttemptLimit(backend.attemptLimit());
  }

  private int setUp(EmergencyAccessService service, TenantId tenant, PukOutput output) {
    Result<IssuedPuk, EmergencyAccessError> issued = service.setUpPuk(tenant);
    if (issued instanceof Result.Failure<IssuedPuk, EmergencyAccessError> refused) {
      return refusal(refused.error());
    }
    IssuedPuk puk = issued.getOrThrow();
    try {
      show(puk, output);
    } finally {
      puk.destroy();
    }
    out.println("The emergency access of tenant '" + tenant.value() + "' is set up.");
    return EXIT_OK;
  }

  private int enrol(EmergencyAccessService service, TenantId tenant, String account,
                    PukReader reader, PukOutput output) {
    Result<SecretValue, String> typed = reader.read("PUK of the emergency access: ");
    if (typed instanceof Result.Failure<SecretValue, String> unread) {
      err.println(unread.error());
      return EXIT_USAGE;
    }
    Result<EmergencyGrant, EmergencyAccessError> granted;
    try (SecretValue puk = typed.getOrThrow()) {
      granted = service.issueEmergencyLink(tenant, host, account, puk);
    }
    if (granted instanceof Result.Failure<EmergencyGrant, EmergencyAccessError> refused) {
      int exit = refusal(refused.error());
      Optional<IssuedPuk> mustShow = switch (refused.error()) {
        case EmergencyAccessError.LinkFailed failed -> Optional.of(failed.nextPuk());
        case EmergencyAccessError.PukUncertain uncertain -> Optional.of(uncertain.candidatePuk());
        default -> Optional.empty();
      };
      mustShow.ifPresent(puk -> {
        try {
          show(puk, output);
        } finally {
          puk.destroy();
        }
      });
      return exit;
    }
    EmergencyGrant grant = granted.getOrThrow();
    try {
      char[] token = grant.linkToken().asChars();
      String shown;
      try {
        shown = backend.enrolmentUrlOf(new String(token)).filter(url -> !url.isBlank())
            .orElse(new String(token));
        if (tokenInQuery(shown)) {
          // SC090 (CWE-598): the URL is not repeated - it carries the token
          err.println(WARNING_TOKEN_IN_QUERY);
        }
      } catch (RuntimeException hookFailure) {
        shown = new String(token);
      } finally {
        Arrays.fill(token, '\0');
      }
      out.println();
      out.println("Emergency enrolment link for '" + grant.subject().value() + "'"
          + " - single use, valid until " + grant.expiresAt() + ":");
      out.println("  " + shown);
      out.println("Redeeming it revokes every key, session and token of the account; register "
          + "the security keys the role demands (two for a hardware requirement) at once.");
      show(grant.nextPuk(), output);
      return EXIT_OK;
    } finally {
      grant.destroy();
    }
  }

  /** Shows a PUK; when the chosen output fails, on the console - a PUK must not get lost. */
  private void show(IssuedPuk puk, PukOutput output) {
    Result<String, String> shown = output.emit(puk);
    if (shown instanceof Result.Failure<String, String> failed) {
      err.println("The PUK could not be written (" + failed.error()
          + "); it is shown on the console instead.");
      new ConsolePukOutput(out).emit(puk);
    }
  }

  private int refusal(EmergencyAccessError error) {
    String message = switch (error) {
      case EmergencyAccessError.PukAlreadySet ignored ->
          "A PUK is set up already. A lost PUK can only be replaced in the data store.";
      case EmergencyAccessError.NoPuk ignored ->
          "No PUK is set up; run " + COMMAND_SET_UP + " first.";
      case EmergencyAccessError.Malformed malformed ->
          "The PUK cannot be read (" + malformed.malformation() + "); check the printout.";
      case EmergencyAccessError.PukRejected ignored -> "The PUK was rejected.";
      case EmergencyAccessError.NotEligible ignored ->
          "The account is no administrator with a hardware requirement.";
      case EmergencyAccessError.Throttled throttled ->
          (throttled.lockedOut() ? "This host is locked out" : "Too many attempts")
              + "; try again after " + throttled.retryAt() + ".";
      case EmergencyAccessError.LinkFailed failed ->
          "The PUK was used and replaced, but the enrolment link could not be issued ("
              + failed.detail() + "). The new PUK is shown; run the command again with it.";
      case EmergencyAccessError.PukUncertain uncertain ->
          "The PUK was correct, but it is unknown whether it was replaced (" + uncertain.detail()
              + "). No link was issued. A candidate PUK is shown: keep it beside the old PUK -"
              + " exactly one of the two is in effect - and check the data store.";
      case EmergencyAccessError.Unavailable unavailable ->
          "The emergency access is unavailable: " + unavailable.detail();
      case EmergencyAccessError.PukUnverifiable unverifiable ->
          "The stored PUK hash cannot be verified by the current password pipeline ("
              + unverifiable.reason() + ", pepper key "
              + unverifiable.pepperKeyId().orElse("-") + "). The PUK was not counted. Restore"
              + " the old key or algorithm read-only, or follow 'PUK lost' in the operations"
              + " guide.";
    };
    err.println(error.code() + ": " + message);
    return exitCodeOf(error);
  }

  /**
   * SC090: whether {@code url} carries a {@code token} parameter in its query - before any
   * fragment, which a browser does not send.
   */
  static boolean tokenInQuery(String url) {
    if (url == null) {
      return false;
    }
    int fragment = url.indexOf('#');
    String beforeFragment = fragment < 0 ? url : url.substring(0, fragment);
    int query = beforeFragment.indexOf('?');
    if (query < 0) {
      return false;
    }
    for (String parameter : beforeFragment.substring(query + 1).split("&")) {
      if (parameter.equals("token") || parameter.startsWith("token=")) {
        return true;
      }
    }
    return false;
  }

  /**
   * The exit code of a refusal: {@value #EXIT_THROTTLED} for the attempt limit,
   * {@value #EXIT_UNAVAILABLE} when the store or the link failed, the PUK rotation is
   * uncertain or the stored PUK hash cannot be verified, {@value #EXIT_REFUSED} otherwise. Package-private for the test that holds the
   * operations guide to it.
   */
  static int exitCodeOf(EmergencyAccessError error) {
    return switch (error) {
      case EmergencyAccessError.Throttled ignored -> EXIT_THROTTLED;
      case EmergencyAccessError.Unavailable ignored -> EXIT_UNAVAILABLE;
      case EmergencyAccessError.LinkFailed ignored -> EXIT_UNAVAILABLE;
      case EmergencyAccessError.PukUncertain ignored -> EXIT_UNAVAILABLE;
      case EmergencyAccessError.PukUnverifiable ignored -> EXIT_UNAVAILABLE;
      default -> EXIT_REFUSED;
    };
  }

  // ---------------------------------------------------------------------------------------
  // command line

  /** A parsed command line; {@code pukFromStandardInput} for {@code --puk-input stdin}. */
  record Invocation(String command, Optional<String> account, Optional<String> tenant,
                    Optional<Path> pukFile, boolean pukFromStandardInput) {
  }

  static Result<Invocation, String> parse(String[] args) {
    if (args.length == 0) {
      return Result.failure("No command given.");
    }
    String command = args[0];
    if (command.equals(COMMAND_HELP) || command.equals("--help") || command.equals("-h")) {
      return Result.success(new Invocation(COMMAND_HELP, Optional.empty(), Optional.empty(),
          Optional.empty(), false));
    }
    if (!command.equals(COMMAND_SET_UP) && !command.equals(COMMAND_ENROLMENT)) {
      return Result.failure("Unknown command.");
    }
    Map<String, String> options = new LinkedHashMap<>();
    for (int i = 1; i < args.length; i++) {
      String arg = args[i];
      String name = arg.contains("=") ? arg.substring(0, arg.indexOf('=')) : arg;
      if (name.toLowerCase(java.util.Locale.ROOT).startsWith("--puk")
          && !name.equals(OPTION_PUK_OUTPUT) && !name.equals(OPTION_PUK_FILE)
          && !name.equals(OPTION_PUK_INPUT)) {
        // the value is not echoed: it may be the PUK itself
        return Result.failure(PUK_NOT_ON_COMMAND_LINE);
      }
      if (!OPTIONS.contains(name)) {
        return Result.failure("Unknown option.");
      }
      String value;
      if (arg.contains("=")) {
        value = arg.substring(arg.indexOf('=') + 1);
      } else if (i + 1 < args.length) {
        value = args[++i];
      } else {
        return Result.failure("The option " + name + " needs a value.");
      }
      if (name.equals(OPTION_PUK_INPUT)
          && !(value.equals(PUK_INPUT_TERMINAL) || value.equals(PUK_INPUT_STDIN))) {
        // SC005: --puk-input=<PUK> may be a slip with the real PUK; never echo the value
        return Result.failure(PUK_NOT_ON_COMMAND_LINE);
      }
      if (value.isBlank() || options.putIfAbsent(name, value) != null) {
        return Result.failure("The option " + name + " is empty or given twice.");
      }
    }
    String outputKind = options.getOrDefault(OPTION_PUK_OUTPUT, PUK_OUTPUT_CONSOLE);
    Optional<Path> pukFile = Optional.ofNullable(options.get(OPTION_PUK_FILE)).map(Path::of);
    if (outputKind.equals(PUK_OUTPUT_FILE) != pukFile.isPresent()
        || !(outputKind.equals(PUK_OUTPUT_FILE) || outputKind.equals(PUK_OUTPUT_CONSOLE))) {
      return Result.failure("Use --puk-output console, or --puk-output file with --puk-file.");
    }
    if (options.containsKey(OPTION_PUK_INPUT) && !command.equals(COMMAND_ENROLMENT)) {
      return Result.failure("The option " + OPTION_PUK_INPUT + " is not allowed here.");
    }
    Optional<String> account = Optional.ofNullable(options.get(OPTION_ACCOUNT));
    if (command.equals(COMMAND_ENROLMENT) != account.isPresent()) {
      return Result.failure(command.equals(COMMAND_ENROLMENT)
          ? "The option --account is required." : "The option --account is not allowed here.");
    }
    if (account.isPresent() && (account.get().length()
        > EmergencyAccessService.MAX_ACCOUNT_NAME_LENGTH
        || account.get().chars().anyMatch(Character::isISOControl))) {
      return Result.failure("The account name is not valid.");
    }
    return Result.success(new Invocation(command, account,
        Optional.ofNullable(options.get(OPTION_TENANT)), pukFile,
        PUK_INPUT_STDIN.equals(options.get(OPTION_PUK_INPUT))));
  }

  /** @return the name of this host, {@code localhost} when it cannot be determined */
  static String localHost() {
    try {
      return EmergencyAttemptCounter.requireHost(InetAddress.getLocalHost().getHostName());
    } catch (java.io.IOException | RuntimeException unknown) {
      return "localhost";
    }
  }
}
