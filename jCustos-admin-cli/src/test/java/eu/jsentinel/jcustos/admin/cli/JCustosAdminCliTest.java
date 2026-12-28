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

import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackend;
import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackendFactory;
import eu.jsentinel.jcustos.admin.emergency.FaultInjection;
import eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend;
import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.audit.EmergencyAccessRedeemed;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EmergencyKeyRevocation;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentPasswordCheck;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentRedemptionError;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.RedeemedEnrolment;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * S12 (00.86.00; Architecture-WebAuthn 8.2): the host command end to end - set-up, PUK read on
 * the host and never from the command line, the 30-minute link redeemed by the application
 * (keys and sessions revoked, Alarm audit), the PUK output after the BootstrapTokenOutput
 * pattern, and no PUK or link token in the log. Real stores, real KDF (Argon2id in one test),
 * real ServiceLoader. No mocks.
 */
@DisplayName("S12 - JCustosAdminCli")
class JCustosAdminCliTest {

  static final Pattern PUK = Pattern.compile("([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}");
  static final Pattern LINK = Pattern.compile("https://login\\.example\\.com/enrolment#token=(\\S+)");
  static final TenantId TENANT = TenantId.DEFAULT;

  @TempDir
  Path data;

  EmergencyTestBackend backend;
  final ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
  final ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
  final PrintStream out = new PrintStream(outBytes, true, StandardCharsets.UTF_8);
  final PrintStream err = new PrintStream(errBytes, true, StandardCharsets.UTF_8);
  final AtomicInteger reads = new AtomicInteger();
  String typedPuk = "";

  @BeforeEach
  void setUp() {
    backend = new EmergencyTestBackend(data.resolve("data")).administrator("root")
        .account("editor", Set.of(EmergencyTestBackend.EDITOR),
            Set.of(EmergencyTestBackend.ADMINISTRATION));
  }

  @AfterEach
  void tearDown() {
    TestBackendFactory.next = null;
  }

  JCustosAdminCli cli() {
    return cli(backend);
  }

  JCustosAdminCli cli(EmergencyAccessBackend over) {
    PukReader reader = prompt -> {
      reads.incrementAndGet();
      return PukReader.from(new ByteArrayInputStream(
          (typedPuk + "\n").getBytes(StandardCharsets.UTF_8)), err).read(prompt);
    };
    return new JCustosAdminCli(over, reader, out, err, EmergencyTestBackend.HOST);
  }

  int run(String... args) {
    return cli().run(args);
  }

  String out() {
    return outBytes.toString(StandardCharsets.UTF_8);
  }

  String err() {
    return errBytes.toString(StandardCharsets.UTF_8);
  }

  static String lastPuk(String text) {
    Matcher matcher = PUK.matcher(text);
    String last = null;
    while (matcher.find()) {
      last = matcher.group();
    }
    if (last == null) {
      throw new AssertionError("no PUK in: " + text);
    }
    return last;
  }

  String setUpPuk() {
    assertEquals(JCustosAdminCli.EXIT_OK, run(JCustosAdminCli.COMMAND_SET_UP));
    return lastPuk(out());
  }

  @Nested
  @DisplayName("command line")
  class CommandLine {

    @Test
    @DisplayName("help, a missing and an unknown command")
    void usage() {
      assertEquals(JCustosAdminCli.EXIT_OK, run("help"));
      assertTrue(out().contains(JCustosAdminCli.COMMAND_ENROLMENT));
      assertEquals(JCustosAdminCli.EXIT_USAGE, run());
      assertEquals(JCustosAdminCli.EXIT_USAGE, run("reset-everything"));
      assertEquals(JCustosAdminCli.EXIT_USAGE, run(JCustosAdminCli.COMMAND_ENROLMENT));
      assertEquals(JCustosAdminCli.EXIT_USAGE,
          run(JCustosAdminCli.COMMAND_SET_UP, "--account", "root"));
      assertEquals(JCustosAdminCli.EXIT_USAGE,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root", "--puk-output", "file"));
      assertEquals(JCustosAdminCli.EXIT_USAGE,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root", "--host", "x"));
    }

    @Test
    @DisplayName("the PUK is never taken from the command line, and the value is not echoed")
    void pukNotOnCommandLine() {
      String puk = setUpPuk();
      outBytes.reset();
      for (String[] args : List.of(
          new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root", "--puk", puk},
          new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root", "--puk=" + puk},
          new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root", "--PUK=" + puk})) {
        assertEquals(JCustosAdminCli.EXIT_USAGE, run(args));
      }
      assertEquals(0, reads.get());
      assertTrue(err().contains("never accepted on the command line"));
      assertFalse(err().contains(puk));
      assertTrue(backend.store.counter(TENANT, EmergencyTestBackend.HOST).isEmpty());
      assertTrue(backend.audit.of(EmergencyAccessIssued.class).isEmpty());
    }

    @Test
    @DisplayName("SC005: --puk-input takes terminal or stdin only, and a PUK given there is not echoed")
    void pukInputNeverCarriesThePuk() {
      String puk = setUpPuk();
      outBytes.reset();
      for (String[] args : List.of(
          new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root",
              "--puk-input=" + puk},
          new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root",
              "--puk-input", puk},
          new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root",
              "--puk-input=SYNTHETIC-PUK-0000-1111"},
          new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root",
              "--puk-input", "SYNTHETIC-PUK-0000-1111"})) {
        assertEquals(JCustosAdminCli.EXIT_USAGE, run(args));
      }
      assertEquals(0, reads.get());
      assertTrue(err().contains("never accepted on the command line"));
      assertFalse(err().contains(puk));
      assertFalse(err().contains("SYNTHETIC-PUK-0000-1111"));
      assertTrue(backend.store.counter(TENANT, EmergencyTestBackend.HOST).isEmpty());
      assertTrue(backend.audit.of(EmergencyAccessIssued.class).isEmpty());
    }

    @Test
    @DisplayName("SC005: --puk-input is an option of emergency-enrolment only")
    void pukInputOnlyForEnrolment() {
      assertEquals(JCustosAdminCli.EXIT_USAGE,
          run(JCustosAdminCli.COMMAND_SET_UP, "--puk-input", "stdin"));
      assertTrue(err().contains("--puk-input is not allowed here"), err());
      assertTrue(backend.store.findPuk(TENANT).isEmpty());
      assertTrue(JCustosAdminCli.USAGE.contains(JCustosAdminCli.OPTION_PUK_INPUT));
    }
  }

  @Nested
  @DisplayName("SC005 - no console")
  class NoConsole {

    final AtomicInteger stdinReads = new AtomicInteger();

    /** The readers main wires, with the console absent as under a redirected standard output. */
    JCustosAdminCli cliWithoutConsole(String piped) {
      PukReader terminal = new TerminalPukReader(() -> null,
          new ByteArrayInputStream((piped + "\n").getBytes(StandardCharsets.UTF_8)), err, false);
      PukReader standardInput = prompt -> {
        stdinReads.incrementAndGet();
        return new TerminalPukReader(() -> null,
            new ByteArrayInputStream((piped + "\n").getBytes(StandardCharsets.UTF_8)), err, true)
            .read(prompt);
      };
      return new JCustosAdminCli(backend, terminal, standardInput, out, err,
          EmergencyTestBackend.HOST);
    }

    @Test
    @DisplayName("by default the enrolment refuses before anything is checked or counted")
    void refusesWithoutConsole() {
      String puk = setUpPuk();
      outBytes.reset();
      assertEquals(JCustosAdminCli.EXIT_USAGE, cliWithoutConsole(puk)
          .run(new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"}));
      assertTrue(err().contains("no terminal for a hidden prompt"), err());
      assertFalse(err().contains(puk));
      assertFalse(out().contains(puk));
      assertEquals(0, stdinReads.get());
      assertTrue(backend.store.counter(TENANT, EmergencyTestBackend.HOST).isEmpty());
      assertTrue(backend.audit.of(EmergencyAccessIssued.class).isEmpty());
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation(),
          "the PUK is neither used nor replaced");
      assertEquals(JCustosAdminCli.EXIT_USAGE, cliWithoutConsole(puk).run(new String[]{
          JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root", "--puk-input", "terminal"}));
      assertEquals(0, stdinReads.get());
    }

    @Test
    @DisplayName("with --puk-input stdin a piped PUK issues the link, after the notice")
    void pipedPukWithStandardInput() {
      String puk = setUpPuk();
      outBytes.reset();
      assertEquals(JCustosAdminCli.EXIT_OK, cliWithoutConsole(puk).run(new String[]{
          JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root", "--puk-input", "stdin"}),
          err());
      assertEquals(1, stdinReads.get());
      assertTrue(err().contains(PukReader.NOT_HIDDEN_NOTICE), err());
      assertTrue(LINK.matcher(out()).find(), out());
      assertFalse(lastPuk(out()).equals(puk), "the used PUK is replaced");
      assertEquals(1, backend.audit.of(EmergencyAccessIssued.class).size());
    }

    @Test
    @DisplayName("a PUK shown on a standard output that is no terminal is pointed out")
    void redirectedOutputIsPointedOut() {
      assumeTrue(System.console() == null, "only meaningful without a console, as under Maven");
      setUpPuk();
      assertTrue(err().contains(JCustosAdminCli.PUK_OUTPUT_REDIRECTED), err());
      errBytes.reset();
      assertEquals(JCustosAdminCli.EXIT_REFUSED, run(JCustosAdminCli.COMMAND_SET_UP,
          "--puk-output", "file", "--puk-file", data.resolve("puk.txt").toString()));
      assertFalse(err().contains(JCustosAdminCli.PUK_OUTPUT_REDIRECTED),
          "an owner-only file needs no hint");
    }
  }

  @Nested
  @DisplayName("set-up")
  class SetUp {

    @Test
    @DisplayName("on the console: the PUK in a banner with the custody instructions, once")
    void console() {
      String puk = setUpPuk();
      assertTrue(out().contains("keep it offline"));
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation());
      assertEquals(JCustosAdminCli.EXIT_REFUSED, run(JCustosAdminCli.COMMAND_SET_UP));
      assertTrue(err().contains("emergency/puk-already-set"));
      assertFalse(Files.exists(data.resolve("puk.txt")));
      assertTrue(PUK.matcher(puk).matches());
    }

    @Test
    @DisplayName("into a file: owner-only, only the path on the console")
    void file() throws IOException {
      Path file = data.resolve("puk.txt");
      assertEquals(JCustosAdminCli.EXIT_OK, run(JCustosAdminCli.COMMAND_SET_UP,
          "--puk-output", "file", "--puk-file", file.toString()));
      String content = Files.readString(file, StandardCharsets.UTF_8);
      String puk = lastPuk(content);
      assertFalse(out().contains(puk), "the console shows the path, not the PUK");
      assertTrue(out().contains(file.toAbsolutePath().toString()));
      assertTrue(content.contains("keep it offline"));
      if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
        assertEquals("rw-------",
            PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
      }
    }

    @Test
    @DisplayName("an existing PUK file is never overwritten, and nothing is set up then")
    void existingFile() throws IOException {
      Path file = data.resolve("puk.txt");
      Files.writeString(file, "keep me");
      assertEquals(JCustosAdminCli.EXIT_USAGE, run(JCustosAdminCli.COMMAND_SET_UP,
          "--puk-output", "file", "--puk-file", file.toString()));
      assertEquals("keep me", Files.readString(file));
      assertTrue(backend.store.findPuk(TENANT).isEmpty());
    }
  }

  @Nested
  @DisplayName("emergency enrolment")
  class Enrolment {

    final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
    final List<String> revoked = new ArrayList<>();
    int keyCounter;

    /** The application's side: the redemption of the enrolment page. */
    EnrolmentLinkRedemption application() {
      return new EnrolmentLinkRedemption(backend.links,
          SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
              .clock(backend.clock).auditService(backend.audit).build(),
          new InMemorySecurityKeyAccountStateStore(), EnrolmentPasswordCheck.noPasswords(),
          EmergencyTestBackend.RP_ID)
          .withClock(backend.clock)
          .withAudit(backend.audit)
          .withChangeListener((username, cause, at) -> revoked.add(username + ":" + cause))
          .withEmergencyRevocation(EmergencyKeyRevocation.over(keys))
          .withStepUp(new StoreBackedStepUpService(new InMemoryAuthenticationAssuranceStore()))
          .withoutRecoveryCodes();
    }

    void hardwareKey(SubjectId subject) {
      int number = ++keyCounter;
      byte[] publicKey = new byte[77];
      Arrays.fill(publicKey, (byte) number);
      keys.add(new WebAuthnCredentialRecord(TENANT, subject, EmergencyTestBackend.RP_ID,
          new CredentialId(("key-" + number).getBytes(StandardCharsets.US_ASCII)),
          UserHandle.random(new SecureRandom()), publicKey, 0,
          Optional.of(EmergencyTestBackend.NITROKEY), Set.of(KeyTransport.USB), "packed",
          AttestationTrust.TRUSTED_ANCHOR, Optional.of(true), true, false, false,
          "key " + number, KeyStatus.ACTIVE, backend.clock.instant(), Optional.empty(), 0L))
          .getOrThrow();
    }

    String enrol(String puk) {
      typedPuk = puk;
      outBytes.reset();
      assertEquals(JCustosAdminCli.EXIT_OK,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"), err());
      return out();
    }

    static String token(String output) {
      Matcher matcher = LINK.matcher(output);
      assertTrue(matcher.find(), output);
      return java.net.URLDecoder.decode(matcher.group(1), java.nio.charset.StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("the link redeems once within 30 minutes, revokes all keys and sessions, "
        + "and the next PUK is shown")
    void endToEnd() {
      hardwareKey(SubjectId.of("root"));
      hardwareKey(SubjectId.of("root"));
      String puk = setUpPuk();

      String output = enrol(puk);
      String token = token(output);
      String next = lastPuk(output);
      assertFalse(next.equals(puk));
      // SC090: the fragment form of the backend raises no warning
      assertFalse(err().contains(JCustosAdminCli.WARNING_TOKEN_IN_QUERY), err());
      assertTrue(output.contains("valid until "
          + EmergencyTestBackend.T0.plus(Duration.ofMinutes(30))));
      assertEquals(1, reads.get());

      backend.clock.advance(Duration.ofMinutes(29));
      RedeemedEnrolment redeemed = application().redeem(TENANT, SecretValue.ofString(token),
          Optional.empty(), "198.51.100.1", "session-1").getOrThrow();
      assertEquals(SubjectId.of("root"), redeemed.subject());
      assertEquals(List.of(), keys.listFor(TENANT, SubjectId.of("root"),
          EmergencyTestBackend.RP_ID));
      assertEquals(2, backend.audit.of(EmergencyAccessRedeemed.class).getFirst().revokedKeys());
      assertEquals(List.of("root:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET),
          revoked);
      var replay = application().redeem(TENANT, SecretValue.ofString(token), Optional.empty(),
          "198.51.100.1", "session-2");
      assertTrue(replay.isFailure());
      assertInstanceOf(EnrolmentRedemptionError.Rejected.class,
          ((com.svenruppert.functional.result.Result.Failure<RedeemedEnrolment,
              EnrolmentRedemptionError>) replay).error());
      assertEquals(EmergencyAccessRejected.Reason.LINK_ALREADY_USED,
          backend.audit.of(EmergencyAccessRejected.class).getLast().reason());

      // the old PUK is used up, its successor works
      typedPuk = puk;
      assertEquals(JCustosAdminCli.EXIT_REFUSED,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"));
      assertTrue(err().contains("emergency/puk-rejected"));
      backend.clock.advance(Duration.ofHours(1));
      token(enrol(next));
    }

    @Test
    @DisplayName("after 30 minutes the link is refused and the refusal is an alarm")
    void expiresAfterThirtyMinutes() {
      String puk = setUpPuk();
      String token = token(enrol(puk));
      backend.clock.advance(Duration.ofMinutes(30));
      assertTrue(application().redeem(TENANT, SecretValue.ofString(token), Optional.empty(),
          "198.51.100.1", "session-1").isFailure());
      assertEquals(EmergencyAccessRejected.Reason.LINK_EXPIRED,
          backend.audit.of(EmergencyAccessRejected.class).getLast().reason());
    }

    @Test
    @DisplayName("refusals map to exit codes: wrong PUK, not eligible, throttled")
    void exitCodes() {
      String puk = setUpPuk();
      typedPuk = lastPuk(new String(eu.jsentinel.jcustos.credential.webauthn.emergency
          .EmergencyPukFormat.generate(new SecureRandom()).asChars()));
      assertEquals(JCustosAdminCli.EXIT_REFUSED,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"));
      typedPuk = puk;
      assertEquals(JCustosAdminCli.EXIT_REFUSED,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "editor"));
      assertTrue(err().contains("emergency/not-eligible"));
      assertEquals(JCustosAdminCli.EXIT_OK,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"));
      assertEquals(JCustosAdminCli.EXIT_THROTTLED,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"));
      assertTrue(err().contains("emergency/throttled"));
      typedPuk = "";
      assertEquals(JCustosAdminCli.EXIT_USAGE,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"));
    }

    @Test
    @DisplayName("a PUK that may have been replaced is shown although no link was issued (exit 5)")
    void uncertainPukIsShown() {
      String puk = setUpPuk();
      AtomicBoolean replaced = new AtomicBoolean();
      EmergencyAccessStore flaky = FaultInjection.intercept(EmergencyAccessStore.class,
          backend.store, (method, args, proceed) -> switch (method.getName()) {
            case "replacePuk" -> {
              proceed.call();
              replaced.set(true);
              throw new IllegalStateException("store failed while writing");
            }
            case "findPuk" -> {
              if (replaced.get()) {
                throw new IllegalStateException("store failed while reading");
              }
              yield proceed.call();
            }
            default -> proceed.call();
          });
      EmergencyAccessBackend faulty = FaultInjection.intercept(EmergencyAccessBackend.class,
          backend, (method, args, proceed) -> method.getName().equals("emergencyAccessStore")
              ? flaky : proceed.call());
      typedPuk = puk;
      outBytes.reset();

      assertEquals(JCustosAdminCli.EXIT_UNAVAILABLE,
          cli(faulty).run(new String[]{JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"}));

      assertTrue(err().contains("emergency/puk-uncertain"), err());
      String candidate = lastPuk(out());
      assertFalse(LINK.matcher(out()).find(), "no link was issued");
      assertEquals(EmergencyAccessRejected.Reason.PUK_UNCERTAIN,
          backend.audit.of(EmergencyAccessRejected.class).getLast().reason());
      enrol(candidate);
    }

    @Test
    @DisplayName("the next PUK goes into an owner-only file when asked")
    void nextPukToFile() throws IOException {
      String puk = setUpPuk();
      Path file = data.resolve("next-puk.txt");
      typedPuk = puk;
      outBytes.reset();
      assertEquals(JCustosAdminCli.EXIT_OK, run(JCustosAdminCli.COMMAND_ENROLMENT,
          "--account", "root", "--puk-output=file", "--puk-file=" + file));
      String next = lastPuk(Files.readString(file));
      assertFalse(out().contains(next));
      token(out());
    }

    @Test
    @DisplayName("neither the PUK, the next PUK nor the link token reaches the log")
    void nothingSecretInTheLog() {
      PrintStream original = System.err;
      ByteArrayOutputStream log = new ByteArrayOutputStream();
      String puk;
      String output;
      try {
        System.setErr(new PrintStream(log, true, StandardCharsets.UTF_8));
        puk = setUpPuk();
        typedPuk = lastPuk(new String(eu.jsentinel.jcustos.credential.webauthn.emergency
            .EmergencyPukFormat.generate(new SecureRandom()).asChars()));
        run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root");
        output = enrol(puk);
      } finally {
        System.setErr(original);
      }
      String logged = log.toString(StandardCharsets.UTF_8);
      assertTrue(logged.contains("emergency/access-issued"), logged);
      assertTrue(logged.contains("emergency/access-rejected"), logged);
      for (String secret : List.of(puk, puk.replace("-", ""), token(output), lastPuk(output),
          lastPuk(output).replace("-", ""))) {
        assertFalse(logged.contains(secret), "a secret reached the log");
      }
    }
  }

  @Nested
  @DisplayName("launch")
  class Launch {

    @Test
    @DisplayName("the registered factory is found through ServiceLoader and the backend closed")
    void serviceLoader() {
      TestBackendFactory.next = backend;
      int exit = JCustosAdminCli.launch(new String[]{JCustosAdminCli.COMMAND_SET_UP},
          ServiceLoader.load(EmergencyAccessBackendFactory.class), prompt -> {
            throw new AssertionError("no PUK is read for the set-up");
          }, out, err, EmergencyTestBackend.HOST);
      assertEquals(JCustosAdminCli.EXIT_OK, exit, err());
      assertTrue(backend.closed);
      assertTrue(backend.store.findPuk(TENANT).isPresent());
    }

    @Test
    @DisplayName("no factory, two factories or a failing one: unavailable, nothing changed")
    void wrongFactories() {
      String[] args = {JCustosAdminCli.COMMAND_SET_UP};
      PukReader none = prompt -> {
        throw new AssertionError();
      };
      assertEquals(JCustosAdminCli.EXIT_UNAVAILABLE,
          JCustosAdminCli.launch(args, List.of(), none, out, err, "h"));
      EmergencyAccessBackendFactory factory = new TestBackendFactory();
      assertEquals(JCustosAdminCli.EXIT_UNAVAILABLE,
          JCustosAdminCli.launch(args, List.of(factory, factory), none, out, err, "h"));
      TestBackendFactory.next = null;
      assertEquals(JCustosAdminCli.EXIT_UNAVAILABLE,
          JCustosAdminCli.launch(args, List.of(factory), none, out, err, "h"));
      assertTrue(backend.store.findPuk(TENANT).isEmpty());
      assertEquals(JCustosAdminCli.EXIT_USAGE,
          JCustosAdminCli.launch(new String[]{"bogus"}, List.of(), none, out, err, "h"),
          "the command line is checked before any backend is opened");
    }

    @Test
    @DisplayName("the PUK is hashed with Argon2id when the application configures it")
    void argon2id() throws IOException {
      backend = new EmergencyTestBackend(data.resolve("argon"),
          BouncyCastleHashingServices.modern())
          .administrator("root");
      String puk = setUpPuk();
      String stored = Files.readString(data.resolve("argon").resolve(
          "emergency-access.properties"));
      assertTrue(stored.contains("Argon2id"), "the PUK hash is an Argon2id envelope");
      assertTrue(stored.contains("EMERGENCY_PUK"));
      typedPuk = puk;
      assertEquals(JCustosAdminCli.EXIT_OK,
          run(JCustosAdminCli.COMMAND_ENROLMENT, "--account", "root"), err());
    }
  }
}
