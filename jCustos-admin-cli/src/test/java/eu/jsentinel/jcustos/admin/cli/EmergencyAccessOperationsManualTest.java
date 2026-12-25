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

import eu.jsentinel.jcustos.admin.emergency.EmergencyAccessError;
import eu.jsentinel.jcustos.admin.emergency.IssuedPuk;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptLimit;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S13 (V00.86.00): the operations guide {@code docs/operations/second-factors.md} describes the
 * host command as it is - its commands and options, every exit code with the codes of the
 * refusals that lead to it, and the attempt limit.
 *
 * <p>An operator runs the command in the worst moment, when the last administrator is locked
 * out; a guide that names a command, an option or an exit code the command does not have costs
 * the attempts the limit allows. The names, exit codes and refusal codes are read from the
 * command and from {@link EmergencyAccessError}, so a change to either fails this test until the
 * guide follows.</p>
 */
@DisplayName("S13 — the operations guide describes jcustos-admin as it is")
class EmergencyAccessOperationsManualTest {

  private static final Path GUIDE = Path.of("docs", "operations", "second-factors.md");

  @Test
  @DisplayName("both commands appear with every option they accept")
  void commandsAndOptionsAreDocumented() throws IOException {
    String guide = guide();
    for (String command : List.of(JCustosAdminCli.COMMAND_SET_UP, JCustosAdminCli.COMMAND_ENROLMENT)) {
      String line = lineStartingWith(guide, "jcustos-admin " + command);
      for (String option : List.of(JCustosAdminCli.OPTION_TENANT, JCustosAdminCli.OPTION_PUK_OUTPUT,
          JCustosAdminCli.OPTION_PUK_FILE)) {
        assertTrue(line.contains(option), command + " lacks " + option + " in: " + line);
      }
    }
    assertTrue(lineStartingWith(guide, "jcustos-admin " + JCustosAdminCli.COMMAND_ENROLMENT)
        .contains(JCustosAdminCli.OPTION_ACCOUNT + " NAME"), "emergency-enrolment names --account");
    assertTrue(JCustosAdminCli.USAGE.contains(JCustosAdminCli.COMMAND_SET_UP)
        && JCustosAdminCli.USAGE.contains(JCustosAdminCli.COMMAND_ENROLMENT));
  }

  @Test
  @DisplayName("SC005: the guide warns against a redirected standard output and names --puk-input")
  void redirectedStandardOutputIsDocumented() throws IOException {
    String guide = guide();
    String enrolment = lineStartingWith(guide, "jcustos-admin " + JCustosAdminCli.COMMAND_ENROLMENT);
    assertTrue(enrolment.contains(JCustosAdminCli.OPTION_PUK_INPUT + " "
            + JCustosAdminCli.PUK_INPUT_TERMINAL + "|" + JCustosAdminCli.PUK_INPUT_STDIN),
        "emergency-enrolment names --puk-input terminal|stdin in: " + enrolment);
    assertTrue(guide.contains("**Do not redirect standard output**"),
        "the guide warns against | tee and > file");
    assertTrue(guide.contains("`" + JCustosAdminCli.OPTION_PUK_INPUT + " "
        + JCustosAdminCli.PUK_INPUT_STDIN + "`"), "the guide explains --puk-input stdin");
    assertTrue(guide.contains("no terminal for a hidden prompt")
        && PukReader.NO_TERMINAL.startsWith("no terminal for a hidden prompt"),
        "the guide quotes the refusal the reader answers");
  }

  @Test
  @DisplayName("every exit code is a row of the table, with the refusal codes that lead to it")
  void exitCodesAndRefusalsAreDocumented() throws IOException {
    String guide = guide();
    Map<Integer, List<String>> expected = new TreeMap<>();
    expected.put(JCustosAdminCli.EXIT_OK, List.of());
    expected.put(JCustosAdminCli.EXIT_USAGE, List.of());
    expected.put(JCustosAdminCli.EXIT_REFUSED, List.of());
    expected.put(JCustosAdminCli.EXIT_THROTTLED, List.of());
    expected.put(JCustosAdminCli.EXIT_UNAVAILABLE, List.of());
    for (EmergencyAccessError error : errors()) {
      List<String> codes = new ArrayList<>(expected.get(exitCodeOf(error)));
      codes.add(error.code());
      expected.put(exitCodeOf(error), codes);
    }
    List<String> offences = new ArrayList<>();
    for (Map.Entry<Integer, List<String>> entry : expected.entrySet()) {
      String row = lineStartingWith(guide, "| `" + entry.getKey() + "` |");
      for (String code : entry.getValue()) {
        if (!row.contains("`" + code + "`")) {
          offences.add("exit code " + entry.getKey() + " lacks `" + code + "`");
        }
      }
    }
    assertEquals(List.of(), offences);
  }

  @Test
  @DisplayName("the attempt limit the guide states is EmergencyAttemptLimit.DEFAULT")
  void attemptLimitIsDocumented() throws IOException {
    String guide = guide();
    EmergencyAttemptLimit limit = EmergencyAttemptLimit.DEFAULT;
    assertEquals(Duration.ofHours(1), limit.window());
    assertEquals(Duration.ofHours(24), limit.lockout());
    assertTrue(guide.contains("At most " + limit.maxAttemptsPerWindow() + " attempts per hour and host; "
            + limit.maxConsecutiveFailures() + " wrong PUKs in a row lock the command for 24"),
        "the guide states the default attempt limit");
  }

  /** One sample of every variant of {@link EmergencyAccessError}; checked against the hierarchy. */
  private static List<EmergencyAccessError> errors() {
    IssuedPuk puk = new IssuedPuk(TenantId.DEFAULT, EmergencyPukFormat.generate(new SecureRandom()), 2,
        Instant.parse("2026-12-14T09:00:00Z"));
    List<EmergencyAccessError> samples = List.of(
        new EmergencyAccessError.PukAlreadySet(),
        new EmergencyAccessError.NoPuk(),
        new EmergencyAccessError.Malformed(EmergencyPukFormat.Malformation.INVALID_CHARACTER),
        new EmergencyAccessError.PukRejected(),
        new EmergencyAccessError.NotEligible(),
        new EmergencyAccessError.Throttled(Instant.parse("2026-12-14T10:00:00Z"), false),
        new EmergencyAccessError.LinkFailed(puk, "store refused"),
        new EmergencyAccessError.PukUncertain(puk, "store failed"),
        new EmergencyAccessError.Unavailable("store failed"),
        new EmergencyAccessError.PukUnverifiable(
            InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY, Optional.of("k1")));
    Set<Class<?>> sampled = new HashSet<>();
    samples.forEach(sample -> sampled.add(sample.getClass()));
    assertEquals(Set.of(EmergencyAccessError.class.getPermittedSubclasses()), sampled,
        "a variant of EmergencyAccessError has no sample");
    return samples;
  }

  private static int exitCodeOf(EmergencyAccessError error) {
    return JCustosAdminCli.exitCodeOf(error);
  }

  private static String lineStartingWith(String text, String start) {
    for (String line : text.split("\n")) {
      if (line.startsWith(start)) {
        return line;
      }
    }
    throw new AssertionError("no line of " + GUIDE + " starts with " + start);
  }

  private static String guide() throws IOException {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("FEATURES.md")) && Files.isRegularFile(dir.resolve(GUIDE))) {
        return Files.readString(dir.resolve(GUIDE));
      }
    }
    throw new AssertionError(GUIDE + " not found above " + Path.of("").toAbsolutePath());
  }
}
