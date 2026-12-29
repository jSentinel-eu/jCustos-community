/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.abuse;

import eu.jsentinel.jcustos.audit.AuditEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC182 (CWE-778, CWE-1059, decision SC182-D1): the credential playbooks and the traceability
 * matrix treat {@link AbusePatternMonitor} as what it is - a building block the integrator wires.
 * Until 00.87.00 {@code reset-abuse.md} named its signal as the first trigger and checklist item,
 * {@code audit-review-checklist.md} correlated {@code AbusePatternSignal} audit events that no
 * component publishes, and the matrix marked the detectors as an implemented control.
 *
 * <p>The documentation is read from the repository; whether an audit event for abuse patterns
 * exists is read from the permitted subclasses of {@link AuditEvent}, so the test turns over by
 * itself once such an event is delivered (option (b) of SC182-D1) and the playbooks have to be
 * rewritten for it.</p>
 */
@DisplayName("SC182 - the playbooks do not rely on abuse-pattern signals nobody publishes")
class CredentialPlaybookConsistencyTest {

  private static final Path CREDENTIALS = Path.of("../docs/security/credentials");
  private static final List<String> PLAYBOOKS = List.of(
      "playbooks/reset-abuse.md", "playbooks/audit-review-checklist.md");
  private static final Pattern MONITOR = Pattern.compile("AbusePattern(Monitor|Signal)\\b");
  /** The caveat every mention carries: the integrator wires the monitor. */
  private static final String CAVEAT = "integrator";
  /** A list item or a heading starts a new block; so does a blank line. */
  private static final Pattern BLOCK_START = Pattern.compile("^\\s*([-*]|\\d+\\.|#+)\\s.*");

  private static boolean abusePatternAuditEventExists() {
    return Arrays.stream(AuditEvent.class.getPermittedSubclasses())
        .anyMatch(type -> type.getSimpleName().startsWith("AbusePattern"));
  }

  /** The bullets, numbered items and paragraphs of a Markdown file, each joined to one text. */
  static List<String> blocks(Path file) throws IOException {
    List<String> blocks = new ArrayList<>();
    StringBuilder current = new StringBuilder();
    for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
      if (line.isBlank() || BLOCK_START.matcher(line).matches()) {
        if (!current.isEmpty()) {
          blocks.add(current.toString());
          current.setLength(0);
        }
      }
      if (!line.isBlank()) {
        current.append(line.strip()).append(' ');
      }
    }
    if (!current.isEmpty()) {
      blocks.add(current.toString());
    }
    return blocks;
  }

  @Test
  @DisplayName("no audit event for abuse patterns exists, so the playbooks must keep the caveat")
  void noAbusePatternAuditEvent() {
    assertFalse(abusePatternAuditEventExists(), "an abuse-pattern audit event is delivered now:"
        + " rewrite the triggers of reset-abuse.md, step 4 of audit-review-checklist.md and"
        + " PWH-K2 of traceability-matrix.md for it, then this test");
  }

  @Test
  @DisplayName("every block of the playbooks that names the monitor or its signal says that the integrator wires it")
  void everyMentionCarriesTheCaveat() throws IOException {
    List<String> offending = new ArrayList<>();
    int mentions = 0;
    for (String playbook : PLAYBOOKS) {
      for (String block : blocks(CREDENTIALS.resolve(playbook))) {
        if (MONITOR.matcher(block).find()) {
          mentions++;
          if (!block.contains(CAVEAT)) {
            offending.add(playbook + ": " + block);
          }
        }
      }
    }
    assertTrue(mentions >= 4, "the playbooks still name the monitor where it matters: " + mentions);
    assertEquals(List.of(), offending);
  }

  @Test
  @DisplayName("the reset-abuse trigger list starts with an event jCustos publishes, not with the monitor")
  void firstTriggerIsAPublishedEvent() throws IOException {
    List<String> blocks = blocks(CREDENTIALS.resolve("playbooks/reset-abuse.md"));
    int trigger = blocks.indexOf(blocks.stream().filter(b -> b.startsWith("## Trigger"))
        .findFirst().orElseThrow());
    String first = blocks.get(trigger + 1);
    assertFalse(MONITOR.matcher(first).find(), first);
    assertTrue(first.contains("PasswordResetRejected"), first);
  }

  @Test
  @DisplayName("PWH-K2 is marked as a building block the integrator wires, not as an implemented control")
  void matrixRowSaysBuildingBlock() throws IOException {
    String row = Files.readAllLines(CREDENTIALS.resolve("standards/traceability-matrix.md"),
            StandardCharsets.UTF_8).stream()
        .filter(line -> line.startsWith("| PWH-K2 "))
        .findFirst().orElseThrow();
    assertEquals("🔌", row.split("\\|")[3].strip(), row);
    assertFalse(row.contains("✅"), row);
    assertTrue(row.contains(CAVEAT) && row.contains("SC182"), row);
    String gaps = Files.readString(CREDENTIALS.resolve("standards/gaps.md"),
        StandardCharsets.UTF_8);
    assertTrue(gaps.contains("| Abuse-pattern monitor |") && gaps.contains("SC182"),
        "gaps.md names the unwired monitor under the documented limitations");
  }
}
