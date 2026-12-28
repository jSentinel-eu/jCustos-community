/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.credential.compromised;

import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL041 and SL042: the candidate is folded and stripped like the entries, a list reports what it
 * loaded, an entry may start with {@code #} - escaped, or in a raw list - and a screen over an
 * empty list says so. Real loader, real files in a {@link TempDir}, the slf4j-simple output on
 * {@code System.err} captured. Synthetic lists only.
 */
@DisplayName("Password blocklists — stripped candidates, load report, # entries, empty-list warning")
class LocalBlocklistHardeningTest {

  @TempDir
  Path dir;

  /**
   * SC044: the list mode set explicitly ({@code 0644}), so that the umask of the host does not
   * decide whether the trust rules of {@code fromFile} accept the file.
   */
  private static Path listMode(Path file) throws IOException {
    if (Files.exists(file)
        && Files.getFileAttributeView(file, PosixFileAttributeView.class) != null) {
      Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
    }
    return file;
  }

  private static boolean listed(CompromisedPasswordChecker checker, String candidate) {
    return checker.check(SecretValue.ofString(candidate))
        instanceof CompromisedPasswordResult.Pwned;
  }

  @Test
  @DisplayName("SL041: surrounding whitespace of the candidate is stripped - file, lines and constructor")
  void candidateIsStripped() throws IOException {
    Path file = dir.resolve("list.txt");
    Files.writeString(file, "password\n", StandardCharsets.UTF_8);
    List<CompromisedPasswordChecker> checkers = List.of(
        LocalBlocklistCompromisedPasswordChecker.fromFile(listMode(file)),
        LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.of("password")),
        new LocalBlocklistCompromisedPasswordChecker(List.of("password")));
    for (CompromisedPasswordChecker checker : checkers) {
      assertTrue(listed(checker, "password "), "trailing space");
      assertTrue(listed(checker, " password"), "leading space");
      assertTrue(listed(checker, "\tPassword "), "tab and case");
      assertTrue(listed(checker, "password\u00A0"), "a no-break space NFKC folds into a space");
      assertTrue(listed(checker, "\uFF50\uFF41\uFF53\uFF53\uFF57\uFF4F\uFF52\uFF44 "),
          "full width with a trailing space");
      assertFalse(listed(checker, "pass word"), "inner whitespace stays significant");
      assertFalse(listed(checker, "password1"));
    }
  }

  @Test
  @DisplayName("SL041: an entry padded with no-break spaces is stripped after the folding")
  void entryIsStrippedAfterFolding() {
    LocalBlocklistCompromisedPasswordChecker checker =
        LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.of("\u00A0letmein\u00A0", "x"));
    assertTrue(listed(checker, "letmein"));
    assertEquals(2, checker.size());
  }

  @Test
  @DisplayName("SL042: \\# escapes a leading #, '# 1lover' stays a comment; rawLines() reads every line")
  void hashEntries() throws IOException {
    Path file = dir.resolve("hash.txt");
    Files.writeString(file, "\\#1lover\n# 1lover\n#2secret\nplain\n", StandardCharsets.UTF_8);

    LocalBlocklistCompromisedPasswordChecker standard =
        LocalBlocklistCompromisedPasswordChecker.fromFile(listMode(file));
    assertTrue(listed(standard, "#1lover"), "the escaped line is an entry with a #");
    assertFalse(listed(standard, "\\#1lover"), "the backslash is not part of the entry");
    assertFalse(listed(standard, "# 1lover"), "a comment is no entry");
    assertFalse(listed(standard, "#2secret"), "a plain # line is a comment");
    assertEquals(2, standard.size());

    Path raw = dir.resolve("raw.txt");
    Files.writeString(raw, "#1lover\n\n#2secret\n\\#3\n", StandardCharsets.UTF_8);
    LocalBlocklistCompromisedPasswordChecker rawList =
        LocalBlocklistCompromisedPasswordChecker.fromFile(listMode(raw),
            BlocklistLoadOptions.defaults().rawLines());
    assertTrue(listed(rawList, "#1lover"));
    assertTrue(listed(rawList, "#2secret"));
    assertTrue(listed(rawList, "\\#3"), "no escape in a raw list");
    assertEquals(3, rawList.size());

    LocalBlocklistCompromisedPasswordChecker rawLines =
        LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.of("#1lover"),
            BlocklistLoadOptions.defaults().rawLines());
    assertTrue(listed(rawLines, "#1lover"));
  }

  @Test
  @DisplayName("SL042: every load reports its counts at INFO and never a line")
  void loadReport() throws Exception {
    Path file = dir.resolve("report.txt");
    Files.writeString(file, "password\nPassword\n# Kommentar\n\nsecret-entry-x\n",
        StandardCharsets.UTF_8);
    String log = captureStdErr(() -> LocalBlocklistCompromisedPasswordChecker.fromFile(listMode(file)));
    assertTrue(log.contains("blocklist/loaded: 2 entries from 5 lines (1 comments, 1 blank)"),
        log);
    assertFalse(log.contains("secret-entry-x"), "no entry may reach the log");
    assertFalse(log.contains("Kommentar"), "no comment may reach the log");

    String lines = captureStdErr(() -> LocalBlocklistCompromisedPasswordChecker.fromLines(
        Stream.of("a-entry", "# c", "", "b-entry")));
    assertTrue(lines.contains("blocklist/loaded: 2 entries from 4 lines (1 comments, 1 blank)"),
        lines);
  }

  @Test
  @DisplayName("SL042: a screen over an empty list warns once - alone and inside a composite")
  void screenWarnsAboutAnEmptyList() throws Exception {
    LocalBlocklistCompromisedPasswordChecker empty =
        LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.empty(),
            BlocklistLoadOptions.defaults().allowEmpty());
    String alone = captureStdErr(() ->
        new CompromisedPasswordScreen(empty, CompromisedPasswordPolicy.failClosed()));
    assertEquals(1, count(alone, CompromisedPasswordScreen.BLOCKLIST_EMPTY), alone);

    CompositeCompromisedPasswordChecker composite = CompositeCompromisedPasswordChecker.of(
        CheckFailurePolicy.BLOCK, empty, password -> CompromisedPasswordResult.Clean.INSTANCE);
    String inside = captureStdErr(() ->
        new CompromisedPasswordScreen(composite, CompromisedPasswordPolicy.failClosed()));
    assertEquals(1, count(inside, "credential/compromised-blocklist-empty"), inside);

    LocalBlocklistCompromisedPasswordChecker filled =
        LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.of("password"));
    String none = captureStdErr(() ->
        new CompromisedPasswordScreen(filled, CompromisedPasswordPolicy.failClosed()));
    assertEquals(0, count(none, CompromisedPasswordScreen.BLOCKLIST_EMPTY), none);
    String disabled = captureStdErr(() ->
        new CompromisedPasswordScreen(empty, CompromisedPasswordPolicy.disabled()));
    assertEquals(0, count(disabled, CompromisedPasswordScreen.BLOCKLIST_EMPTY),
        "an inactive screen asks no checker: " + disabled);
    assertEquals(CompromisedPasswordScreen.Outcome.ACCEPTED,
        new CompromisedPasswordScreen(empty, CompromisedPasswordPolicy.failClosed())
            .screen(SecretValue.ofString("password")));
  }

  @Test
  @DisplayName("BlocklistLoadOptions: immutable, defaults recognise comments and refuse an empty list")
  void options() {
    BlocklistLoadOptions defaults = BlocklistLoadOptions.defaults();
    assertFalse(defaults.isEmptyAllowed());
    assertFalse(defaults.isRaw());
    BlocklistLoadOptions both = defaults.allowEmpty().rawLines();
    assertTrue(both.isEmptyAllowed());
    assertTrue(both.isRaw());
    assertFalse(defaults.isRaw(), "the defaults are unchanged");
    assertEquals(both, BlocklistLoadOptions.defaults().rawLines().allowEmpty());
    assertEquals(both.hashCode(), BlocklistLoadOptions.defaults().rawLines().allowEmpty().hashCode());
    assertInstanceOf(String.class, both.toString());
  }

  static int count(String log, String key) {
    int found = 0;
    for (int at = log.indexOf(key); at >= 0; at = log.indexOf(key, at + key.length())) {
      found++;
    }
    return found;
  }

  static String captureStdErr(Callable<?> action) throws Exception {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.call();
      return buffer.toString(StandardCharsets.UTF_8);
    } finally {
      System.setErr(original);
    }
  }
}
