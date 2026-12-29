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
package eu.jsentinel.jcustos.credential.input;

import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordPolicy;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC170, SC171 (CWE-1059, CWE-521): the credential standards mappings cite ASVS 4.0.3 and
 * NIST SP 800-63B-3 by the numbers and with the meanings of the standards, and the defaults they
 * state are those of the code. Up to 00.86.00 several ASVS rows carried the text of another
 * requirement under their number (2.1.7 "k-anonymity", 2.4.1 "pepper required", 2.10.1 "API keys
 * first-class"), the NIST mapping cited sections that do not exist (6.1.2.4, 6.1.5, 7.1.1 "audit",
 * 8.1.1 to 8.1.6), and real gaps - the breach check at login, the 128-character bound, the pepper
 * left off by default - were marked as met.
 *
 * <p>The requirement lists come from the standards' texts and live in
 * {@code src/test/resources/standards}; every number a mapping, the traceability matrix or the
 * gap list cites must be one of them, and every ASVS row must name its requirement.</p>
 */
@DisplayName("SC170, SC171 - the credential standards mappings follow ASVS 4.0.3 and SP 800-63B-3")
class CredentialStandardsMappingTest {

  private static final Path STANDARDS = Path.of("../docs/security/credentials/standards");
  private static final String ASVS_FILE = "asvs-v2-mapping.md";
  private static final String NIST_FILE = "nist-800-63b-mapping.md";
  private static final String MATRIX_FILE = "traceability-matrix.md";
  private static final String GAPS_FILE = "gaps.md";
  private static final String MET = "✅";
  private static final Pattern REFERENCE =
      Pattern.compile("(ASVS|NIST|RFC|OIDC|CWE|SP|Architecture|Konzept|V\\d)"
          + "|(\\d+\\.\\d+(?:\\.\\d+)*)");

  /** ASVS number to the keyword its summary must contain, in the order of the standard. */
  private static Map<String, String> asvsRequirements() throws IOException {
    Map<String, String> requirements = new LinkedHashMap<>();
    for (String[] row : tsv("standards/asvs-4.0.3-v2.tsv")) {
      requirements.put(row[0], row[1]);
    }
    return requirements;
  }

  private static Set<String> nistSections() throws IOException {
    Set<String> sections = new TreeSet<>();
    for (String[] row : tsv("standards/nist-800-63b-3-sections.tsv")) {
      sections.add(row[0]);
    }
    return sections;
  }

  private static List<String[]> tsv(String resource) throws IOException {
    try (InputStream in = Objects.requireNonNull(
        CredentialStandardsMappingTest.class.getClassLoader().getResourceAsStream(resource),
        resource)) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
          .filter(line -> !line.isBlank() && !line.startsWith("#"))
          .map(line -> line.split("\t"))
          .toList();
    }
  }

  private static String read(String file) throws IOException {
    return Files.readString(STANDARDS.resolve(file), StandardCharsets.UTF_8);
  }

  private static List<String> cells(String line) {
    String inner = line.strip();
    inner = inner.substring(1, inner.length() - 1);
    List<String> cells = new ArrayList<>();
    for (String cell : inner.split("\\|", -1)) {
      cells.add(cell.strip());
    }
    return cells;
  }

  /** The table rows of the ASVS mapping, keyed by requirement number. */
  private static Map<String, List<String>> asvsRows() throws IOException {
    Map<String, List<String>> rows = new LinkedHashMap<>();
    for (String line : read(ASVS_FILE).lines().toList()) {
      if (line.startsWith("|")) {
        List<String> cells = cells(line);
        if (cells.getFirst().matches("2\\.\\d+\\.\\d+")) {
          rows.put(cells.getFirst(), cells);
        }
      }
    }
    return rows;
  }

  private static String asvsRow(String number) throws IOException {
    List<String> row = asvsRows().get(number);
    assertTrue(row != null, ASVS_FILE + " has no row " + number);
    return String.join(" | ", row);
  }

  private static String status(String number) throws IOException {
    return asvsRows().get(number).get(2);
  }

  private static String section(String number) {
    return number.substring(0, number.lastIndexOf('.'));
  }

  @Test
  @DisplayName("every ASVS row is a 4.0.3 requirement and names it; a mapped section has all rows")
  void asvsRows_followTheStandard() throws IOException {
    Map<String, String> requirements = asvsRequirements();
    Map<String, List<String>> rows = asvsRows();
    List<String> problems = new ArrayList<>();
    Set<String> sections = new TreeSet<>();
    rows.forEach((number, cells) -> {
      sections.add(section(number));
      String keyword = requirements.get(number);
      if (keyword == null) {
        problems.add(number + " is no ASVS 4.0.3 V2 requirement");
      } else if (!cells.get(1).toLowerCase().contains(keyword.toLowerCase())) {
        problems.add(number + " summary '" + cells.get(1) + "' does not name '" + keyword + "'");
      }
    });
    requirements.keySet().stream()
        .filter(number -> sections.contains(section(number)) && !rows.containsKey(number))
        .forEach(number -> problems.add("row " + number + " is missing"));
    assertEquals(List.of(), problems);
    assertTrue(rows.size() >= 50, "rows: " + rows.size());
  }

  @Test
  @DisplayName("every NIST row cites a section of SP 800-63B-3")
  void nistRows_citeExistingSections() throws IOException {
    Set<String> sections = nistSections();
    List<String> problems = new ArrayList<>();
    for (String line : read(NIST_FILE).lines().toList()) {
      if (line.startsWith("|")) {
        String first = cells(line).getFirst();
        if (first.matches("§?\\d+(\\.\\d+)+") && !sections.contains(first.replace("§", ""))) {
          problems.add(first + ": " + line);
        }
      }
    }
    assertEquals(List.of(), problems);
    String nist = read(NIST_FILE);
    assertFalse(nist.contains("## §7 Audit and Records"),
        "SP 800-63B-3 §7 is Session Management");
  }

  @Test
  @DisplayName("the matrix and the gap list cite only ASVS and NIST numbers that exist")
  void matrixAndGaps_citeExistingNumbers() throws IOException {
    Set<String> asvs = asvsRequirements().keySet();
    Set<String> nist = nistSections();
    List<String> problems = new ArrayList<>();
    for (String file : List.of(MATRIX_FILE, GAPS_FILE)) {
      for (String line : read(file).lines().toList()) {
        if (!line.startsWith("| ") || line.startsWith("|--")) {
          continue;
        }
        List<String> cells = cells(line);
        String references = file.equals(GAPS_FILE) ? cells.getFirst()
            : cells.size() >= 7 ? cells.get(cells.size() - 2) : "";
        String standard = null;
        Matcher matcher = REFERENCE.matcher(references);
        while (matcher.find()) {
          if (matcher.group(1) != null) {
            standard = matcher.group(1);
            continue;
          }
          String number = matcher.group(2);
          Set<String> known = "ASVS".equals(standard) ? asvs
              : "NIST".equals(standard) ? nist : null;
          if (known == null) {
            continue;
          }
          boolean exists = known.contains(number)
              || known.stream().anyMatch(entry -> entry.startsWith(number + "."));
          if (!exists) {
            problems.add(file + ": " + standard + " " + number + " in '" + references + "'");
          }
        }
      }
    }
    assertEquals(List.of(), problems);
  }

  @Test
  @DisplayName("2.1.1 and 2.1.2 state the bounds of defaults() and asvsWithUpperBound()")
  void lengthRows_matchTheCode() throws IOException {
    PasswordInputPolicy defaults = PasswordInputPolicy.defaults();
    assertEquals(defaults.minLengthChars() >= 12, status("2.1.1").startsWith(MET),
        asvsRow("2.1.1"));
    assertEquals(defaults.maxLengthChars() <= 128, status("2.1.2").startsWith(MET),
        "2.1.2 is met only if more than 128 characters are denied: " + asvsRow("2.1.2"));
    assertTrue(asvsRow("2.1.2").contains("PasswordInputPolicy.asvsWithUpperBound()"));
    assertTrue(asvsRow("2.1.2").contains(defaults.maxLengthChars() + " UTF-16 code units"),
        asvsRow("2.1.2"));

    PasswordInputPolicy bounded = PasswordInputPolicy.asvsWithUpperBound();
    assertEquals(12, bounded.minLengthChars());
    assertEquals(128, bounded.maxLengthChars());
    assertEquals(defaults.normalisationForm(), bounded.normalisationForm());
    PasswordInputValidator validator = new PasswordInputValidator();
    assertEquals(new PasswordInputValidationResult.Rejected(PasswordInputViolation.TOO_SHORT),
        validator.validate("a".repeat(11).toCharArray(), bounded));
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate("a".repeat(12).toCharArray(), bounded));
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate("a".repeat(128).toCharArray(), bounded));
    assertEquals(new PasswordInputValidationResult.Rejected(PasswordInputViolation.TOO_LONG),
        validator.validate("a".repeat(129).toCharArray(), bounded));
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validator.validate("a".repeat(129).toCharArray(), defaults),
        "defaults() keeps long passphrases - the deviation 2.1.2 documents");
  }

  @Test
  @DisplayName("2.1.7 is not met while checkOnLogin has no effect, and gaps.md lists it")
  void breachCheckAtLogin_isAGap() throws Exception {
    boolean loginCheckDeprecated = CompromisedPasswordPolicy.class.getMethod("checkOnLogin")
        .isAnnotationPresent(Deprecated.class);
    assertTrue(loginCheckDeprecated, "if checkOnLogin gains an effect, re-assess ASVS 2.1.7");
    assertFalse(status("2.1.7").startsWith(MET), asvsRow("2.1.7"));
    assertTrue(asvsRow("2.1.7").contains("credential/compromised-check-on-login-not-supported"));
    assertTrue(read(GAPS_FILE).contains("| ASVS 2.1.7 |"), "gaps.md has no row ASVS 2.1.7");
  }

  @Test
  @DisplayName("the pepper is 2.4.5, not met while the default pipeline writes hashes without one")
  void pepperRow_matchesTheDefaultPipeline() throws IOException {
    boolean unpeppered = PasswordHashingServices.defaults()
        .hash("synthetic-standards-check".toCharArray()).pepperKeyId().isEmpty();
    assertTrue(unpeppered, "if the default pipeline gains a pepper, re-assess ASVS 2.4.5");
    assertFalse(status("2.4.5").startsWith(MET), asvsRow("2.4.5"));
    assertTrue(asvsRow("2.4.5").contains("credentials/no-pepper"), asvsRow("2.4.5"));
    for (String file : List.of(ASVS_FILE, NIST_FILE, MATRIX_FILE)) {
      assertFalse(read(file).contains("Pepper required"), file);
    }
    String matrixRow = read(MATRIX_FILE).lines().filter(line -> line.startsWith("| PWH-E1 "))
        .findFirst().orElseThrow();
    assertTrue(matrixRow.contains("ASVS 2.4.5"), matrixRow);
  }

  @Test
  @DisplayName("2.4.3 states the PBKDF2 iteration count of the reference policy")
  void pbkdf2Row_statesTheIterationCount() throws IOException {
    int iterations = Pbkdf2Defaults.DEFAULT_ITERATIONS;
    String stated = String.format(Locale.ROOT, "%,d", iterations).replace(',', ' ');
    assertTrue(asvsRow("2.4.3").contains(stated + " iterations"), asvsRow("2.4.3"));
    assertTrue(iterations >= 100_000);
    assertEquals(Pbkdf2Defaults.DEFAULT_SALT_LENGTH * 8 >= 32, status("2.4.2").startsWith(MET));
    assertTrue(asvsRow("2.4.2").contains(Pbkdf2Defaults.DEFAULT_SALT_LENGTH + " bytes"));
  }

  @Test
  @DisplayName("no old jSentinel module names; every header says the document was re-derived")
  void moduleNamesAndHeaders() throws IOException {
    for (String file : List.of(ASVS_FILE, NIST_FILE, MATRIX_FILE, GAPS_FILE)) {
      String text = read(file);
      assertFalse(text.contains("jSentinel-credentials-hibp"), file);
      assertFalse(text.contains("jSentinel-crypto-bc"), file);
      String status = text.lines().filter(line -> line.startsWith("Status:")).findFirst()
          .orElseThrow(() -> new AssertionError(file + " has no status line"));
      assertFalse(status.contains("draft"), file + ": " + status);
      assertTrue(text.contains("re-derived from ASVS 4.0.3")
          || text.contains("re-derived from SP 800-63B-3"), file);
    }
  }
}
