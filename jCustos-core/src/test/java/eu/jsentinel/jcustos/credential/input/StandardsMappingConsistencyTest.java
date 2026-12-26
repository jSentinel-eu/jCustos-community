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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL045, SL047 (CWE-684): the standards mappings state what the code does -
 * the minimum length and the normalisation form of the policy they name. Up to
 * 00.86.00 they claimed a 12-character minimum and NFKC while the code had 8
 * and normalised nothing.
 */
@DisplayName("SL045, SL047 - the standards mappings match PasswordInputPolicy")
class StandardsMappingConsistencyTest {

  private static final Path STANDARDS = Path.of("../docs/security/credentials/standards");

  private static String row(String file, String prefix) throws IOException {
    return Files.readAllLines(STANDARDS.resolve(file), StandardCharsets.UTF_8).stream()
        .filter(line -> line.startsWith(prefix))
        .findFirst()
        .orElseThrow(() -> new AssertionError(file + " has no row " + prefix));
  }

  @Test
  @DisplayName("ASVS 2.1.1 names asvsLevel1(), its minimum is the one stated, and defaults() returns it")
  void asvsMinimumMatches() throws IOException {
    String row = row("asvs-v2-mapping.md", "| 2.1.1 ");
    assertTrue(row.contains("PasswordInputPolicy.asvsLevel1()"), row);
    Matcher stated = Pattern.compile("enforces (\\d+) code points").matcher(row);
    assertTrue(stated.find(), row);
    assertEquals(PasswordInputPolicy.asvsLevel1().minLengthChars(),
        Integer.parseInt(stated.group(1)));
    assertEquals(PasswordInputPolicy.asvsLevel1(), PasswordInputPolicy.defaults());
  }

  @Test
  @DisplayName("the normalisation form named by NIST, ASVS and the matrix is the one of defaults()")
  void normalisationFormMatches() throws IOException {
    String form = PasswordInputPolicy.defaults().normalisationForm().name();
    assertTrue(PasswordInputPolicy.defaults().unicodeNormalisationEnabled());
    String nist = row("nist-800-63b-mapping.md", "| 5.1.1.2 | All Unicode characters accepted");
    assertTrue(nist.contains(form + " normalisation"), nist);
    String asvs = row("asvs-v2-mapping.md", "| 2.1.4 ");
    assertTrue(asvs.contains(form + " normalisation"), asvs);
    String matrix = row("traceability-matrix.md", "| PWH-A4 ");
    assertTrue(matrix.contains(form + " normalisation"), matrix);
  }
}
