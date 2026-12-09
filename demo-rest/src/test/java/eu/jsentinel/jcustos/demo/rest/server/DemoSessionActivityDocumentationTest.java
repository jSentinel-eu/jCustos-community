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
package eu.jsentinel.jcustos.demo.rest.server;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * RF12 (V00.84.30): the documentation must not tell an integrator to record session activity
 * in {@code resolveSessionMetadata}.
 * <p>
 * {@code resolveSessionMetadata} runs before the authorisation decision. Since SB39 it only
 * reads (and revokes an expired session); activity is recorded after the REST filter has
 * accepted the request ({@link DemoSubjectResolver#recordActivity}, the skill's {@code Router}
 * calling {@code TokenStore.touch}). A document still pairing {@code resolveSessionMetadata}
 * with recording activity - as the SB33 paragraph of {@code FEATURES.md} did - leads a reader
 * to reopen the gap SB39 closed: a request refused with {@code 403} would extend the session.
 */
@DisplayName("RF12 — the docs never pair resolveSessionMetadata with recording activity")
class DemoSessionActivityDocumentationTest {

  private static final String METHOD = "resolveSessionMetadata";

  /** The SB33 sentence of FEATURES.md as it stood before RF12. */
  private static final String SB33_BEFORE_RF12 =
      "`DemoSubjectResolver.resolveSessionMetadata` liefert `lastActivityAt` wie vor der Anfrage,\n"
          + "befragt selbst die registrierte `SessionPolicy` und vermerkt Aktivität nur bei `Active`; eine\n"
          + "Sitzung jenseits von Leerlaufzeit oder absoluter Lebensdauer wird bei der ersten abgewiesenen\n"
          + "Anfrage widerrufen";

  /**
   * An affirmative claim that activity is recorded: German "vermerkt (die) Aktivität" (the
   * negation reads "vermerkt keine Aktivität") and English "records/touches ... activity"
   * unless negated by "never" or "not".
   */
  private static final Pattern RECORDS_ACTIVITY = Pattern.compile(
      "(?i)\\bvermerkt\\s+(?:die\\s+)?Aktivität"
          + "|(?<!never\\s)(?<!not\\s)\\b(?:records?|touch(?:es)?)\\s+(?:the\\s+)?(?:session'?s?\\s+)?activity");

  /**
   * Clause boundaries: sentence ends, semicolons, colons and Markdown table cells. Bold markers
   * are removed first, so a bold lead-in such as "Record activity only for an accepted
   * request." stays a clause of its own.
   */
  private static final Pattern CLAUSE = Pattern.compile("(?<=[.;:])\\s+|\\|");

  @Test
  @DisplayName("the detector flags the SB33 sentence as it stood before RF12")
  void detectorFlagsTheFormerSb33Sentence() {
    assertEquals(1, offences(SB33_BEFORE_RF12).size(), SB33_BEFORE_RF12);
    assertEquals(List.of(), offences(
        "`DemoSubjectResolver.resolveSessionMetadata` liest nur noch und vermerkt keine "
            + "Aktivität mehr; der `DemoHttpRouter` ruft `recordActivity` auf."));
  }

  @Test
  @DisplayName("FEATURES.md, the jcustos-rest skill and the REST quick start describe the SB39 pattern")
  void documentsNeverPairResolveSessionMetadataWithRecordingActivity() throws IOException {
    Path repository = repositoryRoot();
    Path skill = repository.resolve("docs").resolve("skills").resolve("claude").resolve("jcustos-rest");
    List<Path> documents = List.of(
        repository.resolve("FEATURES.md"),
        repository.resolve("docs").resolve("dx").resolve("5-minute-setup-rest.md"),
        skill.resolve("SKILL.md"),
        skill.resolve("references").resolve("MyRestSubjectResolver.java.tmpl"));
    List<String> found = new ArrayList<>();
    for (Path document : documents) {
      for (String clause : offences(Files.readString(document))) {
        found.add(repository.relativize(document) + ": " + clause);
      }
    }
    assertEquals(List.of(), found);
  }

  /** Every clause naming {@code resolveSessionMetadata} that also claims activity is recorded. */
  private static List<String> offences(String text) {
    String normalised = text
        .replaceAll("(?m)^\\s*(?:\\*|//)\\s?", "")
        .replace("**", "")
        .replaceAll("\\s+", " ");
    List<String> offences = new ArrayList<>();
    for (String clause : CLAUSE.split(normalised)) {
      if (clause.contains(METHOD) && RECORDS_ACTIVITY.matcher(clause).find()) {
        offences.add(clause.strip());
      }
    }
    return offences;
  }

  private static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("FEATURES.md"))
          && Files.isDirectory(dir.resolve("docs").resolve("skills"))) {
        return dir;
      }
    }
    return Assumptions.abort("FEATURES.md and docs/skills are not part of this source tree");
  }
}
