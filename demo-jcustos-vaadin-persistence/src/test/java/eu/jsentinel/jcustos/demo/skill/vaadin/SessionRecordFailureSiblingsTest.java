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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL090 (CWE-390, CWE-778): every reference login view - the five Vaadin demos and the two skill
 * templates - handles a failed session record the same way. Until 00.86.00 four views and both
 * templates swallowed the failure in an empty {@code catch (RuntimeException ignored)}, and the
 * login went on with a session that was neither listed nor revocable; only the REST-client demo
 * logged it (SB72). Since SL106 the failure is logged with its exception class and the login is
 * undone. The run-time behaviour is tested in {@code SessionNotRecordedBrowserlessTest}; this test
 * keeps the siblings from drifting apart again, and checks that the skill says so.
 */
@DisplayName("SL090 - every reference login view undoes a login whose session cannot be recorded")
class SessionRecordFailureSiblingsTest {

  private static final List<String> VIEWS = List.of(
      "demo-jcustos-vaadin/src/main/java/eu/jsentinel/jcustos/demo/skill/vaadin/views/MyLoginView.java",
      "demo-jcustos-vaadin-persistence/src/main/java/eu/jsentinel/jcustos/demo/skill/vaadin/views/MyLoginView.java",
      "demo-jcustos-vaadin-hardening/src/main/java/eu/jsentinel/jcustos/demo/skill/vaadin/views/MyLoginView.java",
      "demo-jcustos-vaadin-rest-client/src/main/java/eu/jsentinel/jcustos/demo/skill/vaadin/views/MyLoginView.java",
      "demo-vaadin/src/main/java/eu/jsentinel/jcustos/demo/app/views/MyLoginView.java",
      "docs/skills/claude/jcustos-vaadin/references/MyLoginView.java.tmpl",
      "docs/skills/claude/jcustos-vaadin-persistence/references/MyLoginView.java.tmpl");

  @Test
  @DisplayName("no view swallows the failure; each logs the class and ends the session")
  void everyView_undoesTheLogin() throws IOException {
    Path root = repositoryRoot();
    for (String view : VIEWS) {
      String source = Files.readString(root.resolve(view));
      int start = source.indexOf("boolean recordSession(");
      assertTrue(start > 0, view + ": recordSession(...) reports whether the record was saved");
      String recordSession = source.substring(start);
      recordSession = recordSession.substring(0, recordSession.indexOf("\n  }\n") + 4);
      assertFalse(recordSession.contains("catch (RuntimeException ignored)"),
          view + ": the failed record is swallowed again");
      assertTrue(recordSession.contains("failure.getClass().getName()"),
          view + ": the WARN line names the exception class");
      assertFalse(recordSession.contains("failure.getMessage()"),
          view + ": never the message, which may carry the session id");
      assertTrue(source.contains("VaadinSessionRevocation.endCurrentSession(REASON_SESSION_NOT_RECORDED)"),
          view + ": the unrecorded session is ended");
    }
  }

  @Test
  @DisplayName("the persistence skill explains that an unrecorded session cannot be revoked")
  void skill_explainsTheRule() throws IOException {
    String skill = Files.readString(repositoryRoot()
        .resolve("docs/skills/claude/jcustos-vaadin-persistence/SKILL.md"));
    assertTrue(skill.contains("### A login whose session cannot be recorded is undone"), skill);
    assertTrue(skill.contains("neither listed nor revocable"), skill);
  }

  private static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isDirectory(dir.resolve("docs/skills/claude"))
          && Files.isDirectory(dir.resolve("demo-vaadin"))) {
        return dir;
      }
    }
    return Assumptions.abort("the demo sources are not part of this source tree");
  }
}
