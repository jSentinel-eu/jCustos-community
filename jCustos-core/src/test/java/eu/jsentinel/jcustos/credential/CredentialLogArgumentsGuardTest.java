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
package eu.jsentinel.jcustos.credential;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL052 (CWE-117): a source guard over the package {@code eu.jsentinel.jcustos.credential}, and
 * since SL019 over {@code eu.jsentinel.jcustos.authentication} as well.
 * Inside a {@code logger().…(…)} call, the text of a caught exception -
 * {@code failure.toString()}, {@code failure.getMessage()} - must not be passed raw; it goes
 * through {@code LogFieldScrubber.scrubCause(failure)} instead. The message of an exception
 * thrown by a listener, a store or an audit sink is foreign text and may carry a line break
 * that forges a second log line.
 *
 * <p>The guard knows the names of the catch parameters of each file and looks for those
 * names followed by {@code .toString()}, {@code .getMessage()} or
 * {@code .getLocalizedMessage()} within the arguments of a log call.</p>
 */
@DisplayName("SL052 - no raw exception text in the log calls of the credential package")
class CredentialLogArgumentsGuardTest {

  private static final Path CREDENTIAL_SOURCES =
      Path.of("src", "main", "java", "eu", "jsentinel", "jcustos", "credential");
  /** SL019 (CWE-117): the remember-me, token and TOTP services are held to the same rule. */
  private static final Path AUTHENTICATION_SOURCES =
      Path.of("src", "main", "java", "eu", "jsentinel", "jcustos", "authentication");
  private static final Pattern CATCH_PARAMETER =
      Pattern.compile("catch\\s*\\(\\s*(?:final\\s+)?[\\w.|\\s]+?\\s+(\\w+)\\s*\\)");
  private static final Pattern LOG_CALL =
      Pattern.compile("(?:logger|staticLogger)\\(\\)\\s*\\.\\s*(?:trace|debug|info|warn|error)\\s*\\(");

  @Test
  @DisplayName("every log call of the credential package scrubs the exception text it reports")
  void noRawExceptionTextInLogCalls() throws IOException {
    assertNoViolations(CREDENTIAL_SOURCES);
  }

  @Test
  @DisplayName("SL019: every log call of the authentication package scrubs the exception text it reports")
  void noRawExceptionTextInAuthenticationLogCalls() throws IOException {
    assertNoViolations(AUTHENTICATION_SOURCES);
  }

  private static void assertNoViolations(Path sources) throws IOException {
    assertTrue(Files.isDirectory(sources),
        "the guard runs in the module directory of jCustos-core");
    List<String> violations = new ArrayList<>();
    try (Stream<Path> files = Files.walk(sources)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
        violations.addAll(violationsIn(file, Files.readString(file)));
      }
    }
    assertTrue(violations.isEmpty(),
        () -> "log calls pass a raw exception text; use LogFieldScrubber.scrubCause(...):\n  "
            + String.join("\n  ", violations));
  }

  @Test
  @DisplayName("the guard itself finds a raw failure.toString() and accepts the scrubbed form")
  void guardFindsTheRawForm() {
    String raw = """
        try { run(); } catch (RuntimeException failure) {
          logger().warn("x/failed: user '{}': {}", name,
              failure.toString());
        }
        """;
    String scrubbed = """
        try { run(); } catch (IllegalStateException | IllegalArgumentException refused) {
          logger().warn("x/failed: {}", LogFieldScrubber.scrubCause(refused));
        }
        """;
    assertFalse(violationsIn(Path.of("Raw.java"), raw).isEmpty());
    assertTrue(violationsIn(Path.of("Scrubbed.java"), scrubbed).isEmpty());
  }

  private static List<String> violationsIn(Path file, String source) {
    Set<String> caught = new LinkedHashSet<>();
    Matcher catches = CATCH_PARAMETER.matcher(source);
    while (catches.find()) {
      caught.add(catches.group(1));
    }
    List<String> violations = new ArrayList<>();
    if (caught.isEmpty()) {
      return violations;
    }
    Pattern raw = Pattern.compile("\\b(?:" + String.join("|", caught)
        + ")\\s*\\.\\s*(?:toString|getMessage|getLocalizedMessage)\\s*\\(\\s*\\)");
    Matcher calls = LOG_CALL.matcher(source);
    while (calls.find()) {
      String arguments = arguments(source, calls.end());
      if (raw.matcher(arguments).find()) {
        int line = (int) source.substring(0, calls.start()).lines().count();
        violations.add(file + ":" + Math.max(line, 1));
      }
    }
    return violations;
  }

  /** The text of the call's arguments: up to the parenthesis that closes the call. */
  private static String arguments(String source, int from) {
    int depth = 1;
    boolean inString = false;
    for (int i = from; i < source.length(); i++) {
      char c = source.charAt(i);
      if (inString) {
        if (c == '\\') {
          i++;
        } else if (c == '"') {
          inString = false;
        }
        continue;
      }
      if (c == '"') {
        inString = true;
      } else if (c == '(') {
        depth++;
      } else if (c == ')' && --depth == 0) {
        return source.substring(from, i);
      }
    }
    return source.substring(from);
  }
}
