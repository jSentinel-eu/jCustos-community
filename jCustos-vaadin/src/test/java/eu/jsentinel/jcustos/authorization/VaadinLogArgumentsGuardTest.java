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
package eu.jsentinel.jcustos.authorization;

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
 * SL210 (exit review XR09, point 3; CWE-532, CWE-209): a source guard over the main sources of
 * {@code jCustos-vaadin}. A log call of the login, session and administration paths reports the
 * <em>class</em> of a caught exception, never its text: the message of a policy, a store, a
 * resolver or an audit sink may quote what it was asked for - a user name, a password typed into
 * the wrong field, a subject or tenant id. Forbidden inside the arguments of a
 * {@code logger()}/{@code staticLogger()} call are therefore
 * <ul>
 *   <li>{@code failure.toString()}, {@code failure.getMessage()} and
 *       {@code failure.getLocalizedMessage()} of a catch parameter,</li>
 *   <li>{@code LogFieldScrubber.scrubCause(...)} - it keeps the message on one line, but keeps
 *       it,</li>
 *   <li>a catch parameter as the last argument of an {@code info}, {@code warn} or {@code error}
 *       call, which prints message and stack trace; {@code debug} and {@code trace} may carry the
 *       stack trace for diagnosis.</li>
 * </ul>
 * Until 00.87.00 five catch blocks of {@code LoginView}, {@code LoginSessionRotation},
 * {@code SessionManagementView} and {@code LockoutManagementView} logged
 * {@code Throwable.toString()}, next to eight that kept the rule.
 */
@DisplayName("SL210 - the log calls of jCustos-vaadin report the class of a caught exception only")
class VaadinLogArgumentsGuardTest {

  private static final Path MAIN_SOURCES = Path.of("src", "main", "java");
  private static final Pattern CATCH_PARAMETER =
      Pattern.compile("catch\\s*\\(\\s*(?:final\\s+)?[\\w.|\\s]+?\\s+(\\w+)\\s*\\)");
  private static final Pattern LOG_CALL = Pattern.compile(
      "(?:logger|staticLogger)\\(\\)\\s*\\.\\s*(trace|debug|info|warn|error)\\s*\\(");
  private static final Set<String> STACK_TRACE_LEVELS = Set.of("trace", "debug");

  @Test
  @DisplayName("no log call of jCustos-vaadin passes the text of a caught exception")
  void noExceptionTextInLogCalls() throws IOException {
    assertTrue(Files.isDirectory(MAIN_SOURCES), "the guard runs in the module directory of jCustos-vaadin");
    List<String> violations = new ArrayList<>();
    try (Stream<Path> files = Files.walk(MAIN_SOURCES)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
        violations.addAll(violationsIn(file, Files.readString(file)));
      }
    }
    assertTrue(violations.isEmpty(),
        () -> "log calls pass the text of a caught exception; log failure.getClass().getName():\n  "
            + String.join("\n  ", violations));
  }

  @Test
  @DisplayName("the guard itself finds toString(), getMessage(), scrubCause and a trailing exception, and accepts the class")
  void guardFindsEveryForm() {
    String[] refused = {
        """
        try { run(); } catch (RuntimeException failure) {
          logger().warn("x/failed: {}",
              failure.toString());
        }
        """,
        """
        try { run(); } catch (IllegalStateException | IllegalArgumentException refused) {
          HasLogger.staticLogger().info("x/failed: {}", refused.getMessage());
        }
        """,
        """
        try { run(); } catch (RuntimeException failure) {
          logger().error("x/failed: {}", LogFieldScrubber.scrubCause(failure));
        }
        """,
        """
        try { run(); } catch (RuntimeException failure) {
          logger().warn("x/failed", failure);
        }
        """
    };
    for (String source : refused) {
      assertFalse(violationsIn(Path.of("Refused.java"), source).isEmpty(), source);
    }
    String accepted = """
        try { run(); } catch (RuntimeException failure) {
          logger().warn("x/failed: {} ({})", "it", failure.getClass().getName());
          logger().debug("x/failed, stack trace", failure);
        }
        """;
    assertTrue(violationsIn(Path.of("Accepted.java"), accepted).isEmpty());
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
    String names = String.join("|", caught);
    Pattern text = Pattern.compile("\\b(?:" + names
        + ")\\s*\\.\\s*(?:toString|getMessage|getLocalizedMessage)\\s*\\(\\s*\\)|\\bscrubCause\\s*\\(");
    Pattern trailing = Pattern.compile(",\\s*(?:" + names + ")\\s*$");
    Matcher calls = LOG_CALL.matcher(source);
    while (calls.find()) {
      String arguments = arguments(source, calls.end()).strip();
      boolean stackTraceAllowed = STACK_TRACE_LEVELS.contains(calls.group(1));
      if (text.matcher(arguments).find()
          || (!stackTraceAllowed && trailing.matcher(arguments).find())) {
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
