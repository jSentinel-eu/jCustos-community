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
 * {@code failure.toString()}, {@code failure.getMessage()} - must not be passed raw. The message
 * of an exception thrown by a listener, a store or an audit sink is foreign text and may carry a
 * line break that forges a second log line.
 *
 * <p>SL210 (CWE-532, CWE-209; decision SL210-D1, since 00.87.00): the credential package goes
 * further and reports the <em>class</em> of a caught exception only, as {@code jCustos-vaadin}
 * does ({@code VaadinLogArgumentsGuardTest}). {@code LogFieldScrubber.scrubCause(failure)}
 * keeps the message on one line, but keeps it - and the message of a history store, a reset-link
 * store, a throttle or a change listener may repeat the account, the requested address or the
 * secret it was given. The authentication package keeps the SL052 rule ({@code scrubCause}
 * allowed); it is outside the scope of SL210.</p>
 *
 * <p>The guard knows the names of the catch parameters of each file and looks for those
 * names followed by {@code .toString()}, {@code .getMessage()} or
 * {@code .getLocalizedMessage()} - and, for the credential package, for {@code scrubCause(} -
 * within the arguments of a log call.</p>
 */
@DisplayName("SL052, SL210 - no exception text in the log calls of the credential package")
class CredentialLogArgumentsGuardTest {

  private static final Path CREDENTIAL_SOURCES =
      Path.of("src", "main", "java", "eu", "jsentinel", "jcustos", "credential");
  /** SL019 (CWE-117): the remember-me, token and TOTP services are held to the same rule. */
  private static final Path AUTHENTICATION_SOURCES =
      Path.of("src", "main", "java", "eu", "jsentinel", "jcustos", "authentication");
  private static final Pattern CATCH_PARAMETER =
      Pattern.compile("catch\\s*\\(\\s*(?:final\\s+)?[\\w.|\\s]+?\\s+(\\w+)\\s*\\)");
  private static final Pattern LOG_CALL =
      Pattern.compile("(?:logger|staticLogger)\\(\\)\\s*\\.\\s*(trace|debug|info|warn|error)\\s*\\(");
  /** SL210: {@code debug} and {@code trace} may carry the stack trace for diagnosis. */
  private static final Set<String> STACK_TRACE_LEVELS = Set.of("trace", "debug");

  @Test
  @DisplayName("SL210: every log call of the credential package reports the class of a caught exception only")
  void noRawExceptionTextInLogCalls() throws IOException {
    assertNoViolations(CREDENTIAL_SOURCES, true);
  }

  @Test
  @DisplayName("SL019: every log call of the authentication package scrubs the exception text it reports")
  void noRawExceptionTextInAuthenticationLogCalls() throws IOException {
    assertNoViolations(AUTHENTICATION_SOURCES, false);
  }

  private static void assertNoViolations(Path sources, boolean classOnly) throws IOException {
    assertTrue(Files.isDirectory(sources),
        "the guard runs in the module directory of jCustos-core");
    List<String> violations = new ArrayList<>();
    try (Stream<Path> files = Files.walk(sources)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
        violations.addAll(violationsIn(file, Files.readString(file), classOnly));
      }
    }
    String remedy = classOnly ? "log failure.getClass().getName()"
        : "use LogFieldScrubber.scrubCause(...)";
    assertTrue(violations.isEmpty(),
        () -> "log calls pass the text of a caught exception; " + remedy + ":\n  "
            + String.join("\n  ", violations));
  }

  @Test
  @DisplayName("the guard itself finds a raw failure.toString(), refuses scrubCause in class-only mode and accepts the class")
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
    String classOnly = """
        try { run(); } catch (RuntimeException failure) {
          logger().warn("x/failed: {}", failure.getClass().getName());
        }
        """;
    assertFalse(violationsIn(Path.of("Raw.java"), raw, false).isEmpty());
    assertFalse(violationsIn(Path.of("Raw.java"), raw, true).isEmpty());
    assertTrue(violationsIn(Path.of("Scrubbed.java"), scrubbed, false).isEmpty());
    assertFalse(violationsIn(Path.of("Scrubbed.java"), scrubbed, true).isEmpty(),
        "SL210: in the credential package the scrubbed message is refused as well");
    assertTrue(violationsIn(Path.of("ClassOnly.java"), classOnly, true).isEmpty());
    String trailingException = """
        try { run(); } catch (RuntimeException failure) {
          logger().warn("x/failed", failure);
        }
        """;
    String debugStackTrace = """
        try { run(); } catch (RuntimeException failure) {
          logger().debug("x/failed, stack trace", failure);
        }
        """;
    assertFalse(violationsIn(Path.of("Trailing.java"), trailingException, true).isEmpty(),
        "SL210: a trailing exception at WARN prints its message");
    assertTrue(violationsIn(Path.of("Debug.java"), debugStackTrace, true).isEmpty());
  }

  private static List<String> violationsIn(Path file, String source, boolean classOnly) {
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
        + ")\\s*\\.\\s*(?:toString|getMessage|getLocalizedMessage)\\s*\\(\\s*\\)"
        + (classOnly ? "|\\bscrubCause\\s*\\(" : ""));
    // SL210: a catch parameter as the last argument of an info, warn or error call prints its
    // message with the stack trace
    Pattern trailing = Pattern.compile(",\\s*(?:" + String.join("|", caught) + ")\\s*$");
    Matcher calls = LOG_CALL.matcher(source);
    while (calls.find()) {
      String arguments = arguments(source, calls.end()).strip();
      boolean trailingRefused = classOnly && !STACK_TRACE_LEVELS.contains(calls.group(1));
      if (raw.matcher(arguments).find()
          || (trailingRefused && trailing.matcher(arguments).find())) {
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
