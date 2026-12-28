/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.audit;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC088 (CWE-778, CWE-390): no library module swallows a failed audit publish. A
 * {@code publish(...)} followed by a {@code catch} whose body holds nothing but comments loses the
 * event without a trace; the call sites go through {@link SafeAuditPublisher} instead, which
 * counts and reports every lost event. Scans the {@code src/main/java} trees of every
 * {@code jCustos-*} module of this repository.
 *
 * <p>The pattern only sees a {@code catch} that follows the {@code publish(...)} directly and holds
 * nothing but comments. A hand-written guard of another shape - the publish inside an {@code if}
 * of the {@code try}, or a {@code catch} that logs - escapes it, so the call sites SC088 moved
 * onto {@link SafeAuditPublisher} are also pinned by name ({@link #SC088_CALL_SITES}): none of
 * them may wrap a {@code publish(...)} in a {@code try} with a {@code catch (RuntimeException ...)}
 * of its own again.
 *
 * <p>Not covered: the {@code demo-*} modules and the skill templates below
 * {@code docs/skills/claude/*}{@code /references}, which still swallow a failed publish; their
 * migration is the open point SC088-D1 of the 00.87.00 release notes.
 */
@DisplayName("SC088 - no library module swallows a failed audit publish")
class AuditPublishSwallowScanTest {

  /** {@code .publish(...);} directly followed by a catch block that holds only comments. */
  static final Pattern SWALLOWED_PUBLISH = Pattern.compile(
      "\\.publish\\([^;]*\\);\\s*}\\s*catch\\s*\\([^)]*\\)\\s*\\{\\s*(?://[^\\n]*\\s*|/\\*.*?\\*/\\s*)*}",
      Pattern.DOTALL);

  /** The library call sites SC088 moved onto {@link SafeAuditPublisher}, relative to the repository. */
  static final List<String> SC088_CALL_SITES = List.of(
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/authorization/impl/AuthorizationListener.java",
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/authorization/LoginView.java",
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/authorization/LoginSessionRotation.java",
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/session/vaadin/VaadinSessionRevocation.java",
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/session/vaadin/SessionLifetimeListener.java",
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/logout/vaadin/VaadinLogoutService.java",
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/components/LockoutManagementView.java",
      "jCustos-vaadin/src/main/java/eu/jsentinel/jcustos/components/SessionManagementView.java",
      "jCustos-identity-oidc-vaadin/src/main/java/eu/jsentinel/jcustos/identity/oidc/vaadin/"
          + "AbstractOidcLogoutView.java");

  private static final Pattern TRY_OPEN = Pattern.compile("\\btry\\s*\\{");
  /** A publish that does not go through the class's {@code SafeAuditPublisher AUDIT}. */
  private static final Pattern DIRECT_PUBLISH = Pattern.compile("(?<!AUDIT)\\.publish\\(");
  private static final Pattern CATCH_RUNTIME =
      Pattern.compile("\\s*catch\\s*\\(\\s*RuntimeException\\b");

  @Test
  @DisplayName("the pattern recognises a swallowed publish and leaves a reported one alone")
  void patternRecognisesTheShape() {
    String swallowed = """
        try {
          JCustosServiceResolver.securityAuditService().publish(new LoginFailed(now, user, reason));
        } catch (RuntimeException ignored) {
          // best effort
        }
        """;
    String reported = """
        try {
          service.publish(event);
        } catch (RuntimeException e) {
          logger().warn("audit/sink-failure {}", e.getClass().getName());
        }
        """;
    assertTrue(SWALLOWED_PUBLISH.matcher(swallowed).find());
    assertTrue(SWALLOWED_PUBLISH.matcher(reported).results().findAny().isEmpty());
  }

  @Test
  @DisplayName("no src/main/java of a jCustos module swallows a failed publish")
  void noModuleSwallowsAFailedPublish() {
    Path repository = Path.of("").toAbsolutePath().getParent();
    assertTrue(Files.isDirectory(repository.resolve("jCustos-vaadin/src/main/java")),
        "precondition: the scan runs from a module of the repository: " + repository);
    List<String> found = swallowedPublishes(repository);
    assertEquals(List.of(), found, "route these through SafeAuditPublisher");
  }

  @Test
  @DisplayName("the hand-guard detector sees a publish inside an if of the try and a catch that logs")
  void handGuardDetectorRecognisesTheOtherShapes() {
    String insideIf = """
        try {
          if (subject != null) {
            JCustosServiceResolver.securityAuditService().publish(new LogoutPerformed(now, id));
          }
        } catch (RuntimeException ignored) {
          // never block the logout flow
        }
        """;
    String logging = """
        try {
          JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
          sink.publish(new AccessDenied(now, actor, route, reason));
        } catch (RuntimeException auditFailure) {
          logger().warn("refused revoke: {}", auditFailure.getClass().getName());
        }
        """;
    String safe = """
        try {
          AUDIT.publish(null, () -> new AccessDenied(now, actor, route, reason));
        } catch (RuntimeException unexpected) {
          throw unexpected;
        }
        """;
    assertEquals(1, handGuardedPublishes(insideIf).size());
    assertEquals(1, handGuardedPublishes(logging).size());
    assertEquals(List.of(), handGuardedPublishes(safe));
  }

  @Test
  @DisplayName("the SC088 call sites keep publishing through SafeAuditPublisher")
  void sc088CallSitesStayOnTheSharedGuard() throws IOException {
    Path repository = Path.of("").toAbsolutePath().getParent();
    for (String site : SC088_CALL_SITES) {
      Path file = repository.resolve(site);
      assertTrue(Files.isRegularFile(file), "pinned call site moved or renamed: " + site);
      String source = Files.readString(file);
      assertTrue(source.contains("SafeAuditPublisher"), "no SafeAuditPublisher in " + site);
      assertEquals(List.of(), handGuardedPublishes(source),
          site + ": a publish(...) is guarded by hand again; route it through SafeAuditPublisher");
    }
  }

  /**
   * Offsets of every {@code try} block of {@code source} that holds a {@code publish(...)} not
   * made through {@code AUDIT} and is followed by {@code catch (RuntimeException ...)}. Braces
   * are matched without regard to strings or comments, which is enough for the pinned sources.
   *
   * @param source Java source text
   * @return the offsets of the {@code try} keywords; empty when there is none
   */
  static List<Integer> handGuardedPublishes(String source) {
    List<Integer> found = new ArrayList<>();
    Matcher tryOpen = TRY_OPEN.matcher(source);
    while (tryOpen.find()) {
      int open = tryOpen.end() - 1;
      int close = matchingBrace(source, open);
      if (close < 0) {
        continue;
      }
      if (DIRECT_PUBLISH.matcher(source.substring(open + 1, close)).find()
          && CATCH_RUNTIME.matcher(source).region(close + 1, source.length()).lookingAt()) {
        found.add(tryOpen.start());
      }
    }
    return found;
  }

  private static int matchingBrace(String source, int open) {
    int depth = 0;
    for (int i = open; i < source.length(); i++) {
      char c = source.charAt(i);
      if (c == '{') {
        depth++;
      } else if (c == '}' && --depth == 0) {
        return i;
      }
    }
    return -1;
  }

  /**
   * Lists every swallowed publish below {@code jCustos-*}/src/main/java of {@code repository}.
   *
   * @param repository the repository root
   * @return {@code file:offset} of each finding; empty when there is none
   */
  static List<String> swallowedPublishes(Path repository) {
    List<String> found = new ArrayList<>();
    try (Stream<Path> modules = Files.list(repository)) {
      for (Path module : modules.filter(p -> p.getFileName().toString().startsWith("jCustos-"))
          .toList()) {
        Path sources = module.resolve("src/main/java");
        if (!Files.isDirectory(sources)) {
          continue;
        }
        try (Stream<Path> files = Files.walk(sources)) {
          for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
            Matcher matcher = SWALLOWED_PUBLISH.matcher(Files.readString(file));
            while (matcher.find()) {
              found.add(repository.relativize(file) + ":" + matcher.start());
            }
          }
        }
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return found;
  }
}
