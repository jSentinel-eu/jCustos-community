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
package eu.jsentinel.jcustos.dx.internal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER47 acceptance: no production source of the bootstrap modules writes a registration source
 * as a {@code "bootstrap-..."} literal, and none copies the mode gate - the one mode switch is
 * {@link GateClass}. Scans {@code src/main/java} of this module and of the three adapter
 * modules beside it in the reactor; comment lines are skipped.
 */
@DisplayName("ER47 - no source literals and no copied mode gate in the bootstrap modules")
class BootstrapGateLiteralScanTest {

  private static final List<String> MODULES =
      List.of("jCustos-dx", "jCustos-dx-rest", "jCustos-dx-vaadin", "jCustos-dx-standalone");

  /** A string literal that starts a registration source. */
  private static final Pattern SOURCE_LITERAL = Pattern.compile("\"(bootstrap-|spi-default\"|"
      + "spi-registered\")");

  /** A switch over the bootstrap mode. */
  private static final Pattern MODE_SWITCH =
      Pattern.compile("switch\\s*\\(\\s*(state\\.)?mode(\\(\\))?\\s*\\)");

  /** A severity chosen by a ternary, the shape the copied gates had. */
  private static final Pattern SEVERITY_TERNARY = Pattern.compile("\\?\\s*Severity\\.[A-Z]+\\s*:");

  private static List<Path> mainSources() throws IOException {
    Path module = Path.of("").toAbsolutePath();
    Path reactor = module.getParent();
    List<Path> sources = new ArrayList<>();
    for (String name : MODULES) {
      Path root = (module.getFileName().toString().equals(name) ? module : reactor.resolve(name))
          .resolve("src/main/java");
      if (!Files.isDirectory(root)) {
        // an adapter module is only scanned where the reactor holds it; this module always is
        assertTrue(!name.equals("jCustos-dx"), "the sources of jCustos-dx are missing: " + root);
        continue;
      }
      try (Stream<Path> files = Files.walk(root)) {
        files.filter(path -> path.toString().endsWith(".java")).forEach(sources::add);
      }
    }
    return sources;
  }

  private static List<String> violations(Pattern pattern, String allowedFile) throws IOException {
    List<String> found = new ArrayList<>();
    for (Path source : mainSources()) {
      if (source.getFileName().toString().equals(allowedFile)) {
        continue;
      }
      List<String> lines = Files.readAllLines(source, StandardCharsets.UTF_8);
      for (int i = 0; i < lines.size(); i++) {
        String line = lines.get(i).strip();
        if (line.startsWith("*") || line.startsWith("//") || line.startsWith("/*")) {
          continue;
        }
        if (pattern.matcher(line).find()) {
          found.add(source.getFileName() + ":" + (i + 1) + ": " + line);
        }
      }
    }
    return found;
  }

  @Test
  @DisplayName("registration sources come from ServiceSource only")
  void noSourceLiterals() throws IOException {
    List<String> found = violations(SOURCE_LITERAL, "ServiceSource.java");
    assertTrue(found.isEmpty(), "source literals outside ServiceSource: " + found);
  }

  @Test
  @DisplayName("the mode is switched on in GateClass only")
  void noCopiedModeSwitch() throws IOException {
    List<String> found = violations(MODE_SWITCH, "GateClass.java");
    assertTrue(found.isEmpty(), "mode switches outside GateClass: " + found);
  }

  @Test
  @DisplayName("no severity is picked by a ternary")
  void noSeverityTernary() throws IOException {
    List<String> found = violations(SEVERITY_TERNARY, "GateClass.java");
    assertTrue(found.isEmpty(), "severity ternaries: " + found);
  }
}
