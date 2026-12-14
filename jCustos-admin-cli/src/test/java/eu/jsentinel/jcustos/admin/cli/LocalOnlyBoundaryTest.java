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
package eu.jsentinel.jcustos.admin.cli;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * S12 (00.86.00; Architecture-WebAuthn 8.2, acceptance "local only"): the emergency access is
 * a host command and never reachable over the network. Checked on the sources of the reactor:
 * <ul>
 *   <li>no module of the reactor depends on {@code jCustos-admin-cli} (the BOM only lists it),
 *       so no web adapter, demo or bootstrap can call the {@code EmergencyAccessService};</li>
 *   <li>no main source outside {@code jCustos-core}, {@code jCustos-admin-cli} and the test
 *       kits issues an emergency link ({@code EnrolmentLinkPurpose.EMERGENCY}) or uses the admin
 *       packages;</li>
 *   <li>the main sources of {@code jCustos-admin-cli} open no port and use no HTTP or UI
 *       framework.</li>
 * </ul>
 */
@DisplayName("S12 - the emergency access is local only")
class LocalOnlyBoundaryTest {

  private static final Pattern MODULE = Pattern.compile("<module>([^<]+)</module>");
  private static final String THIS_MODULE = "jCustos-admin-cli";

  private static Path reactor;
  private static List<String> modules;

  @BeforeAll
  static void findReactor() throws IOException {
    Path module = Path.of("").toAbsolutePath();
    reactor = module.getParent();
    Path rootPom = reactor == null ? null : reactor.resolve("pom.xml");
    assumeTrue(rootPom != null && Files.isRegularFile(rootPom)
        && module.getFileName().toString().equals(THIS_MODULE), "not run inside the reactor");
    modules = new ArrayList<>();
    Matcher matcher = MODULE.matcher(Files.readString(rootPom, StandardCharsets.UTF_8));
    while (matcher.find()) {
      modules.add(matcher.group(1).trim());
    }
    assertTrue(modules.contains(THIS_MODULE), "the module is registered in the reactor");
  }

  private static List<Path> mainSources(String module) throws IOException {
    Path sources = reactor.resolve(module).resolve("src/main/java");
    if (!Files.isDirectory(sources)) {
      return List.of();
    }
    try (Stream<Path> files = Files.walk(sources)) {
      return files.filter(path -> path.toString().endsWith(".java")).toList();
    }
  }

  @Test
  @DisplayName("no module depends on jCustos-admin-cli; the BOM lists it")
  void nobodyDependsOnTheCommand() throws IOException {
    List<String> dependents = new ArrayList<>();
    for (String module : modules) {
      if (module.equals(THIS_MODULE)) {
        continue;
      }
      Path pom = reactor.resolve(module).resolve("pom.xml");
      if (Files.isRegularFile(pom) && Files.readString(pom, StandardCharsets.UTF_8)
          .contains("<artifactId>" + THIS_MODULE + "</artifactId>")) {
        dependents.add(module);
      }
    }
    assertEquals(List.of("jCustos-bom"), dependents);
  }

  @Test
  @DisplayName("only jCustos-core and jCustos-admin-cli know the emergency link")
  void noOtherIssuer() throws IOException {
    List<String> offenders = new ArrayList<>();
    for (String module : modules) {
      if (module.equals(THIS_MODULE) || module.equals("jCustos-core")
          || module.endsWith("-testkit")) {
        // the test kits check the stores' contracts with every purpose, emergency included
        continue;
      }
      for (Path source : mainSources(module)) {
        String text = Files.readString(source, StandardCharsets.UTF_8);
        if (text.contains("EnrolmentLinkPurpose.EMERGENCY")
            || text.contains("eu.jsentinel.jcustos.admin.")) {
          offenders.add(reactor.relativize(source).toString());
        }
      }
    }
    assertEquals(List.of(), offenders);
  }

  @Test
  @DisplayName("the command opens no port and uses no HTTP or UI framework")
  void noNetwork() throws IOException {
    List<Path> sources = mainSources(THIS_MODULE);
    assertFalse(sources.isEmpty());
    for (Path source : sources) {
      String text = Files.readString(source, StandardCharsets.UTF_8);
      for (String forbidden : List.of("com.sun.net.httpserver", "ServerSocket", "java.net.http",
          "SocketChannel", "jakarta.servlet", "com.vaadin", "eu.jsentinel.jcustos.rest")) {
        assertFalse(text.contains(forbidden), source.getFileName() + " uses " + forbidden);
      }
    }
  }
}
