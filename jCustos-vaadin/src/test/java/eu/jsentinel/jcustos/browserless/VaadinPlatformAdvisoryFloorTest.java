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
package eu.jsentinel.jcustos.browserless;

import com.vaadin.flow.server.Version;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC033 (security analysis 2026-12-22): the Vaadin platform that jCustos-vaadin
 * is built and tested against, and that its published parent hands to every
 * consumer without its own {@code vaadin-bom}, carries none of the advisories
 * OSV lists against the 25.3 line up to Flow 25.3.10.
 * <p>
 * The enforcer execution {@code ban-vulnerable-vaadin} of the community parent
 * already refuses such a build; this test reads what really is on the test
 * class path - the version Flow reports about itself and the Maven metadata
 * of the {@code vaadin-core} and {@code vaadin-icons-flow} jars - so that the
 * floor is also held where the enforcer is skipped. A higher minor or major
 * line counts as above the floor.
 */
@DisplayName("Vaadin platform on the class path is at or above the advisory floor (SC033)")
class VaadinPlatformAdvisoryFloorTest {

  private static final String PIN_HINT =
      "; raise vaadin.version in the community parent (jCustos-community/pom.xml)";

  /** GHSA-g2p2-75pc-2pm6 (high) and GHSA-q4r3-45q2-2846 are fixed in Flow 25.3.11. */
  private static final int[] FLOW_FLOOR = {25, 3, 11};
  /** The platform release that brings Flow 25.3.11. */
  private static final int[] VAADIN_CORE_FLOOR = {25, 3, 10};
  /** GHSA-4j9p-q6f9-vmwg (SVG loaded through Icon src) is fixed in 25.3.6. */
  private static final int[] ICONS_FLOOR = {25, 3, 6};

  @Test
  @DisplayName("Flow (flow-server) is at least 25.3.11")
  void flowIsAtOrAboveTheFloor() {
    int[] flow = {Version.getMajorVersion(), Version.getMinorVersion(), Version.getRevision()};
    assertTrue(atOrAbove(flow, FLOW_FLOOR),
        "Flow " + Version.getFullVersion() + " is below 25.3.11 and carries GHSA-g2p2-75pc-2pm6"
            + " (upload limits not enforced) and GHSA-q4r3-45q2-2846" + PIN_HINT);
  }

  @Test
  @DisplayName("vaadin-core is at least 25.3.10")
  void vaadinCoreIsAtOrAboveTheFloor() {
    String version = mavenVersion("vaadin-core");
    assertTrue(atOrAbove(parse(version), VAADIN_CORE_FLOOR),
        "vaadin-core " + version + " is below 25.3.10 and brings a Flow with GHSA-g2p2-75pc-2pm6" + PIN_HINT);
  }

  @Test
  @DisplayName("vaadin-icons-flow is at least 25.3.6")
  void iconsAreAtOrAboveTheFloor() {
    String version = mavenVersion("vaadin-icons-flow");
    assertTrue(atOrAbove(parse(version), ICONS_FLOOR),
        "vaadin-icons-flow " + version + " is below 25.3.6 and carries GHSA-4j9p-q6f9-vmwg" + PIN_HINT);
  }

  @Test
  @DisplayName("the comparison treats a higher line as above and a lower revision as below")
  void comparisonOrdersVersionsNumerically() {
    assertTrue(atOrAbove(parse("25.3.11"), FLOW_FLOOR));
    assertTrue(atOrAbove(parse("25.3.12"), FLOW_FLOOR));
    assertTrue(atOrAbove(parse("25.4.0"), FLOW_FLOOR));
    assertTrue(atOrAbove(parse("26.0.0"), FLOW_FLOOR));
    assertFalse(atOrAbove(parse("25.3.4"), FLOW_FLOOR));
    assertFalse(atOrAbove(parse("25.3.10"), FLOW_FLOOR));
    assertFalse(atOrAbove(parse("25.2.20"), FLOW_FLOOR));
    assertFalse(atOrAbove(parse("24.9.30"), FLOW_FLOOR));
  }

  private static String mavenVersion(String artifactId) {
    String resource = "/META-INF/maven/com.vaadin/" + artifactId + "/pom.properties";
    try (InputStream in = VaadinPlatformAdvisoryFloorTest.class.getResourceAsStream(resource)) {
      assertNotNull(in, resource + " is not on the test class path");
      Properties properties = new Properties();
      properties.load(in);
      String version = properties.getProperty("version");
      assertNotNull(version, resource + " names no version");
      return version;
    } catch (IOException e) {
      throw new AssertionError("could not read " + resource, e);
    }
  }

  /** The leading numeric parts of a version such as 25.3.10 or 25.4.0.beta1. */
  private static int[] parse(String version) {
    return Arrays.stream(version.split("[^0-9]+", 4))
        .limit(3)
        .filter(part -> !part.isEmpty())
        .mapToInt(Integer::parseInt)
        .toArray();
  }

  private static boolean atOrAbove(int[] actual, int[] floor) {
    for (int i = 0; i < floor.length; i++) {
      int part = i < actual.length ? actual[i] : 0;
      if (part != floor[i]) {
        return part > floor[i];
      }
    }
    return true;
  }
}
