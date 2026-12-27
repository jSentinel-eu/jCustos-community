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

import eu.jsentinel.jcustos.net.vaadin.SecurityHeaders;
import eu.jsentinel.jcustos.net.vaadin.SecurityHeadersInitializer;
import jakarta.servlet.ServletContainerInitializer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL080 (CWE-1021, CWE-693): the application generated from the jcustos-vaadin skill
 * ({@code demo-jcustos-vaadin-rest-client}) sends the security response headers of jCustos-vaadin.
 * Its class path carries {@link SecurityHeadersInitializer} through {@code META-INF/services},
 * and its descriptor switches no header off. The servlet container runs every
 * {@code ServletContainerInitializer} of {@code META-INF/services} whatever
 * {@code metadata-complete} says - that attribute only switches off the annotation and
 * web-fragment scanning; only a jar left out by an {@code <absolute-ordering>} is skipped - so
 * the descriptor must not carry one. Every response then carries the
 * {@link SecurityHeaders#defaults()}. The response itself is checked end to end over a real
 * Jetty in {@code SecurityHeadersEndToEndTest} of jCustos-vaadin-it.
 */
@DisplayName("SL080 - the generated application sends the security response headers")
class SecurityHeadersWiringTest {

  @Test
  @DisplayName("the initializer is on the class path; the descriptor keeps it, changes no header")
  void initializerIsWired() throws Exception {
    assertTrue(ServiceLoader.load(ServletContainerInitializer.class).stream()
        .anyMatch(provider -> provider.type() == SecurityHeadersInitializer.class));

    Path descriptor = Path.of("src/main/webapp/WEB-INF/web.xml");
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.setNamespaceAware(true);
    Document document = factory.newDocumentBuilder().parse(descriptor.toFile());
    // an <absolute-ordering> could leave the jar of jCustos-vaadin out, and with it the
    // initialiser; metadata-complete has no effect on it
    assertEquals(0, document.getElementsByTagNameNS("*", "absolute-ordering").getLength(),
        "the descriptor must not restrict the jars whose initialisers run");

    NodeList names = document.getElementsByTagNameNS("*", "param-name");
    for (int i = 0; i < names.getLength(); i++) {
      String name = ((Element) names.item(i)).getTextContent().trim();
      assertFalse(name.startsWith(SecurityHeaders.PROPERTY_PREFIX),
          "the generated application must not change the security headers: " + name);
    }
    assertTrue(Files.readString(descriptor).contains(SecurityHeadersInitializer.FILTER_NAME),
        "the descriptor documents the filter");
  }
}
