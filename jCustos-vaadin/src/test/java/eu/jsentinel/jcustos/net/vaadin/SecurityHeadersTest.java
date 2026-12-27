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
package eu.jsentinel.jcustos.net.vaadin;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContainerInitializer;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL080 (CWE-1021, CWE-693): every response of a Vaadin application with jCustos-vaadin carries
 * {@code Content-Security-Policy: frame-ancestors 'none'}, {@code X-Frame-Options: DENY},
 * {@code X-Content-Type-Options: nosniff} and {@code Referrer-Policy: no-referrer}; each header
 * is configurable or can be switched off, which is logged once; a header the response already
 * carries is not contradicted; a value with a control character refuses the start. The servlet
 * objects are JDK dynamic proxies over plain maps - no mocking library; the filter chain is a
 * lambda. The end-to-end check over a real Jetty is {@code SecurityHeadersEndToEndTest} in
 * jCustos-vaadin-it.
 */
@DisplayName("SL080 - security response headers of jCustos-vaadin")
class SecurityHeadersTest {

  private final Map<String, String> systemProperties = new LinkedHashMap<>();

  @BeforeEach
  @AfterEach
  void reset() {
    SecurityHeadersInitializer.resetWarnings();
    systemProperties.keySet().forEach(System::clearProperty);
  }

  @Test
  @DisplayName("the defaults: frame protection, nosniff, no-referrer")
  void defaults() {
    assertEquals(Map.of(
            "Content-Security-Policy", "frame-ancestors 'none'",
            "X-Frame-Options", "DENY",
            "X-Content-Type-Options", "nosniff",
            "Referrer-Policy", "no-referrer"),
        SecurityHeaders.defaults().headers());
    assertTrue(SecurityHeaders.defaults().disabled().isEmpty());
  }

  @Test
  @DisplayName("frame-ancestors 'self' changes the frame headers only")
  void frameAncestorsSelf() {
    Map<String, String> headers = SecurityHeaders.fromConfiguration(
        Map.of(SecurityHeaders.FRAME_ANCESTORS_PROPERTY, "'self'")::get).headers();
    assertEquals("frame-ancestors 'self'", headers.get("Content-Security-Policy"));
    assertEquals("SAMEORIGIN", headers.get("X-Frame-Options"));
    assertEquals("nosniff", headers.get("X-Content-Type-Options"));
    assertEquals("no-referrer", headers.get("Referrer-Policy"));
  }

  @Test
  @DisplayName("a frame-ancestors list X-Frame-Options cannot express sends the policy only")
  void frameAncestorsOtherOrigin() {
    Map<String, String> headers = SecurityHeaders.fromConfiguration(Map.of(
        SecurityHeaders.FRAME_ANCESTORS_PROPERTY, "https://portal.example.test")::get).headers();
    assertEquals("frame-ancestors https://portal.example.test",
        headers.get("Content-Security-Policy"));
    assertNull(headers.get("X-Frame-Options"));
    assertEquals(3, headers.size());
  }

  @Test
  @DisplayName("off switches exactly one header off and reports it")
  void offSwitchesOneHeaderOff() {
    SecurityHeaders headers = SecurityHeaders.fromConfiguration(
        Map.of("jcustos.security-headers.referrer-policy", "off")::get);
    assertFalse(headers.headers().containsKey("Referrer-Policy"));
    assertEquals(3, headers.headers().size());
    assertEquals(List.of("Referrer-Policy"), headers.disabled());
  }

  @Test
  @DisplayName("a property of a single header replaces its value")
  void singleHeaderValue() {
    Map<String, String> headers = SecurityHeaders.fromConfiguration(Map.of(
        "jcustos.security-headers.referrer-policy", "same-origin",
        "jcustos.security-headers.content-security-policy",
        "frame-ancestors 'none'; object-src 'none'")::get).headers();
    assertEquals("same-origin", headers.get("Referrer-Policy"));
    assertEquals("frame-ancestors 'none'; object-src 'none'",
        headers.get("Content-Security-Policy"));
    assertEquals("DENY", headers.get("X-Frame-Options"));
  }

  @Test
  @DisplayName("a value with a control character is refused - no header injection")
  void controlCharacterIsRefused() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> SecurityHeaders.fromConfiguration(Map.of(SecurityHeaders.FRAME_ANCESTORS_PROPERTY,
            "'self'\r\nSet-Cookie: x=1")::get));
    assertFalse(refused.getMessage().contains("Set-Cookie"), refused.getMessage());
  }

  @Test
  @DisplayName("the filter sets every header on an HTTP response and calls the chain")
  void filterSetsTheHeaders() throws Exception {
    Map<String, String> sent = new LinkedHashMap<>();
    AtomicBoolean chained = new AtomicBoolean();
    new SecurityHeadersFilter().doFilter(request(), response(sent),
        (req, res) -> chained.set(true));

    assertTrue(chained.get());
    assertEquals(SecurityHeaders.defaults().headers(), sent);
  }

  @Test
  @DisplayName("the filter leaves a header the response already carries")
  void filterKeepsAnExistingHeader() throws Exception {
    Map<String, String> sent = new LinkedHashMap<>();
    sent.put("X-Frame-Options", "SAMEORIGIN");
    new SecurityHeadersFilter().doFilter(request(), response(sent), (req, res) -> { });

    assertEquals("SAMEORIGIN", sent.get("X-Frame-Options"));
    assertEquals("nosniff", sent.get("X-Content-Type-Options"));
  }

  @Test
  @DisplayName("the no-argument filter reads its init parameter, the context, then the system property")
  void filterReadsItsConfiguration() throws Exception {
    systemProperties.put("jcustos.security-headers.referrer-policy", "");
    System.setProperty("jcustos.security-headers.referrer-policy", "same-origin");
    SecurityHeadersFilter filter = new SecurityHeadersFilter();
    filter.init(filterConfig(Map.of(SecurityHeaders.FRAME_ANCESTORS_PROPERTY, "'self'"),
        context(Map.of("jcustos.security-headers.x-content-type-options", "off"),
            new ArrayList<>())));

    Map<String, String> headers = filter.headers().headers();
    assertEquals("frame-ancestors 'self'", headers.get("Content-Security-Policy"));
    assertEquals("same-origin", headers.get("Referrer-Policy"));
    assertFalse(headers.containsKey("X-Content-Type-Options"));
    assertEquals(Set.of("X-Content-Type-Options"), SecurityHeadersInitializer.warnedHeaders());
    // the runtime report reads the configuration of the filter the container initialised
    assertEquals(List.of("X-Content-Type-Options"),
        SecurityHeaders.applied().orElseThrow().disabled());
  }

  @Test
  @DisplayName("the initializer is registered through META-INF/services")
  void initializerIsDiscovered() {
    assertTrue(ServiceLoader.load(ServletContainerInitializer.class).stream()
        .anyMatch(p -> p.type() == SecurityHeadersInitializer.class));
  }

  @Test
  @DisplayName("the initializer registers the filter on /* for every dispatcher type, async")
  void initializerRegistersTheFilter() throws ServletException {
    List<Object[]> registrations = new ArrayList<>();
    new SecurityHeadersInitializer().onStartup(Set.of(), context(Map.of(), registrations));

    assertEquals(1, registrations.size());
    Object[] registration = registrations.getFirst();
    assertEquals(SecurityHeadersInitializer.FILTER_NAME, registration[0]);
    SecurityHeadersFilter filter = assertInstanceOf(SecurityHeadersFilter.class, registration[1]);
    assertEquals(SecurityHeaders.defaults().headers(), filter.headers().headers());
    assertEquals(EnumSet.allOf(DispatcherType.class), registration[2]);
    assertEquals(List.of("/*"), registration[3]);
    assertSame(Boolean.TRUE, registration[4]);
    assertTrue(SecurityHeadersInitializer.warnedHeaders().isEmpty());
    assertEquals(SecurityHeaders.defaults().headers(),
        SecurityHeaders.applied().orElseThrow().headers());
  }

  @Test
  @DisplayName("a filter of web.xml under the same name is kept; its own init records the configuration")
  void webXmlFilterRecordsItsOwnConfiguration() throws ServletException {
    ServletContext alreadyRegistered = proxy(ServletContext.class, (method, args) ->
        switch (method) {
          case "getInitParameter" -> null;
          case "addFilter" -> null;
          default -> throw new UnsupportedOperationException(method);
        });
    new SecurityHeadersInitializer().onStartup(Set.of(), alreadyRegistered);
    assertTrue(SecurityHeaders.applied().isEmpty());

    new SecurityHeadersFilter().init(filterConfig(
        Map.of("jcustos.security-headers.referrer-policy", "off"), alreadyRegistered));
    assertEquals(List.of("Referrer-Policy"),
        SecurityHeaders.applied().orElseThrow().disabled());
  }

  @Test
  @DisplayName("nothing applied before an initialiser or configuring filter has run")
  void nothingAppliedBeforeStartup() {
    assertTrue(SecurityHeaders.applied().isEmpty());
  }

  @Test
  @DisplayName("a header switched off is warned about once, however often the application starts")
  void disabledHeaderIsWarnedOnce() throws ServletException {
    Map<String, String> params = Map.of("jcustos.security-headers.x-frame-options", "off");
    List<Object[]> registrations = new ArrayList<>();
    new SecurityHeadersInitializer().onStartup(Set.of(), context(params, registrations));
    new SecurityHeadersInitializer().onStartup(Set.of(), context(params, registrations));

    assertEquals(Set.of("X-Frame-Options"), SecurityHeadersInitializer.warnedHeaders());
    SecurityHeadersFilter filter = (SecurityHeadersFilter) registrations.getFirst()[1];
    assertFalse(filter.headers().headers().containsKey("X-Frame-Options"));
    assertTrue(filter.headers().headers().containsKey("Content-Security-Policy"));
    assertEquals(List.of("X-Frame-Options"),
        SecurityHeaders.applied().orElseThrow().disabled());
  }

  @Test
  @DisplayName("everything switched off registers no filter")
  void allOffRegistersNothing() throws ServletException {
    List<Object[]> registrations = new ArrayList<>();
    new SecurityHeadersInitializer().onStartup(Set.of(), context(Map.of(
        SecurityHeaders.FRAME_ANCESTORS_PROPERTY, "off",
        "jcustos.security-headers.x-content-type-options", "off",
        "jcustos.security-headers.referrer-policy", "off"), registrations));
    assertTrue(registrations.isEmpty());
    assertEquals(4, SecurityHeadersInitializer.warnedHeaders().size());
    // nothing registered, yet the switch-off stays visible to the runtime report
    assertEquals(4, SecurityHeaders.applied().orElseThrow().disabled().size());
  }

  @Test
  @DisplayName("a control character in the configuration refuses the start")
  void invalidConfigurationRefusesTheStart() {
    assertThrows(ServletException.class, () -> new SecurityHeadersInitializer().onStartup(
        Set.of(), context(Map.of("jcustos.security-headers.referrer-policy", "a\nb"),
            new ArrayList<>())));
  }

  // ── JDK dynamic proxies over plain data ──────────────────────────

  private static ServletRequest request() {
    return proxy(ServletRequest.class, (method, args) -> null);
  }

  private static HttpServletResponse response(Map<String, String> sent) {
    return proxy(HttpServletResponse.class, (method, args) -> switch (method) {
      case "containsHeader" -> sent.containsKey((String) args[0]);
      case "setHeader" -> {
        sent.put((String) args[0], (String) args[1]);
        yield null;
      }
      default -> throw new UnsupportedOperationException(method);
    });
  }

  private static FilterConfig filterConfig(Map<String, String> params, ServletContext context) {
    return proxy(FilterConfig.class, (method, args) -> switch (method) {
      case "getInitParameter" -> params.get((String) args[0]);
      case "getServletContext" -> context;
      default -> throw new UnsupportedOperationException(method);
    });
  }

  /** A servlet context answering init parameters; addFilter records name, filter and mapping. */
  private static ServletContext context(Map<String, String> params, List<Object[]> registrations) {
    return proxy(ServletContext.class, (method, args) -> switch (method) {
      case "getInitParameter" -> params.get((String) args[0]);
      case "addFilter" -> {
        Object[] registration = new Object[5];
        registration[0] = args[0];
        registration[1] = args[1];
        registrations.add(registration);
        yield proxy(FilterRegistration.Dynamic.class, (m, a) -> switch (m) {
          case "setAsyncSupported" -> {
            registration[4] = a[0];
            yield null;
          }
          case "addMappingForUrlPatterns" -> {
            registration[2] = a[0];
            registration[3] = List.of((String[]) a[2]);
            yield null;
          }
          default -> throw new UnsupportedOperationException(m);
        });
      }
      default -> throw new UnsupportedOperationException(method);
    });
  }

  @FunctionalInterface
  private interface Answer {
    Object answer(String method, Object[] args);
  }

  private static <T> T proxy(Class<T> type, Answer answer) {
    return type.cast(Proxy.newProxyInstance(SecurityHeadersTest.class.getClassLoader(),
        new Class<?>[] {type}, (self, method, args) -> switch (method.getName()) {
          case "toString" -> type.getSimpleName() + "-proxy";
          case "hashCode" -> System.identityHashCode(self);
          case "equals" -> self == args[0];
          default -> answer.answer(method.getName(), args == null ? new Object[0] : args);
        }));
  }
}
