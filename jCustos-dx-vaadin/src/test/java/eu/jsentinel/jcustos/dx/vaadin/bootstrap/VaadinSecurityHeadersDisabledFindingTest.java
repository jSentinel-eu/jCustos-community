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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.net.vaadin.SecurityHeaders;
import eu.jsentinel.jcustos.net.vaadin.SecurityHeadersInitializer;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL080 (CWE-1021, CWE-693, decision SL080-D2): a security response header switched off by
 * configuration shows up in the runtime report of {@code VaadinSecurity.bootstrap()} as
 * {@code vaadin/security-headers-disabled} - INFO in DEVELOPMENT, WARNING in PRODUCTION, ERROR in
 * STRICT - and in {@link JCustosRuntime#log()}. Until the review of SL080 the switch-off was one
 * WARN line per header and JVM and the runtime report said nothing. The configuration is applied
 * by the real {@link SecurityHeadersInitializer} over a servlet context answered by a JDK dynamic
 * proxy; the bootstrap is the real one. No mocks.
 */
@DisplayName("VaadinSecurity.bootstrap() - switched-off security headers are reported (SL080)")
class VaadinSecurityHeadersDisabledFindingTest {

  private static final String CODE = "vaadin/security-headers-disabled";

  @BeforeEach
  @AfterEach
  void reset() throws ServletException {
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    VaadinSessionRevocation.useSessionStore(null);
    VaadinAuthenticationAssurance.reset();
    SubjectStores.reset();
    // the defaults switch nothing off
    start(Map.of());
  }

  private static VaadinJCustosBootstrap bootstrap(JCustosBootstrapMode mode) {
    return VaadinSecurity.bootstrap()
        .mode(mode)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging());
  }

  @Test
  @DisplayName("PRODUCTION: one WARNING naming the header and its key, also in log()")
  void productionWarns() throws ServletException {
    start(Map.of("jcustos.security-headers.x-content-type-options", "off"));
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.PRODUCTION).install();

    List<JCustosBootstrapWarning> findings = findings(runtime.warnings());
    assertEquals(1, findings.size(), runtime.log());
    assertEquals(Severity.WARNING, findings.getFirst().severity());
    assertTrue(findings.getFirst().message().contains(SecurityHeaders.X_CONTENT_TYPE_OPTIONS),
        findings.getFirst().message());
    assertTrue(findings.getFirst().message()
            .contains("jcustos.security-headers.x-content-type-options"),
        findings.getFirst().message());
    assertTrue(runtime.log().contains(CODE), runtime.log());
  }

  @Test
  @DisplayName("frame-ancestors=off names both frame headers in one finding")
  void frameAncestorsOffNamesBoth() throws ServletException {
    start(Map.of(SecurityHeaders.FRAME_ANCESTORS_PROPERTY, "off"));
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.PRODUCTION).install();

    List<JCustosBootstrapWarning> findings = findings(runtime.warnings());
    assertEquals(1, findings.size(), runtime.log());
    assertTrue(findings.getFirst().message().contains(SecurityHeaders.CONTENT_SECURITY_POLICY));
    assertTrue(findings.getFirst().message().contains(SecurityHeaders.X_FRAME_OPTIONS));
  }

  @Test
  @DisplayName("DEVELOPMENT: an INFO")
  void developmentInforms() throws ServletException {
    start(Map.of("jcustos.security-headers.referrer-policy", "off"));
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();
    List<JCustosBootstrapWarning> findings = findings(runtime.warnings());
    assertEquals(1, findings.size(), runtime.log());
    assertEquals(Severity.INFO, findings.getFirst().severity());
  }

  @Test
  @DisplayName("STRICT: an ERROR, the start is refused")
  void strictRefuses() throws ServletException {
    start(Map.of("jcustos.security-headers.x-frame-options", "off"));
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(JCustosBootstrapMode.STRICT).install());
    List<JCustosBootstrapWarning> findings = findings(refused.warnings());
    assertEquals(1, findings.size(), refused.getMessage());
    assertEquals(Severity.ERROR, findings.getFirst().severity());
  }

  @Test
  @DisplayName("no finding: a changed value is not a switch-off")
  void changedValueIsNotReported() throws ServletException {
    start(Map.of(SecurityHeaders.FRAME_ANCESTORS_PROPERTY, "'self'",
        "jcustos.security-headers.referrer-policy", "same-origin"));
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.PRODUCTION).install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.log());
  }

  @Test
  @DisplayName("no finding: the defaults")
  void defaultsAreNotReported() {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.PRODUCTION).install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.log());
  }

  private static List<JCustosBootstrapWarning> findings(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code())).toList();
  }

  /** Runs the real initialiser over a servlet context with {@code params} as init parameters. */
  private static void start(Map<String, String> params) throws ServletException {
    ServletContext context = proxy(ServletContext.class, (method, args) -> switch (method) {
      case "getInitParameter" -> params.get((String) args[0]);
      case "addFilter" -> proxy(FilterRegistration.Dynamic.class, (m, a) -> null);
      default -> throw new UnsupportedOperationException(method);
    });
    new SecurityHeadersInitializer().onStartup(Set.of(), context);
  }

  @FunctionalInterface
  private interface Answer {
    Object answer(String method, Object[] args);
  }

  private static <T> T proxy(Class<T> type, Answer answer) {
    return type.cast(Proxy.newProxyInstance(
        VaadinSecurityHeadersDisabledFindingTest.class.getClassLoader(),
        new Class<?>[] {type}, (self, method, args) -> switch (method.getName()) {
          case "toString" -> type.getSimpleName() + "-proxy";
          case "hashCode" -> System.identityHashCode(self);
          case "equals" -> self == args[0];
          default -> answer.answer(method.getName(), args == null ? new Object[0] : args);
        }));
  }
}
