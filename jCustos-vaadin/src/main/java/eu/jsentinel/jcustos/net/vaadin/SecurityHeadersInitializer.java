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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContainerInitializer;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;

import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;

/**
 * Registers {@link SecurityHeadersFilter} as {@value #FILTER_NAME} on {@code /*} for every
 * dispatcher type, before the filters of {@code web.xml} (SL080, CWE-1021, CWE-693). Found
 * through {@code META-INF/services/jakarta.servlet.ServletContainerInitializer} of
 * jCustos-vaadin - the way Vaadin registers itself - so every application with jCustos-vaadin
 * sends the {@link SecurityHeaders} without configuring anything.
 * <p>
 * The configuration is read from the servlet context's init parameters ({@code <context-param>}
 * in {@code web.xml}), then from the system properties of the same keys. A filter already
 * registered under {@value #FILTER_NAME} - in {@code web.xml}, with its own init parameters -
 * is kept. When every header is switched off, nothing is registered. Every header switched off
 * is logged once per JVM as a warning; a value with a control character refuses the start.
 * <p>
 * The configuration in effect is kept for the runtime report: {@link SecurityHeaders#applied()}
 * answers it, and the Vaadin bootstrap of jCustos-dx-vaadin reports every header it switches off as
 * {@code vaadin/security-headers-disabled} in {@code JCustosRuntime.warnings()} and
 * {@code JCustosRuntime.log()}.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SecurityHeadersInitializer implements ServletContainerInitializer, HasLogger {

  /** The name the filter is registered under. */
  public static final String FILTER_NAME = "jcustos-security-headers";

  /** The headers already reported as switched off in this JVM. */
  private static final Set<String> WARNED = ConcurrentHashMap.newKeySet();

  /** Public for {@code ServiceLoader}. */
  public SecurityHeadersInitializer() {
  }

  @Override
  public void onStartup(Set<Class<?>> classes, ServletContext context) throws ServletException {
    if (context == null) {
      return;
    }
    UnaryOperator<String> lookup = key -> {
      String value = context.getInitParameter(key);
      return value != null ? value : System.getProperty(key);
    };
    SecurityHeaders headers;
    try {
      headers = SecurityHeaders.fromConfiguration(lookup);
    } catch (IllegalArgumentException invalid) {
      throw new ServletException(invalid.getMessage(), invalid);
    }
    warnDisabled(headers);
    if (headers.headers().isEmpty()) {
      SecurityHeaders.recordApplied(headers);
      return;
    }
    FilterRegistration.Dynamic registration =
        context.addFilter(FILTER_NAME, new SecurityHeadersFilter(headers));
    if (registration == null) {
      // registered under this name already, e.g. in web.xml - that registration applies, and
      // its filter records its own configuration when the container initialises it
      return;
    }
    SecurityHeaders.recordApplied(headers);
    registration.setAsyncSupported(true);
    registration.addMappingForUrlPatterns(EnumSet.allOf(DispatcherType.class), false, "/*");
  }

  /** Logs every header {@code headers} switched off, once per header and JVM. */
  static void warnDisabled(SecurityHeaders headers) {
    for (String name : headers.disabled()) {
      if (WARNED.add(name)) {
        HasLogger.staticLogger().warn("security-headers/disabled: {} is switched off by "
            + "configuration ({}); responses of this application are sent without it",
            name, SecurityHeaders.propertyOf(name));
      }
    }
  }

  /** The headers reported as switched off so far; for the tests of this package. */
  static Set<String> warnedHeaders() {
    return Set.copyOf(WARNED);
  }

  /** Re-arms the once-per-JVM warnings and forgets the applied configuration; for tests. */
  static void resetWarnings() {
    WARNED.clear();
    SecurityHeaders.forgetApplied();
  }
}
