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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.util.Map;
import java.util.Objects;
import java.util.function.UnaryOperator;

/**
 * Sets the {@link SecurityHeaders} on every HTTP response before the request is handled
 * (SL080, CWE-1021, CWE-693): pages, UIDL and heartbeat requests, static resources and error
 * pages alike.
 * <p>
 * A header the response already carries is left alone, so an application or an inner filter
 * that sets its own value is not contradicted; one that sets its value later with
 * {@code setHeader} replaces this filter's. A response that is not an
 * {@link HttpServletResponse} passes unchanged.
 * <p>
 * {@link SecurityHeadersInitializer} registers the filter in every servlet container that runs
 * the initialisers of {@code META-INF/services}. A container that does not - Spring Boot with an
 * embedded Tomcat - registers it itself, with the no-argument constructor, which reads the
 * configuration in {@link #init(FilterConfig)}: the filter's init parameter, then the servlet
 * context's, then the system property of the same key.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SecurityHeadersFilter implements Filter {

  private volatile SecurityHeaders headers;
  private final boolean configuredAtInit;

  /** Reads the configuration in {@link #init(FilterConfig)}; until then the defaults apply. */
  public SecurityHeadersFilter() {
    this.headers = SecurityHeaders.defaults();
    this.configuredAtInit = true;
  }

  /**
   * A filter with fixed headers.
   *
   * @param headers the headers to set
   */
  public SecurityHeadersFilter(SecurityHeaders headers) {
    this.headers = Objects.requireNonNull(headers, "headers");
    this.configuredAtInit = false;
  }

  @Override
  public void init(FilterConfig config) throws ServletException {
    if (!configuredAtInit || config == null) {
      return;
    }
    ServletContext context = config.getServletContext();
    UnaryOperator<String> lookup = key -> {
      String value = config.getInitParameter(key);
      if (value == null && context != null) {
        value = context.getInitParameter(key);
      }
      return value != null ? value : System.getProperty(key);
    };
    try {
      headers = SecurityHeaders.fromConfiguration(lookup);
    } catch (IllegalArgumentException invalid) {
      throw new ServletException(invalid.getMessage(), invalid);
    }
    SecurityHeadersInitializer.warnDisabled(headers);
    SecurityHeaders.recordApplied(headers);
  }

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if (response instanceof HttpServletResponse http) {
      for (Map.Entry<String, String> header : headers.headers().entrySet()) {
        if (!http.containsHeader(header.getKey())) {
          http.setHeader(header.getKey(), header.getValue());
        }
      }
    }
    chain.doFilter(request, response);
  }

  /** The headers this filter sets. */
  public SecurityHeaders headers() {
    return headers;
  }
}
