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
package eu.jsentinel.jcustos.logout.vaadin;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinServletRequest;
import jakarta.servlet.http.HttpServletMapping;
import jakarta.servlet.http.MappingMatch;

/**
 * The location of the application's login route for {@code Page.setLocation} after a logout
 * (SL221, CWE-684, since 00.87.00).
 *
 * <p>{@code Page.setLocation} runs {@code window.open(location, '_self')} in the browser, which
 * resolves a path with a leading slash against the root of the host, not against the
 * {@code base href} of the application. A target {@code "/" + loginRouteName()} therefore sent an
 * application deployed under a context path such as {@code /app} - or a Vaadin servlet mapped
 * below a prefix such as {@code /ui/*} - to {@code https://host/login}, outside the application
 * and possibly into another application on the same host. {@link #loginLocation()} places the
 * login route below the context path and the servlet path of the current request.
 *
 * <p>{@link VaadinLogoutService} (its convenience constructors) and the OIDC logout view of
 * {@code jCustos-identity-oidc-vaadin} share it, so both logout paths send the browser to the
 * same location.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class VaadinLoginRoute {

  private VaadinLoginRoute() {
  }

  /**
   * The login route ({@link JCustosServiceResolver#loginRouteName()}) for the current request:
   * {@code contextPath + servletPrefix + "/" + loginRouteName()}, for instance {@code /app/login},
   * {@code /app/ui/login} for a Vaadin servlet mapped to {@code /ui/*}, or {@code /login} at the
   * root. Only a path mapping of the servlet ({@code /ui/*}) adds its prefix. Without a current
   * request - a logout on a background thread - the bare route name
   * without a leading slash, which the browser resolves against the application's
   * {@code base href}.
   *
   * @return the location; never {@code null}
   */
  public static String loginLocation() {
    String route = JCustosServiceResolver.loginRouteName();
    VaadinRequest request = VaadinRequest.getCurrent();
    if (request == null) {
      return route;
    }
    String servletPrefix = request instanceof VaadinServletRequest servletRequest
        ? servletPrefixOf(servletRequest)
        : "";
    return nullToEmpty(request.getContextPath()) + servletPrefix + "/" + route;
  }

  /**
   * The prefix of a path mapping such as {@code /ui/*}: {@code /ui}. Only a path mapping places
   * the routes below the servlet path; for {@code /*} the prefix is empty, and the servlet path
   * of a default ({@code /}), exact or extension mapping is the request path itself, not a
   * prefix.
   */
  private static String servletPrefixOf(VaadinServletRequest request) {
    HttpServletMapping mapping;
    try {
      mapping = request.getHttpServletMapping();
    } catch (RuntimeException unsupported) {
      // a request wrapper that does not report its mapping: the routes are taken as at the root
      return "";
    }
    if (mapping == null || mapping.getMappingMatch() != MappingMatch.PATH) {
      return "";
    }
    String pattern = nullToEmpty(mapping.getPattern());
    return pattern.endsWith("/*") ? pattern.substring(0, pattern.length() - 2) : "";
  }

  private static String nullToEmpty(String value) {
    return value == null ? "" : value;
  }
}
