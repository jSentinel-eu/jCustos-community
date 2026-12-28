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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.router.RouteConfiguration;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinResponse;
import com.vaadin.flow.server.VaadinServiceInitListener;
import com.vaadin.flow.server.communication.IndexHtmlRequestListener;
import com.vaadin.flow.server.communication.IndexHtmlResponse;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import org.jsoup.nodes.Document;

import java.io.Serial;
import java.util.Optional;

/**
 * The response headers of the page behind an enrolment link (00.87.00, SC090, CWE-598,
 * CWE-532). Registered through
 * {@code META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener}, it adds an
 * {@link IndexHtmlRequestListener}: when the requested path is the route of an
 * {@link EnrolmentLinkView}, the answer carries {@value #REFERRER_POLICY}{@code : }
 * {@value #NO_REFERRER} and {@value #CACHE_CONTROL}{@code : }{@value #NO_STORE}, and the document
 * head the element {@code <meta name="referrer" content="no-referrer">}.
 *
 * <p>The fragment form of the link ({@link EnrolmentLinkView#linkUrl(String, String)}) carries the
 * token where no request line and no {@code Referer} shows it. While the deprecated query form is
 * still accepted, a same-origin request the browser sends before the page has removed the token -
 * scripts, styles, the init request of Vaadin - would carry the full address in its
 * {@code Referer}; the policy suppresses it, and {@code no-store} keeps the page out of every
 * cache. The policy holds for this page even where an application relaxed the
 * {@code Referrer-Policy} of {@code SecurityHeaders} for the rest of the site.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class EnrolmentLinkResponseHeaders
    implements VaadinServiceInitListener, IndexHtmlRequestListener {

  @Serial
  private static final long serialVersionUID = 1L;

  /** {@code Referrer-Policy}. */
  public static final String REFERRER_POLICY = "Referrer-Policy";
  /** The policy of the page: {@value}. */
  public static final String NO_REFERRER = "no-referrer";
  /** {@code Cache-Control}. */
  public static final String CACHE_CONTROL = "Cache-Control";
  /** The caching of the page: {@value}. */
  public static final String NO_STORE = "no-store";

  private static final String META_NAME_REFERRER = "referrer";

  /** Registers the listener; called by Vaadin when the service starts. */
  @Override
  public void serviceInit(ServiceInitEvent event) {
    event.addIndexHtmlRequestListener(this);
  }

  @Override
  public void modifyIndexHtmlResponse(IndexHtmlResponse response) {
    if (!isEnrolmentRoute(response.getVaadinRequest())) {
      return;
    }
    VaadinResponse answer = response.getVaadinResponse();
    if (answer != null) {
      answer.setHeader(REFERRER_POLICY, NO_REFERRER);
      answer.setHeader(CACHE_CONTROL, NO_STORE);
    }
    Document document = response.getDocument();
    if (document != null && document.head().selectFirst("meta[name=referrer]") == null) {
      document.head().prependElement("meta")
          .attr("name", META_NAME_REFERRER)
          .attr("content", NO_REFERRER);
    }
  }

  /**
   * @param request the request of the bootstrap page
   * @return whether its path resolves to a subclass of {@link EnrolmentLinkView}; a path that
   *     cannot be resolved counts as no enrolment page
   */
  static boolean isEnrolmentRoute(VaadinRequest request) {
    if (request == null) {
      return false;
    }
    String path = request.getPathInfo();
    if (path == null) {
      return false;
    }
    String route = path.startsWith("/") ? path.substring(1) : path;
    try {
      Optional<Class<? extends Component>> target =
          RouteConfiguration.forApplicationScope().getRoute(route);
      return target.map(EnrolmentLinkView.class::isAssignableFrom).orElse(false);
    } catch (RuntimeException unresolvable) {
      HasLogger.staticLogger().debug("The route of a bootstrap request could not be resolved: {}",
          unresolvable.getClass().getName());
      return false;
    }
  }
}
