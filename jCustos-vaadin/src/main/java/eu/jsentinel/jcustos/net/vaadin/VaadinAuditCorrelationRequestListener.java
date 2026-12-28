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
import jakarta.servlet.ServletRequestEvent;
import jakarta.servlet.ServletRequestListener;

/**
 * Binds the correlation scope of a Vaadin request to the end of the servlet request (SC087,
 * CWE-488, CWE-778). Vaadin calls the {@code requestStart} of its interceptors outside the
 * {@code try}/{@code finally} that calls {@code requestEnd}; when an interceptor after
 * {@link VaadinAuditCorrelation} throws there, {@code requestEnd} never comes. The container
 * calls {@link #requestDestroyed(ServletRequestEvent)} in any case, and the listener closes the
 * scope {@link VaadinAuditCorrelation} left open, so no later work on the pooled thread - a REST
 * request, another servlet, an audit of the application - carries the refused request's id.
 * <p>
 * Registered by {@link VaadinAuditCorrelationInitializer}. A container that does not run
 * {@code ServletContainerInitializer}s - an embedded Jetty with a plain
 * {@code ServletContextHandler} - registers it itself:
 * <pre>{@code
 * context.addEventListener(new VaadinAuditCorrelationRequestListener());
 * }</pre>
 * Without it {@link VaadinAuditCorrelation} reports
 * {@value VaadinAuditCorrelation#LISTENER_MISSING_CODE} once per JVM and keeps its RF01 fallback.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class VaadinAuditCorrelationRequestListener implements ServletRequestListener {

  /** Public for the container and for manual registration. */
  public VaadinAuditCorrelationRequestListener() {
  }

  /** Marks the request as seen, so {@link VaadinAuditCorrelation} knows the listener is active. */
  @Override
  public void requestInitialized(ServletRequestEvent event) {
    if (event == null || event.getServletRequest() == null) {
      return;
    }
    event.getServletRequest().setAttribute(VaadinAuditCorrelation.LISTENER_ATTRIBUTE, Boolean.TRUE);
  }

  /** Closes a correlation scope the request left open; never throws. */
  @Override
  public void requestDestroyed(ServletRequestEvent event) {
    if (event == null) {
      return;
    }
    try {
      VaadinAuditCorrelation.closeAtRequestEnd(event.getServletRequest());
    } catch (RuntimeException ignored) {
      // a request whose attributes can no longer be read leaves the RF01 fallback in charge
    }
  }
}
