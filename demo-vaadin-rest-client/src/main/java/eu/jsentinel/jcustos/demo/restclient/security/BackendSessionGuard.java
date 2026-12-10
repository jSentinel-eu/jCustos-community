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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendException;
import eu.jsentinel.jcustos.demo.restclient.views.MyLoginView;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.router.BeforeEnterEvent;

/**
 * Ends the Vaadin session when the backend no longer accepts its token (SB76, CWE-613,
 * CWE-672).
 * <p>
 * {@code demo-rest} is the authority for users, roles and permissions. It rejects a token
 * with {@code 401} once the user was demoted, deleted or signed out, or once the token
 * expired - and that arrives here as {@link BackendException.Kind#Unauthenticated}. Until
 * 00.85.00 the views answered it with a hint only: the session, its subject and the cached
 * roles stayed, and every view the Vaadin tier decides locally (the audit log, the admin
 * and policy pages) remained open to a user the backend had already revoked.
 * <p>
 * Both methods end the session the same way: the token is removed first, so it is never
 * sent again, then {@link VaadinSessionRevocation#endCurrentSession(String)} clears the
 * subject, the security-version snapshot and a bound token credential, audits
 * {@code SessionInvalidated} with {@value #REASON_BACKEND_UNAUTHENTICATED}, closes the
 * Vaadin session and invalidates the HTTP session. The caller holds the session lock, as
 * every click handler and navigation listener does.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public final class BackendSessionGuard {

  /** Audit reason of a session ended because the backend rejected its token. */
  public static final String REASON_BACKEND_UNAUTHENTICATED = "BackendUnauthenticated";

  private BackendSessionGuard() {
  }

  /**
   * For a click handler or another server round-trip that received
   * {@link BackendException.Kind#Unauthenticated}: ends the session and sends the browser to
   * the login view. The page is reloaded rather than navigated within this UI, because the
   * UI belongs to the session that has just been closed; the reload starts a new one.
   */
  public static void onUnauthenticated() {
    // the reload is queued before the session closes: it is the last answer of this UI, and
    // Vaadin checks the URL through the session the UI still belongs to
    reloadAtLogin(UI.getCurrent());
    endSession();
  }

  /**
   * For a navigation listener that learnt the token is no longer accepted: ends the session,
   * forwards this navigation to the login view - so the protected target is never rendered -
   * and reloads the page there. The forward is answered within the session that is closing;
   * the reload starts a new one, so the login form the user then fills in is not bound to the
   * ended session. In a servlet container the closing session stays attached to its UI until
   * the response is written, as for the framework's own session ends on navigation.
   *
   * @param event the navigation to redirect; non-null
   */
  public static void onUnauthenticated(BeforeEnterEvent event) {
    reloadAtLogin(event.getUI());
    endSession();
    event.forwardTo(MyLoginView.class);
  }

  private static void reloadAtLogin(UI ui) {
    if (ui != null) {
      ui.getPage().setLocation(MyLoginView.NAV);
    }
  }

  private static void endSession() {
    ClientJCustosContext.forgetToken();
    VaadinSessionRevocation.endCurrentSession(REASON_BACKEND_UNAUTHENTICATED);
    try {
      // endCurrentSession has cleared the subject already; this covers a subject store
      // the framework does not know as the current one
      ClientJCustosContext.clear();
    } catch (RuntimeException alreadyGone) {
      HasLogger.staticLogger().debug("Subject already removed from the ended session: {}",
          alreadyGone.getClass().getName());
    }
  }
}
