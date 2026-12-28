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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;

import java.util.List;

/**
 * Default {@link VaadinLogoutGateway} backed by the static Vaadin APIs.
 * Calls become safe no-ops when there is no current UI / session, so the
 * gateway can be invoked from background threads without blowing up.
 */
public final class DefaultVaadinLogoutGateway implements VaadinLogoutGateway, HasLogger {

  @Override
  public void redirectTo(String routePath) {
    UI ui = UI.getCurrent();
    if (ui == null) return;
    // Browser-side redirect — survives subsequent session close/invalidation
    ui.getPage().setLocation(routePath);
  }

  /**
   * Closes the current Vaadin session; a no-op without one. Never throws (SC099): a failure is
   * logged with the class of the exception.
   */
  @Override
  public void closeVaadinSession() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) return;
    try {
      session.close();
    } catch (RuntimeException closeFailure) {
      logger().warn("Closing the Vaadin session after a logout failed ({})",
          closeFailure.getClass().getName());
    }
  }

  /**
   * SB63 (CWE-613): under the session lock, every UI of the current session other than
   * {@link UI#getCurrent()} is closed and removed from the session at once, so a client
   * message it sends afterwards finds no UI and is answered with Vaadin's UI-not-found
   * message instead of being executed. A UI with an active push connection is first sent to
   * {@code routePath} and pushed, so the tab visibly leaves its view (best effort); every
   * other tab learns of the logout with its next request. Without a current UI - a logout
   * from a background thread - all UIs of the session are closed. A no-op without a current
   * session. Never throws.
   *
   * @since 00.84.30
   */
  @Override
  public void closeOtherUis(String routePath) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) return;
    UI current = UI.getCurrent();
    session.lock();
    try {
      for (UI other : List.copyOf(session.getUIs())) {
        if (other != current) {
          closeAndRemove(session, other, routePath);
        }
      }
    } catch (RuntimeException closeFailure) {
      logger().warn("Closing the other UIs of the session after a logout failed ({})",
          closeFailure.getClass().getName());
    } finally {
      session.unlock();
    }
  }

  private void closeAndRemove(VaadinSession session, UI other, String routePath) {
    try {
      other.accessSynchronously(() -> {
        if (routePath != null && other.getPushConfiguration().getPushMode().isEnabled()
            && other.getInternals().getPushConnection() != null
            && other.getInternals().getPushConnection().isConnected()) {
          other.getPage().setLocation(routePath);
          other.push();
        }
        other.close();
        session.removeUI(other);
      });
    } catch (RuntimeException closeFailure) {
      // the next UI is closed regardless; this one at least stays marked as closing
      logger().warn("A UI of the session could not be closed after a logout ({})",
          closeFailure.getClass().getName());
      other.close();
    }
  }

  @Override
  public String currentSessionId() {
    VaadinSession vaadin = VaadinSession.getCurrent();
    if (vaadin == null) return null;
    WrappedSession wrapped = vaadin.getSession();
    return wrapped == null ? null : wrapped.getId();
  }

  /**
   * Invalidates the HTTP session of the current Vaadin session; a no-op without one. Never
   * throws (SC099): a session that is already invalidated - by a {@code LogoutListener}, for
   * example - leaves nothing to do, and any other failure is logged with the class of the
   * exception.
   */
  @Override
  public void invalidateHttpSession() {
    VaadinSession vaadin = VaadinSession.getCurrent();
    if (vaadin == null) return;
    WrappedSession wrapped = vaadin.getSession();
    if (wrapped == null) return;
    try {
      wrapped.invalidate();
    } catch (IllegalStateException alreadyInvalidated) {
      // the container's answer for a session that is invalidated already: nothing left to do
    } catch (RuntimeException invalidateFailure) {
      logger().warn("Invalidating the HTTP session after a logout failed ({})",
          invalidateFailure.getClass().getName());
    }
  }
}
