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

/**
 * Strategy for the Vaadin-side effects of a logout. Existed primarily so
 * {@code VaadinLogoutService} can be unit-tested without a live Vaadin
 * runtime — the default implementation calls the static Vaadin APIs.
 *
 * <p><strong>Failures (SC099, since 00.87.00).</strong> {@code VaadinLogoutService} calls every
 * method on its own, guarded: an exception does not stop the other steps of the logout, and
 * the first one reaches the caller of the logout once the teardown is complete. An
 * implementation should still not throw - {@link DefaultVaadinLogoutGateway} never does - since
 * the logout is then reported as incomplete. The service calls {@link #redirectTo(String)}
 * first, then {@link #closeOtherUis(String)} (session kept open) or
 * {@link #closeVaadinSession()}, and {@link #invalidateHttpSession()} last.</p>
 */
public interface VaadinLogoutGateway {

  /**
   * Tells the browser to navigate to the given path. Implementations
   * should use {@code Page.setLocation(...)} so the navigation survives
   * a subsequent {@link #closeVaadinSession()} or
   * {@link #invalidateHttpSession()} call.
   */
  void redirectTo(String routePath);

  /** Closes the current Vaadin session. */
  void closeVaadinSession();

  /** Invalidates the underlying servlet session. */
  void invalidateHttpSession();

  /**
   * The id of the HTTP session the current request belongs to, or {@code null}
   * when none is bound. Since 00.84.00 (JS-SEC-084) the logout service passes it
   * into {@code SessionPolicy.onLogout} so the logout audit correlates with the
   * login; the default keeps older gateways source-compatible.
   *
   * @return the wrapped session id, or {@code null}
   * @since 00.84.00
   */
  default String currentSessionId() {
    return null;
  }

  /**
   * SB63 (CWE-613): closes every UI of the current Vaadin session except the one the logout
   * runs in, and sends those tabs to {@code routePath} where a push connection can still
   * deliver it. {@code VaadinLogoutService} calls it when the Vaadin session itself is kept
   * open ({@code closeVaadinSessionOnLogout == false}): without it another tab of the
   * session kept its restricted view operable after the subject was gone. The default does
   * nothing, so gateways written before 00.84.30 stay source-compatible; such a gateway
   * leaves the other tabs open.
   *
   * @param routePath the path the other tabs are sent to, the same the logout redirects to
   * @since 00.84.30
   */
  default void closeOtherUis(String routePath) {
    // no-op by default - see the Javadoc
  }
}
