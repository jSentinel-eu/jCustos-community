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
package eu.jsentinel.jcustos.authorization.impl;

import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEvent;

/**
 * Opens the package-private fail-closed steps of {@link AuthorizationListener} and
 * {@link VaadinAccessDecisionMapper} to the Browserless tests of the sub-packages, whose
 * route registries hold only their own fixtures.
 */
public final class AuthorizationListenerAccess {

  private AuthorizationListenerAccess() {
  }

  /**
   * See {@link AuthorizationListener#failClosedIfUnhandled(AccessDecision, BeforeEnterEvent)}.
   *
   * @param decision the decision that was applied
   * @param event    the navigation event
   */
  public static void failClosedIfUnhandled(AccessDecision decision, BeforeEnterEvent event) {
    AuthorizationListener.failClosedIfUnhandled(decision, event);
  }

  /**
   * Applies {@code decision} with a fresh {@link VaadinAccessDecisionMapper}.
   *
   * @param decision the decision to apply
   * @param event    the navigation event
   */
  public static void applyMapper(AccessDecision decision, BeforeEnterEvent event) {
    new VaadinAccessDecisionMapper().apply(decision, event);
  }

  /**
   * See {@link VaadinAccessDecisionMapper#wouldRerouteToItself(BeforeEvent, Exception)}.
   *
   * @param event the navigation event
   * @param error the exception whose error view a reroute would lead to
   * @return whether the reroute would lead back to the navigation in progress
   */
  public static boolean wouldRerouteToItself(BeforeEvent event, Exception error) {
    return VaadinAccessDecisionMapper.wouldRerouteToItself(event, error);
  }
}
