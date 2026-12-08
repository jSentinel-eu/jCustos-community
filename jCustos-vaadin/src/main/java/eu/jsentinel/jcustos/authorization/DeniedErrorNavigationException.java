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
package eu.jsentinel.jcustos.authorization;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.Serial;

/**
 * Ends a navigation that was denied and cannot be rerouted anywhere else (SB62, CWE-636,
 * CWE-285).
 * <p>
 * The authorisation listener answers a denial with a reroute - to the login view, the
 * step-up view or the error view of the application. When that reroute would lead back to
 * the navigation in progress, Vaadin skips it and renders the navigation target. That
 * happens on the error navigation itself: an application error view that carries a
 * restriction, or is rendered in a {@code RouterLayout} that carries one, is denied, and
 * the error view for the denial is that very view. The listener then throws this exception
 * instead of setting a reroute. It is thrown from a UI-level {@code BeforeEnterListener},
 * before Vaadin creates any element of the chain, so neither the error view nor its layouts
 * are instantiated; Vaadin falls back to its own error handling (its built-in
 * {@code InternalServerError} view, which has no application layout).
 * <p>
 * The message is generic on purpose: it names neither the restriction nor the view. The
 * server log of the listener names the view.
 * <p>
 * Error views belong in a layout without a restriction, or in none. The start-up
 * diagnostic of {@code jCustos-dx-vaadin} reports an error view that is restricted.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public class DeniedErrorNavigationException extends SecurityException {

  @Serial
  private static final long serialVersionUID = 6221840170253366154L;

  /** The generic message of every instance. */
  public static final String MESSAGE = "Access denied";

  /** Creates the exception with the generic message. */
  public DeniedErrorNavigationException() {
    super(MESSAGE);
  }
}
