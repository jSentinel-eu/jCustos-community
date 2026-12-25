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
package eu.jsentinel.jcustos.session.vaadin;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import com.vaadin.flow.server.VaadinService;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import static java.util.Objects.requireNonNull;

/**
 * Records on a {@link VaadinService} that its security-version check is wired (SB91, CWE-636,
 * CWE-613).
 * <p>
 * The security-version check has three parts that are switched on in three places: the
 * {@code JCustosVersionStore} (the bootstrap, or the resolver), the login snapshot
 * ({@code LoginSessionRotation}) and the comparison ({@link JCustosVersionEnforcerListener},
 * installed by {@code VaadinJCustosStarter.serviceInit(...)} or by hand). A store and a
 * snapshot without the listener look like a working check, but a revoked subject keeps its
 * session. The listener therefore marks the service when it is registered, and the login and
 * the diagnostics read the mark: a registered store on a service without the mark is reported
 * as {@code vaadin/version-enforcer-missing} and with a WARN line at the first login.
 * <p>
 * {@link JCustosVersionEnforcerListener#register(com.vaadin.flow.server.ServiceInitEvent)} and
 * {@link VaadinJCustosVersionChangeBridge#register} set their mark themselves. An application
 * that attaches the listener to the service entry points entirely by hand calls
 * {@link #markRegistered(VaadinService)} as well.
 * <p>
 * The marks are attributes of {@link VaadinService#getContext()}, under the name of this class.
 * Two Vaadin services of one servlet context share them.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public final class VersionEnforcement {

  private final AtomicBoolean enforcerRegistered = new AtomicBoolean(false);
  private final AtomicBoolean changeBridgeRegistered = new AtomicBoolean(false);
  private final CopyOnWriteArrayList<JCustosVersionEnforcerListener> listeners =
      new CopyOnWriteArrayList<>();
  private final CopyOnWriteArrayList<VaadinJCustosVersionChangeBridge> changeBridges =
      new CopyOnWriteArrayList<>();

  private VersionEnforcement() {
    // one instance per service context, created by of(...)
  }

  /**
   * Records that a {@link JCustosVersionEnforcerListener} is registered on {@code service}.
   *
   * @param service the service the listener was registered on; non-null
   */
  public static void markRegistered(VaadinService service) {
    of(service).enforcerRegistered.set(true);
  }

  /**
   * @param service the service to look at; non-null
   * @return {@code true} when a {@link JCustosVersionEnforcerListener} was registered on
   *     {@code service}
   */
  public static boolean isRegistered(VaadinService service) {
    return of(service).enforcerRegistered.get();
  }

  /**
   * Records that a {@link VaadinJCustosVersionChangeBridge} is registered on {@code service}.
   *
   * @param service the service the bridge was registered on; non-null
   */
  public static void markChangeBridgeRegistered(VaadinService service) {
    of(service).changeBridgeRegistered.set(true);
  }

  /**
   * @param service the service to look at; non-null
   * @return {@code true} when a {@link VaadinJCustosVersionChangeBridge} was registered on
   *     {@code service}
   */
  public static boolean isChangeBridgeRegistered(VaadinService service) {
    return of(service).changeBridgeRegistered.get();
  }

  /**
   * ER42 (CWE-579): remembers a listener registered through
   * {@link JCustosVersionEnforcerListener#register(com.vaadin.flow.server.ServiceInitEvent)}, so
   * the navigation check of a deserialised UI finds it again.
   *
   * @param service  the service the listener was registered on; non-null
   * @param listener the registered listener; non-null
   */
  static void addListener(VaadinService service, JCustosVersionEnforcerListener listener) {
    requireNonNull(listener, "listener must not be null");
    of(service).listeners.addIfAbsent(listener);
  }

  /**
   * @param service the service to look at; non-null
   * @return the listeners registered on {@code service} through
   *     {@link JCustosVersionEnforcerListener#register(com.vaadin.flow.server.ServiceInitEvent)},
   *     in registration order; empty when none was
   */
  static List<JCustosVersionEnforcerListener> listeners(VaadinService service) {
    return List.copyOf(of(service).listeners);
  }

  /**
   * ER42 (CWE-579): remembers a bridge registered through
   * {@link VaadinJCustosVersionChangeBridge#register}, so the UI tracking of a deserialised UI
   * finds it again.
   *
   * @param service the service the bridge was registered on; non-null
   * @param bridge  the registered bridge; non-null
   */
  static void addChangeBridge(VaadinService service, VaadinJCustosVersionChangeBridge bridge) {
    requireNonNull(bridge, "bridge must not be null");
    of(service).changeBridges.addIfAbsent(bridge);
  }

  /**
   * ER42: forgets a bridge whose registration was removed or whose service was destroyed.
   *
   * @param service the service the bridge was registered on; non-null
   * @param bridge  the bridge; non-null
   */
  static void removeChangeBridge(VaadinService service, VaadinJCustosVersionChangeBridge bridge) {
    requireNonNull(bridge, "bridge must not be null");
    of(service).changeBridges.remove(bridge);
  }

  /**
   * @param service the service to look at; non-null
   * @return the bridges registered on {@code service} through
   *     {@link VaadinJCustosVersionChangeBridge#register} and not removed since, in registration
   *     order; empty when there is none
   */
  static List<VaadinJCustosVersionChangeBridge> changeBridges(VaadinService service) {
    return List.copyOf(of(service).changeBridges);
  }

  private static VersionEnforcement of(VaadinService service) {
    requireNonNull(service, "service must not be null");
    return service.getContext().getAttribute(VersionEnforcement.class, VersionEnforcement::new);
  }
}
