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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterListener;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.ListenerPriority;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.UIInitListener;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServiceInitListener;
import eu.jsentinel.jcustos.ApplicationServiceInitListener;
import eu.jsentinel.jcustos.authorization.RetiredSessionIdGuard;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.impl.AuthorizationListener;
import eu.jsentinel.jcustos.net.vaadin.VaadinAuditCorrelation;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static java.util.Objects.requireNonNull;

/**
 * Records on a {@link VaadinService} which of the core listeners of {@code jCustos-vaadin} are
 * registered (SC103, CWE-636, CWE-1188).
 * <p>
 * Route authorisation ({@link AuthorizationListener}), the session lifetime and revocation
 * checks ({@link SessionLifetimeListener}), the refusal of a session id issued before the login
 * ({@link RetiredSessionIdGuard}) and the login listener wiring
 * ({@link ApplicationServiceInitListener}) are installed through one resource only,
 * {@code jCustos-vaadin.jar!/META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener}.
 * A merged jar that keeps the application's file of the same name instead (assembly or shade
 * without merging the service files), or an {@code Instantiator} that leaves the service-loader
 * listeners out, lost them without a word: the application started - in STRICT as well - and
 * every view was open.
 * <p>
 * Each core listener therefore marks the service in its {@code serviceInit}, and three places
 * read what is missing:
 * <ul>
 *   <li>the Vaadin bootstrap, from the listeners of the service's {@code Instantiator}
 *       ({@link #missingFrom(Stream)}) - {@code vaadin/core-listener-missing}, an ERROR in
 *       STRICT and PRODUCTION;</li>
 *   <li>the diagnostics, from the marks of the current service ({@link #missing(VaadinService)});
 *   </li>
 *   <li>the guard ({@link #guard(ServiceInitEvent)}, installed by
 *       {@code VaadinJCustosStarter.serviceInit(...)}): at the first UI of a service all
 *       {@code serviceInit} calls have run, and if a required listener is missing it logs one
 *       ERROR line and reroutes every navigation of every UI to the error view.</li>
 * </ul>
 * The listeners are never installed by this class: without a mark it cannot be told whether a
 * listener is still to come, and a second {@link AuthorizationListener} decides and audits each
 * navigation twice. A second mark of the same class on the same service is reported as
 * {@code vaadin/core-listener-duplicate}.
 * <p>
 * The marks are kept per service in an attribute of {@link VaadinService#getContext()} under the
 * name of this class.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class CoreListeners {

  /**
   * Finding code: a required core listener is not registered on the service.
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_MISSING = "vaadin/core-listener-missing";

  /**
   * Finding code: a core listener is registered more than once on the service.
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_DUPLICATE = "vaadin/core-listener-duplicate";

  /**
   * Finding code: the bootstrap ran without a current {@link VaadinService} and could not
   * check the core listeners.
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_CHECK_UNAVAILABLE =
      "vaadin/core-listener-check-unavailable";

  /**
   * The suggested fix of {@link #CORE_LISTENER_MISSING}: the causes and the remedy.
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_MISSING_FIX =
      "The core listeners come from META-INF/services/com.vaadin.flow.server."
          + "VaadinServiceInitListener of jCustos-vaadin. A merged jar must merge the service "
          + "files (maven-shade-plugin with the ServicesResourceTransformer, maven-assembly-plugin "
          + "with the containerDescriptorHandler metaInf-services, Gradle Shadow with "
          + "mergeServiceFiles()); a WAR or an unchanged lib directory keeps them. An own "
          + "Instantiator must return the service-loader listeners from getServiceInitListeners().";

  /**
   * The listeners without which the Vaadin layer enforces nothing: a missing one is an ERROR in
   * STRICT and PRODUCTION.
   */
  public static final List<Class<? extends VaadinServiceInitListener>> REQUIRED = List.of(
      ApplicationServiceInitListener.class,
      AuthorizationListener.class,
      SessionLifetimeListener.class,
      RetiredSessionIdGuard.class);

  /**
   * The listeners whose absence costs a feature but no protection - without
   * {@link VaadinAuditCorrelation} audit events lose their request correlation: a WARNING.
   */
  public static final List<Class<? extends VaadinServiceInitListener>> RECOMMENDED = List.of(
      VaadinAuditCorrelation.class);

  private final Map<VaadinService, Map<Class<?>, AtomicInteger>> marks =
      Collections.synchronizedMap(new WeakHashMap<>());

  private CoreListeners() {
    // one instance per service context, created by of(...)
  }

  /**
   * Records that {@code listener} ran its {@code serviceInit} on {@code service}. Called by each
   * core listener as the first statement of its {@code serviceInit}.
   *
   * @param service  the service; non-null
   * @param listener the class of the listener; non-null
   */
  public static void markRegistered(VaadinService service,
                                    Class<? extends VaadinServiceInitListener> listener) {
    requireNonNull(listener, "listener must not be null");
    of(service).marksOf(service).computeIfAbsent(listener, type -> new AtomicInteger())
        .incrementAndGet();
  }

  /**
   * @param service  the service to look at; non-null
   * @param listener the class of the listener
   * @return {@code true} when {@code listener} marked {@code service}
   */
  public static boolean isRegistered(VaadinService service, Class<?> listener) {
    AtomicInteger count = of(service).marksOf(service).get(listener);
    return count != null && count.get() > 0;
  }

  /**
   * @param service the service to look at; non-null
   * @return the classes of {@link #REQUIRED} that did not mark {@code service}, in the order of
   *     {@link #REQUIRED}; empty when all did
   */
  public static Set<Class<?>> missing(VaadinService service) {
    return absent(REQUIRED, listener -> isRegistered(service, listener));
  }

  /**
   * @param service the service to look at; non-null
   * @return the classes of {@link #RECOMMENDED} that did not mark {@code service}
   */
  public static Set<Class<?>> missingRecommended(VaadinService service) {
    return absent(RECOMMENDED, listener -> isRegistered(service, listener));
  }

  /**
   * @param service the service to look at; non-null
   * @return the core listeners that marked {@code service} more than once
   */
  public static Set<Class<?>> duplicates(VaadinService service) {
    return duplicatesOf(of(service).marksOf(service).entrySet().stream()
        .collect(Collectors.toMap(Map.Entry::getKey, entry -> entry.getValue().get())));
  }

  /**
   * The order-independent check of the bootstrap: compares the classes of {@code listeners} -
   * typically {@code service.getInstantiator().getServiceInitListeners()}, the source
   * {@code VaadinService.init()} used - with {@link #REQUIRED}. Only {@code getClass()} of the
   * listeners is read; producing the stream may create new instances, though (the default
   * {@code Instantiator} loads them again through the {@code ServiceLoader}), so their
   * constructors run once more.
   *
   * @param listeners the registered service-init listeners; non-null
   * @return the classes of {@link #REQUIRED} not among {@code listeners}
   */
  public static Set<Class<?>> missingFrom(Stream<? extends VaadinServiceInitListener> listeners) {
    Map<Class<?>, Integer> counts = counts(listeners);
    return absent(REQUIRED, counts::containsKey);
  }

  /**
   * @param listeners the registered service-init listeners; non-null
   * @return the classes of {@link #RECOMMENDED} not among {@code listeners}
   */
  public static Set<Class<?>> missingRecommendedFrom(
      Stream<? extends VaadinServiceInitListener> listeners) {
    Map<Class<?>, Integer> counts = counts(listeners);
    return absent(RECOMMENDED, counts::containsKey);
  }

  /**
   * @param listeners the registered service-init listeners; non-null
   * @return the core listeners that occur more than once among {@code listeners}
   */
  public static Set<Class<?>> duplicatesFrom(
      Stream<? extends VaadinServiceInitListener> listeners) {
    return duplicatesOf(counts(listeners));
  }

  /**
   * The fail-closed guard of a service (SC103): registers a {@link UIInitListener} that, at
   * each new UI - all {@code serviceInit} calls have run by then - reads {@link #missing}. When a
   * required core listener is missing, it logs {@link #CORE_LISTENER_MISSING} once per service
   * at ERROR and adds a {@link BeforeEnterListener} to the UI that reroutes every navigation to
   * the error view for {@link IllegalStateException}. Only an error navigation
   * ({@link BeforeEnterEvent#isErrorEvent()}) to a {@link HasErrorParameter} view passes, so no
   * loop arises; a view that is an {@code @Route} and a {@link HasErrorParameter} at once is
   * refused when it is reached as a route. With all core listeners present the UI gets no
   * listener.
   *
   * @param event the service-init event; non-null
   */
  public static void guard(ServiceInitEvent event) {
    requireNonNull(event, "event must not be null");
    VaadinService service = event.getSource();
    AtomicBoolean logged = new AtomicBoolean(false);
    service.addUIInitListener(init -> {
      Set<Class<?>> missing = missing(service);
      if (missing.isEmpty()) {
        return;
      }
      String names = names(missing);
      if (logged.compareAndSet(false, true)) {
        HasLogger.staticLogger().error("{}: the core listeners {} are not registered on this "
            + "VaadinService, so route authorisation and the session checks are not enforced; "
            + "every navigation is sent to the error view. {}", CORE_LISTENER_MISSING, names,
            CORE_LISTENER_MISSING_FIX);
      }
      UI ui = init.getUI();
      ui.addBeforeEnterListener(new NavigationRefusal(names));
    });
  }

  /**
   * SC103: refuses every navigation except an error navigation to an error view. The interface
   * alone does not decide: a class that is both an {@code @Route} view and a
   * {@link HasErrorParameter} would stay reachable as a route.
   */
  @ListenerPriority(Integer.MAX_VALUE)
  private static final class NavigationRefusal implements BeforeEnterListener {

    private final String missing;

    private NavigationRefusal(String missing) {
      this.missing = missing;
    }

    @Override
    public void beforeEnter(BeforeEnterEvent event) {
      if (event.isErrorEvent()
          && HasErrorParameter.class.isAssignableFrom(event.getNavigationTarget())) {
        return;
      }
      event.rerouteToError(IllegalStateException.class,
          CORE_LISTENER_MISSING + ": " + missing + " not registered");
    }
  }

  /**
   * @param listeners classes
   * @return the simple names, comma separated
   */
  public static String names(Set<Class<?>> listeners) {
    return listeners.stream().map(Class::getSimpleName).collect(Collectors.joining(", "));
  }

  /**
   * Counts, per core listener class, the listeners that are instances of it - a subclass of a
   * core listener counts as that listener.
   */
  private static Map<Class<?>, Integer> counts(Stream<? extends VaadinServiceInitListener> listeners) {
    requireNonNull(listeners, "listeners must not be null");
    Map<Class<?>, Integer> counts = new LinkedHashMap<>();
    listeners.forEach(listener -> Stream.concat(REQUIRED.stream(), RECOMMENDED.stream())
        .filter(core -> core.isInstance(listener))
        .forEach(core -> counts.merge(core, 1, Integer::sum)));
    return counts;
  }

  private static Set<Class<?>> duplicatesOf(Map<Class<?>, Integer> counts) {
    Set<Class<?>> duplicates = new LinkedHashSet<>();
    Stream.concat(REQUIRED.stream(), RECOMMENDED.stream())
        .filter(listener -> counts.getOrDefault(listener, 0) > 1)
        .forEach(duplicates::add);
    return Collections.unmodifiableSet(duplicates);
  }

  private static Set<Class<?>> absent(List<Class<? extends VaadinServiceInitListener>> expected,
                                      java.util.function.Predicate<Class<?>> present) {
    Set<Class<?>> absent = new LinkedHashSet<>();
    expected.stream().filter(listener -> !present.test(listener)).forEach(absent::add);
    return Collections.unmodifiableSet(absent);
  }

  private Map<Class<?>, AtomicInteger> marksOf(VaadinService service) {
    synchronized (marks) {
      return marks.computeIfAbsent(service, key -> new ConcurrentHashMap<>());
    }
  }

  private static CoreListeners of(VaadinService service) {
    requireNonNull(service, "service must not be null");
    return service.getContext().getAttribute(CoreListeners.class, CoreListeners::new);
  }
}
