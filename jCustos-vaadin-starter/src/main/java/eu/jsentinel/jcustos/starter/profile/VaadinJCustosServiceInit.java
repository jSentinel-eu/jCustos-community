/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.starter.profile;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinProductionModeCheck;
import eu.jsentinel.jcustos.oidc.api.SessionRegistry;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.ObservableJCustosVersionStore;
import eu.jsentinel.jcustos.session.vaadin.CoreListeners;
import eu.jsentinel.jcustos.session.vaadin.JCustosVersionEnforcerListener;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionChangeBridge;
import eu.jsentinel.jcustos.starter.errors.JCustosAccessDeniedView;
import eu.jsentinel.jcustos.starter.errors.JCustosErrorHandler;
import eu.jsentinel.jcustos.starter.errors.JCustosInternalErrorView;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.SessionDestroyListener;

import java.lang.reflect.InvocationTargetException;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * The one-call service initialisation of the Vaadin starter (JS-SEC-168, CWE-1188), reached
 * through {@link VaadinJCustosStarter#serviceInit(ServiceInitEvent, Class)}.
 * <p>
 * Until 00.84.00 every application wrote its own {@code VaadinServiceInitListener}s for the
 * parts of jCustos that need the service: the security-version check, the reference error
 * handler, the cleanup of the OIDC session registry. A part that was forgotten failed open -
 * a revoked role kept working, an exception message reached the browser - and nothing said so.
 * The exception message of a failing navigation reached it even with the error handler
 * installed, until the error view joined it in 00.87.00 (SL213).
 * {@link #install(ServiceInitEvent, Class, Options)} wires each part whose prerequisite is
 * there and logs, once per service, what it installed and what it skipped:
 * <ol>
 *   <li>{@link Part#VERSION_ENFORCER} - always:
 *       {@link JCustosVersionEnforcerListener#register(ServiceInitEvent)} with a listener that
 *       resolves the {@link JCustosVersionStore} ({@code JCustosServiceResolver.findJCustosVersionStore()})
 *       and the registered audit service per check
 *       ({@link JCustosVersionEnforcerListener#resolvingPerRequest}). A drifted session is
 *       refused on navigation, client message, push message and download and sent to
 *       {@code rerouteTarget}; while no store is registered the check passes every request.
 *       Until 00.85.00 the listener was installed only when a store was registered at the
 *       moment of this call, so a call ahead of the bootstrap left the check out without a
 *       word (SB91).</li>
 *   <li>{@link Part#VERSION_CHANGE_BRIDGE} - when a store is registered at the moment of this
 *       call and it is an {@link ObservableJCustosVersionStore}:
 *       {@link VaadinJCustosVersionChangeBridge} ends the open sessions of a subject at once
 *       when its version changes (R8, JS-SEC-167). The bridge subscribes to the store, so it
 *       needs the store now; an observable store registered later is reported with a WARN line
 *       at the first login.</li>
 *   <li>{@link Part#ERROR_HANDLER} - unless {@link Options#withoutErrorHandler()}:
 *       {@link JCustosErrorHandler#install(ServiceInitEvent)} (JS-SEC-067) - the reference
 *       for errors from listeners and {@code UI.access} commands.</li>
 *   <li>{@link Part#ERROR_VIEW} - unless {@link Options#withoutErrorView()}, and only when
 *       Vaadin's {@code InternalServerError} is the error view for {@code java.lang.Exception}:
 *       {@link JCustosInternalErrorView#install(ServiceInitEvent)} (SL213, since 00.87.00) -
 *       the reference for exceptions thrown while a view is created or entered, which never
 *       reach the session's error handler. Until 00.87.00 such an exception showed its root
 *       cause in the page, in production mode as well. An error view of the application for
 *       {@code Exception} is kept; the start log names the part as skipped then.</li>
 *   <li>{@link Part#ACCESS_DENIED_VIEW} - the error view of a denied navigation
 *       ({@link JCustosAccessDeniedView#install(ServiceInitEvent, boolean)}, SL209, since
 *       00.87.00): the view of {@code VaadinSecurity.bootstrap().errorView(...)} is registered
 *       for {@code SecurityException}; without one, and unless
 *       {@link Options#withoutAccessDeniedView()}, {@link JCustosAccessDeniedView}, which
 *       answers 403. An error view of the application for {@code SecurityException} is kept.
 *       Until 00.87.00 a denial showed the error view for {@code Exception} - status 500 and
 *       an ERROR line per denial - and the configured view was never used.</li>
 *   <li>{@link Part#OIDC_SESSION_REGISTRY_CLEANUP} - when a registry was passed through
 *       {@link Options#withOidcSessionRegistry(SessionRegistry)} and
 *       {@code jCustos-identity-oidc-vaadin} is on the class path: its
 *       {@code VaadinSessionRegistryCleanup} as session-destroy listener (JS-SEC-078). The
 *       class is loaded by name, so the starter does not depend on the OIDC modules.</li>
 *   <li>{@link Part#CORE_LISTENER_GUARD} - always: {@link CoreListeners#guard(ServiceInitEvent)}
 *       (SC103, since 00.87.00). At the first UI of the service it checks that the core
 *       listeners of {@code jCustos-vaadin} ({@code AuthorizationListener},
 *       {@code SessionLifetimeListener}, {@code RetiredSessionIdGuard},
 *       {@code ApplicationServiceInitListener}) ran their {@code serviceInit}; when one is
 *       missing - a merged jar that lost their {@code META-INF/services} file, an own
 *       {@code Instantiator} - it logs {@code vaadin/core-listener-missing} once at ERROR and
 *       sends every navigation to the error view. Until 00.87.00 such an application started
 *       with every view open.</li>
 * </ol>
 * Call it from the application's {@code VaadinServiceInitListener}, after
 * {@code VaadinSecurity.bootstrap()...install()} - the bootstrap registers the version store
 * and the audit service the parts read - and once per service: every part registers
 * listeners on {@code event.getSource()}. Keep both calls in one {@code VaadinServiceInitListener}:
 * the {@code ServiceLoader} does not order two listeners.
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class VaadinJCustosServiceInit {

  /** The class the OIDC session-registry cleanup is loaded from, when the module is present. */
  static final String OIDC_SESSION_REGISTRY_CLEANUP_CLASS =
      "eu.jsentinel.jcustos.identity.oidc.vaadin.VaadinSessionRegistryCleanup";

  /**
   * Key of the warning logged when the bootstrap ran in {@code DEVELOPMENT} without a current
   * {@code VaadinService}, and the service of the service-init event runs in production mode
   * (SC089, CWE-1188).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String DEVELOPMENT_MODE_IN_PRODUCTION =
      "starter/development-mode-in-production";

  private VaadinJCustosServiceInit() {
    // utility
  }

  /**
   * A part {@link #install} can wire.
   *
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public enum Part {
    /** {@link JCustosVersionEnforcerListener}: drift refused on every request. */
    VERSION_ENFORCER,
    /** {@link VaadinJCustosVersionChangeBridge}: drift acted on at once (R8). */
    VERSION_CHANGE_BRIDGE,
    /** {@link JCustosErrorHandler} on every new session. */
    ERROR_HANDLER,
    /**
     * {@link JCustosInternalErrorView} for {@code java.lang.Exception} (SL213).
     *
     * @since 00.87.00
     */
    ERROR_VIEW,
    /**
     * The error view for {@code SecurityException}: the view of {@code .errorView(...)} or
     * {@link JCustosAccessDeniedView} (SL209).
     *
     * @since 00.87.00
     */
    ACCESS_DENIED_VIEW,
    /** {@code VaadinSessionRegistryCleanup} of the OIDC module. */
    OIDC_SESSION_REGISTRY_CLEANUP,
    /**
     * {@link CoreListeners#guard(ServiceInitEvent)}: every navigation refused while a core
     * listener of {@code jCustos-vaadin} is missing (SC103).
     *
     * @since 00.87.00
     */
    CORE_LISTENER_GUARD
  }

  /**
   * What the application adds to or removes from the defaults.
   *
   * @param errorHandler        whether {@link JCustosErrorHandler} is installed; default
   *                            {@code true}
   * @param errorView           whether {@link JCustosInternalErrorView} replaces Vaadin's
   *                            {@code InternalServerError}; default {@code true} (SL213, since
   *                            00.87.00)
   * @param oidcSessionRegistry the registry the application registers its OIDC sessions in,
   *                            or {@code null}; default {@code null}
   * @param accessDeniedView    whether {@link JCustosAccessDeniedView} is registered for a
   *                            denied navigation when {@code .errorView(...)} configured none;
   *                            default {@code true} (SL209, since 00.87.00). A configured view
   *                            is registered in any case.
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public record Options(boolean errorHandler, boolean errorView, SessionRegistry oidcSessionRegistry,
                        boolean accessDeniedView) {

    /**
     * The shape of the 00.87.00 drafts before SL209; the access-denied view is installed.
     *
     * @param errorHandler        see {@link #errorHandler()}
     * @param errorView           see {@link #errorView()}
     * @param oidcSessionRegistry see {@link #oidcSessionRegistry()}
     * @since 00.87.00
     */
    public Options(boolean errorHandler, boolean errorView, SessionRegistry oidcSessionRegistry) {
      this(errorHandler, errorView, oidcSessionRegistry, true);
    }

    /**
     * The shape of 00.84.00 to 00.86.00; the error view is installed.
     *
     * @param errorHandler        see {@link #errorHandler()}
     * @param oidcSessionRegistry see {@link #oidcSessionRegistry()}
     */
    public Options(boolean errorHandler, SessionRegistry oidcSessionRegistry) {
      this(errorHandler, true, oidcSessionRegistry);
    }

    /**
     * @return the error handler, the error view and the access-denied view, no OIDC session
     *     registry
     */
    public static Options defaults() {
      return new Options(true, true, null, true);
    }

    /**
     * For an application that sets its own session error handler.
     *
     * @return these options without {@link JCustosErrorHandler}
     */
    public Options withoutErrorHandler() {
      return new Options(false, errorView, oidcSessionRegistry, accessDeniedView);
    }

    /**
     * For an application that relies on Vaadin's {@code InternalServerError}. Prefer an error
     * view of the application's own for {@code java.lang.Exception}: it is kept in any case, and
     * Vaadin's view writes the root cause of the exception into the page.
     *
     * @return these options without {@link JCustosInternalErrorView}
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Options withoutErrorView() {
      return new Options(errorHandler, false, oidcSessionRegistry, accessDeniedView);
    }

    /**
     * For an application that answers a denied navigation with its own error view for
     * {@code SecurityException} and registers it itself. Without that view a denial shows the
     * error view for {@code java.lang.Exception} (status 500). A view configured through
     * {@code .errorView(...)} is registered all the same.
     *
     * @return these options without {@link JCustosAccessDeniedView}
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Options withoutAccessDeniedView() {
      return new Options(errorHandler, errorView, oidcSessionRegistry, false);
    }

    /**
     * @param registry the registry the back-channel and front-channel logout read; non-null
     * @return these options with the cleanup of {@code registry}
     */
    public Options withOidcSessionRegistry(SessionRegistry registry) {
      return new Options(errorHandler, errorView,
          requireNonNull(registry, "registry must not be null"), accessDeniedView);
    }
  }

  /**
   * Wires every part whose prerequisite is there; see the class description.
   *
   * @param event         the service-init event; non-null
   * @param rerouteTarget where a drifted session is sent - typically the application's
   *                      {@code LoginView} subclass; non-null
   * @param options       additions and removals; non-null
   * @return the parts that were installed, unmodifiable
   */
  public static Set<Part> install(ServiceInitEvent event,
                                  Class<? extends Component> rerouteTarget,
                                  Options options) {
    requireNonNull(event, "event must not be null");
    requireNonNull(rerouteTarget, "rerouteTarget must not be null");
    requireNonNull(options, "options must not be null");
    Set<Part> installed = EnumSet.noneOf(Part.class);

    // SC103 (CWE-636, CWE-1188): fail closed when the core listeners never ran on this service
    CoreListeners.guard(event);
    installed.add(Part.CORE_LISTENER_GUARD);

    // SB91 (CWE-636, CWE-613): the listener is always installed and resolves the store per
    // check. Taking the store at this moment left the check out when this call ran ahead of
    // the bootstrap that registers it, and nothing said so.
    JCustosVersionEnforcerListener.resolvingPerRequest(registeredEnforcer(), rerouteTarget)
        .register(event);
    installed.add(Part.VERSION_ENFORCER);
    Optional<JCustosVersionStore> versionStore = JCustosServiceResolver.findJCustosVersionStore();
    if (versionStore.isEmpty()) {
      HasLogger.staticLogger().debug("starter/version-store-absent: no JCustosVersionStore is "
          + "registered yet; the security-version check resolves it per request, the change "
          + "bridge is not installed");
    } else if (versionStore.get() instanceof ObservableJCustosVersionStore observable) {
      JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(observable,
          JCustosServiceResolver.securityAuditService());
      new VaadinJCustosVersionChangeBridge(enforcer, rerouteTarget).register(event, observable);
      installed.add(Part.VERSION_CHANGE_BRIDGE);
    } else {
      HasLogger.staticLogger().info("starter/version-change-bridge-skipped: the registered "
          + "JCustosVersionStore is not an ObservableJCustosVersionStore; open sessions learn of "
          + "a version change with their next request");
    }

    if (options.errorHandler()) {
      JCustosErrorHandler.install(event);
      installed.add(Part.ERROR_HANDLER);
    }

    if (options.errorView()) {
      // SL213 (CWE-209): exceptions of the navigation never reach the session's error handler
      String skipped = JCustosInternalErrorView.install(event).fold(view -> null, code -> code);
      if (skipped == null) {
        installed.add(Part.ERROR_VIEW);
      } else {
        HasLogger.staticLogger().info("starter/error-view-skipped ({}): the error view for "
            + "java.lang.Exception is left as it is", skipped);
      }
    } else {
      HasLogger.staticLogger().info("starter/error-view-skipped: withoutErrorView() - an "
          + "exception thrown while a view is entered shows the error view registered for it");
    }

    // SL209 (CWE-684, CWE-778): a denial is answered by the error view for SecurityException
    String deniedSkipped = JCustosAccessDeniedView.install(event, options.accessDeniedView())
        .fold(view -> null, code -> code);
    if (deniedSkipped == null) {
      installed.add(Part.ACCESS_DENIED_VIEW);
    } else {
      HasLogger.staticLogger().info("starter/access-denied-view-skipped ({}): the error view for "
          + "SecurityException is left as it is", deniedSkipped);
    }

    if (options.oidcSessionRegistry() != null
        && installSessionRegistryCleanup(event, options.oidcSessionRegistry(),
        OIDC_SESSION_REGISTRY_CLEANUP_CLASS)) {
      installed.add(Part.OIDC_SESSION_REGISTRY_CLEANUP);
    }

    // SC089 (CWE-1188): the bootstrap ran in DEVELOPMENT without a service and could not tell
    // Vaadin's production mode; the event's service can
    recheckProductionMode(event);

    HasLogger.staticLogger().info("starter/service-init: installed {}", installed);
    return Collections.unmodifiableSet(installed);
  }

  /**
   * SC089: repeats {@link VaadinProductionModeCheck} with the service of {@code event} when the
   * bootstrap had to skip it - it was installed outside a service init listener, so no service
   * was current. Logs {@value #DEVELOPMENT_MODE_IN_PRODUCTION} at WARN; changes no part.
   */
  private static void recheckProductionMode(ServiceInitEvent event) {
    if (!VaadinProductionModeCheck.takePendingCheck()) {
      return;
    }
    try {
      if (VaadinProductionModeCheck.isProductionMode(
          event.getSource().getDeploymentConfiguration())) {
        HasLogger.staticLogger().warn("{}: Vaadin runs in production mode, but jCustos was "
            + "installed in DEVELOPMENT, which downgrades its diagnostics; use "
            + "VaadinJCustosStarter.productionDefaults() or .strictDefaults(), or call "
            + ".mode(JCustosBootstrapMode.PRODUCTION)", DEVELOPMENT_MODE_IN_PRODUCTION);
      }
    } catch (RuntimeException unreadable) {
      HasLogger.staticLogger().info("starter/production-mode-check-unavailable: the deployment "
          + "configuration could not be read ({})", unreadable.getClass().getName());
    }
  }

  /**
   * The enforcer over the version store and the audit service registered at the moment of the
   * call, or empty while no store is registered (SB91). The enforcer is kept while both stay
   * the same, so a check does not build one per request.
   */
  static Supplier<Optional<JCustosVersionEnforcer>> registeredEnforcer() {
    AtomicReference<ResolvedEnforcer> last = new AtomicReference<>();
    return () -> {
      Optional<JCustosVersionStore> store = JCustosServiceResolver.findJCustosVersionStore();
      if (store.isEmpty()) {
        return Optional.empty();
      }
      JCustosAuditService audit = JCustosServiceResolver.securityAuditService();
      ResolvedEnforcer known = last.get();
      if (known != null && known.store() == store.get() && known.audit() == audit) {
        return Optional.of(known.enforcer());
      }
      ResolvedEnforcer fresh = new ResolvedEnforcer(store.get(), audit,
          new JCustosVersionEnforcer(store.get(), audit));
      last.set(fresh);
      return Optional.of(fresh.enforcer());
    };
  }

  /** An enforcer and the store and audit service it was built over. */
  private record ResolvedEnforcer(JCustosVersionStore store, JCustosAuditService audit,
                                  JCustosVersionEnforcer enforcer) {
  }

  /**
   * Registers the OIDC module's cleanup for {@code registry}, loaded by {@code className}.
   *
   * @return {@code false} when the class is not on the class path or cannot be instantiated
   */
  static boolean installSessionRegistryCleanup(ServiceInitEvent event, SessionRegistry registry,
                                               String className) {
    SessionDestroyListener cleanup;
    try {
      Class<?> type = Class.forName(className);
      cleanup = (SessionDestroyListener) type.getConstructor(SessionRegistry.class).newInstance(registry);
    } catch (ClassNotFoundException absent) {
      HasLogger.staticLogger().warn("starter/oidc-cleanup-skipped: an OIDC session registry was "
          + "passed, but jCustos-identity-oidc-vaadin is not on the class path; its sessions are "
          + "not forgotten when Vaadin destroys them");
      return false;
    } catch (ReflectiveOperationException | ClassCastException | LinkageError unusable) {
      Throwable cause = unusable instanceof InvocationTargetException invocation
          && invocation.getCause() != null ? invocation.getCause() : unusable;
      HasLogger.staticLogger().warn("starter/oidc-cleanup-skipped: {} could not be created ({})",
          className, cause.getClass().getName());
      return false;
    }
    event.getSource().addSessionDestroyListener(cleanup);
    return true;
  }
}
