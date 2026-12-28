package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.vaadin.VaadinLogoutService;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinServiceInitListener;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionInventory;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;

import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Runs the V00.73 fluent {@link VaadinSecurity#bootstrap()} chain
 * once per JVM at Vaadin service init, and then - for every service -
 * the starter's one-call service initialisation
 * {@link VaadinJCustosStarter#serviceInit(ServiceInitEvent, Class)}.
 *
 * <p>This listener is layer-1 — it stays untouched when persistence,
 * hardening or any other layer is applied later. Sub-aspect
 * configuration (audit, sessions, credentials) flows through
 * {@link BootstrapBuilder#apply(eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap)},
 * which loads every registered {@link BootstrapExtension} via
 * {@link ServiceLoader}. New layers add a new extension; the entry
 * point here never has to change.
 *
 * <p>Three settings keep the chain fail-closed:
 * <ul>
 *   <li>{@code denyByDefault(true)} — a route without a security annotation
 *       is denied unless it is marked {@code @PublicRoute} (JS-SEC-085,
 *       CWE-1188). The public home, the login view and the setup view carry
 *       {@code @PublicRoute}.</li>
 *   <li>{@code logout(...)} — the logout service the layout's Sign-out button
 *       uses. Without one, PRODUCTION and STRICT report
 *       {@code logout/missing-service} (JS-SEC-124).</li>
 *   <li>No {@code stepUpRoute(...)}: the application uses no step-up policy and
 *       has no step-up view, and a configured step-up route without a view is
 *       an error in PRODUCTION and STRICT (JS-SEC-152).</li>
 * </ul>
 *
 * <p>The development switch
 * {@value InMemoryUserDirectory#INSECURE_DEMO_ACCOUNTS_PROPERTY} is refused
 * outside mode {@code DEVELOPMENT} (SL065, JS-SEC-137, CWE-798, CWE-1188): with
 * the switch set, a profile other than {@code developmentDefaults} - or a
 * {@link BootstrapExtension} that moves the mode - stops the start with an
 * {@link IllegalStateException} before {@code serviceInit} wires anything, and
 * no account with a publicly known password is created. The accounts are
 * seeded only after the bootstrap was installed in {@code DEVELOPMENT}. Before
 * deploying, remove the switch from the start script and create the first
 * administrator with the {@code jcustos-vaadin-persistence} layer.
 *
 * <p>The start fails closed when the services are not found (SL115, CWE-636):
 * without exactly one registered {@link AuthenticationService} and one
 * {@link AuthorizationService} the listener throws an
 * {@link IllegalStateException} that names the missing or ambiguous service,
 * and the application does not start. A failed start is not marked as done;
 * the next Vaadin service runs the chain again. Until 00.87.00 the listener
 * returned silently and the application started without deny-by-default,
 * audit sink and logout service.
 */
public class JCustosBootstrapInitListener implements VaadinServiceInitListener, HasLogger {

  /**
   * What to check when a service is not registered (SL115): the generated
   * {@code META-INF/services} entries are missing at run time.
   */
  static final String MISSING_SERVICE_HINT = "check that jCustos-autoservice-processor comes"
      + " before jCustos-autoservice-annotations in <annotationProcessorPaths>, that"
      + " target/classes/META-INF/services holds the generated entry, and that the packaging"
      + " keeps META-INF/services (a shade plugin needs the ServicesResourceTransformer)";

  private static final AtomicBoolean DONE = new AtomicBoolean();

  private static final Object LOCK = new Object();

  @Override
  public void serviceInit(ServiceInitEvent event) {
    bootstrapOnce();
    // JS-SEC-168: one call instead of hand-written init listeners. It registers the
    // security-version check when a JCustosVersionStore is registered (the hardening layer
    // adds one), its proactive reaction when that store is observable (R8), and the
    // reference error handler (JS-SEC-067). Per service, after the bootstrap.
    VaadinJCustosStarter.serviceInit(event, MyLoginView.class);
    // SL107 (CWE-613, CWE-770): per service, not once per JVM - every Vaadin service ends its
    // own sessions, and a session the container ends takes its inventory record with it
    if (event != null) {
      event.getSource().addSessionDestroyListener(SessionInventory::forgetEndedSession);
    }
  }

  /**
   * Runs the bootstrap chain once per JVM; a second service reuses the configuration.
   * The chain counts as done only once it was installed (SL115): when it fails, the
   * exception reaches the caller and the next call runs it again.
   *
   * @throws IllegalStateException when a service is missing or ambiguous, or the
   *         development switch is refused
   */
  public static void bootstrapOnce() {
    synchronized (LOCK) {
      if (DONE.get()) {
        return;
      }
      install(VaadinJCustosStarter.developmentDefaults());
      DONE.set(true);
    }
  }

  /**
   * Installs the bootstrap chain with {@code profile}, refuses the development switch outside
   * {@code DEVELOPMENT} and seeds the demo accounts only in that mode (SL065).
   *
   * @param profile the starter profile the chain uses
   * @throws IllegalStateException when the development switch is set and the mode is not
   *         {@code DEVELOPMENT}, or when a service is missing or ambiguous (SL115)
   */
  static void install(VaadinJCustosStarter profile) {
    // SL065: refuse before anything is installed when the profile already names the mode ...
    if (profile.preferredMode() != null) {
      refuseInsecureDemoAccountsOutsideDevelopment(profile.preferredMode());
    }
    // SL115 (CWE-636): no silent return - without the services the chain never sets
    // deny-by-default, and every route without a security annotation would be open
    AuthenticationService<?, ?> authn = requireSingleService(AuthenticationService.class);
    AuthorizationService<?> authz = requireSingleService(AuthorizationService.class);
    JCustosRuntime runtime = BootstrapBuilder.apply(
        VaadinSecurity.bootstrap()
            .use(profile)
            .authentication(authn)
            .authorization(authz)
            .loginRoute("login")
            .denyByDefault(true)
            .logout(logoutService(authn))
    ).install();
    // ... and again against the mode in force, which an extension may have set
    refuseInsecureDemoAccountsOutsideDevelopment(runtime.mode());
    if (InMemoryUserDirectory.insecureDemoAccountsRequested()
        && UserDirectoryProvider.directory() instanceof InMemoryUserDirectory directory) {
      directory.seedInsecureDemoAccounts();
    }
    HasLogger.staticLogger().info("{}", runtime.log());
  }

  /**
   * The one implementation of {@code service} registered through {@code ServiceLoader}
   * on the thread's context class loader (SL115). Every registered implementation is
   * looked at: two would make the choice depend on the class path order.
   *
   * @param service the service type
   * @param <S>     the service type
   * @return the registered implementation
   * @throws IllegalStateException when none or more than one is registered
   */
  static <S> S requireSingleService(Class<S> service) {
    List<ServiceLoader.Provider<S>> providers = ServiceLoader.load(service).stream().toList();
    if (providers.isEmpty()) {
      throw new IllegalStateException("No " + service.getName()
          + " is registered, the security bootstrap cannot start: " + MISSING_SERVICE_HINT);
    }
    if (providers.size() > 1) {
      throw new IllegalStateException(providers.size() + " implementations of "
          + service.getName() + " are registered, exactly one is expected: "
          + providers.stream().map(provider -> provider.type().getName()).sorted().toList());
    }
    return providers.getFirst().get();
  }

  private static void refuseInsecureDemoAccountsOutsideDevelopment(JCustosBootstrapMode mode) {
    if (InMemoryUserDirectory.insecureDemoAccountsRequested()
        && mode != JCustosBootstrapMode.DEVELOPMENT) {
      throw new IllegalStateException(InMemoryUserDirectory.INSECURE_DEMO_ACCOUNTS_PROPERTY
          + " is a development switch and is refused in " + mode + " mode");
    }
  }

  /**
   * Full logout: subject cleared, Vaadin session closed, HTTP session
   * invalidated, redirect to the configured login route.
   */
  private static <U> LogoutService logoutService(AuthenticationService<?, U> authn) {
    return new VaadinLogoutService<>(SubjectStores.subjectStore(), authn.subjectType());
  }
}
