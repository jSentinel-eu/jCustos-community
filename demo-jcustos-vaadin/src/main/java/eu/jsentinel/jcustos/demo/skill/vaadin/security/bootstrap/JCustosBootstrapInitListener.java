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
 */
public class JCustosBootstrapInitListener implements VaadinServiceInitListener, HasLogger {

  private static final AtomicBoolean DONE = new AtomicBoolean();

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
   */
  public static void bootstrapOnce() {
    if (!DONE.compareAndSet(false, true)) {
      return;
    }
    install(VaadinJCustosStarter.developmentDefaults());
  }

  /**
   * Installs the bootstrap chain with {@code profile}, refuses the development switch outside
   * {@code DEVELOPMENT} and seeds the demo accounts only in that mode (SL065).
   *
   * @param profile the starter profile the chain uses
   * @throws IllegalStateException when the development switch is set and the mode is not
   *         {@code DEVELOPMENT}
   */
  static void install(VaadinJCustosStarter profile) {
    // SL065: refuse before anything is installed when the profile already names the mode ...
    if (profile.preferredMode() != null) {
      refuseInsecureDemoAccountsOutsideDevelopment(profile.preferredMode());
    }
    AuthenticationService<?, ?> authn = ServiceLoader.load(AuthenticationService.class)
        .findFirst().orElse(null);
    AuthorizationService<?> authz = ServiceLoader.load(AuthorizationService.class)
        .findFirst().orElse(null);
    if (authn == null || authz == null) {
      return;
    }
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
