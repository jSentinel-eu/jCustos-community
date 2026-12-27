package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.vaadin.VaadinLogoutService;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinServiceInitListener;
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
    AuthenticationService<?, ?> authn = ServiceLoader.load(AuthenticationService.class)
        .findFirst().orElse(null);
    AuthorizationService<?> authz = ServiceLoader.load(AuthorizationService.class)
        .findFirst().orElse(null);
    if (authn == null || authz == null) {
      return;
    }
    JCustosRuntime runtime = BootstrapBuilder.apply(
        VaadinSecurity.bootstrap()
            .use(VaadinJCustosStarter.developmentDefaults())
            .authentication(authn)
            .authorization(authz)
            .loginRoute("login")
            .denyByDefault(true)
            .logout(logoutService(authn))
    ).install();
    HasLogger.staticLogger().info("{}", runtime.log());
  }

  /**
   * Full logout: subject cleared, Vaadin session closed, HTTP session
   * invalidated, redirect to the configured login route.
   */
  private static <U> LogoutService logoutService(AuthenticationService<?, U> authn) {
    return new VaadinLogoutService<>(SubjectStores.subjectStore(), authn.subjectType());
  }
}
