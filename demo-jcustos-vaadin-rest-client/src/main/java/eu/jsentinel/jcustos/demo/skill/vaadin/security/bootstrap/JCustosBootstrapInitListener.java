package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.propagation.vaadin.VaadinSessionTokenCredentialStore;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.BackendRevokingLogoutService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.vaadin.VaadinLogoutService;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinServiceInitListener;

import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Runs the V00.73 fluent {@link VaadinSecurity#bootstrap()} chain once
 * per JVM at Vaadin service init, then logs
 * {@link JCustosRuntime#log()} so the operator sees which services
 * activated.
 *
 * <p>Registered via
 * {@code META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener}.
 *
 * <p>The chain pulls {@code @JCustosAutoService}-annotated services
 * through {@link ServiceLoader} so this listener doesn't need to know
 * the application's concrete implementations.
 *
 * <p>Fail-closed settings: {@code denyByDefault(true)} denies a route
 * without a security annotation unless it is {@code @PublicRoute}
 * (JS-SEC-085); {@code logout(...)} registers the logout service the
 * layout uses (JS-SEC-124), which revokes the token at the REST backend
 * before the local logout (SB79); the session store is registered for the
 * per-request revocation check (JS-SEC-131), and {@code MyLoginView}
 * records every login there (SB72). There is no
 * {@code stepUpRoute(...)}: the application uses no step-up policy and
 * has no step-up view (JS-SEC-152).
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
  }

  /**
   * Runs the bootstrap chain once per JVM; a second service reuses the configuration.
   * The chain counts as done only once it was installed (SL115): when it fails, the
   * exception reaches the caller and the next call runs it again.
   *
   * @throws IllegalStateException when a service is missing or ambiguous
   */
  public static void bootstrapOnce() {
    synchronized (LOCK) {
      if (DONE.get()) {
        return;
      }
      install();
      DONE.set(true);
    }
  }

  private static void install() {
    // SL115 (CWE-636): no silent return - without the services the chain never sets
    // deny-by-default, and every route without a security annotation would be open
    AuthenticationService<?, ?> authn = requireSingleService(AuthenticationService.class);
    AuthorizationService<?> authz = requireSingleService(AuthorizationService.class);
    JCustosRuntime runtime = VaadinSecurity.bootstrap()
        .use(VaadinJCustosStarter.developmentDefaults())
        .authentication(authn)
        .authorization(authz)
        .loginRoute("login")
        .denyByDefault(true)
        .logout(logoutService(authn))
        .audit(a -> a.ringBuffer(256).logging())
        .sessions(s -> s.storeBacked(SessionStoreProvider.sessionStore()))
        .credentials(c -> c.hashing(PasswordHashingServices.defaults()))
        // Token propagation: the session-backed store holds the token the
        // login established, and pass-through forwards it as a Bearer header
        // on every @PropagateToken call. Switching to token exchange would
        // be a change here, not in the calling code.
        .propagation(p -> p
            .credentialStore(new VaadinSessionTokenCredentialStore())
            .passThrough())
        .install();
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

  /**
   * Full logout: the token revoked at the REST backend (SB79), then subject cleared, Vaadin
   * session closed, HTTP session invalidated, redirect to the configured login route.
   */
  private static <U> LogoutService logoutService(AuthenticationService<?, U> authn) {
    return new BackendRevokingLogoutService(
        new VaadinLogoutService<>(SubjectStores.subjectStore(), authn.subjectType()));
  }
}
