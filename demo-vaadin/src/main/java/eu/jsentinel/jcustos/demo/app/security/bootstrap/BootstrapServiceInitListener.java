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
package eu.jsentinel.jcustos.demo.app.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.app.security.model.InMemoryDemoUserDirectory;
import eu.jsentinel.jcustos.demo.app.security.permissions.DemoPermission;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.security.services.DemoSessionStoreProvider;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.SessionDestroyEvent;
import com.vaadin.flow.server.VaadinServiceInitListener;

import java.util.List;
import java.util.Objects;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Eagerly initializes {@link BootstrapWiring} on Vaadin service start so the
 * setup banner (transient mode) or the file path message (persistent mode)
 * is shown immediately — without having to first navigate to {@code /login}.
 * <p>
 * <strong>V00.72:</strong> the listener also runs the new fluent bootstrap
 * once per JVM ({@link VaadinSecurity#bootstrap()} with the
 * {@link VaadinJCustosStarter#developmentDefaults()} profile), pulling the
 * {@code @JCustosAutoService}-registered SPIs through {@code ServiceLoader}
 * and printing the resulting {@link JCustosRuntime#log()} so the operator
 * sees which services are active at startup.
 * <p>
 * JS-SEC-137 (CWE-798, CWE-1188): the demo starts without accounts; the
 * fixed-password demo accounts exist only with
 * {@code -D}{@value InMemoryDemoUserDirectory#INSECURE_DEMO_ACCOUNTS_PROPERTY}{@code =true},
 * and the listener refuses to start with that switch in any mode other
 * than {@code DEVELOPMENT}.
 * <p>
 * SC116 (CWE-636, CWE-392): the bootstrap is not optional. It is the only place in this demo
 * that turns deny-by-default on (JS-SEC-085) and registers the session inventory for the
 * per-request revocation check (JS-SEC-131). Without exactly one registered
 * {@link AuthenticationService} and one {@link AuthorizationService} the listener logs an
 * ERROR and throws an {@link IllegalStateException} that names the missing or ambiguous
 * service, and the demo does not start. A failed start is not marked as done; the next Vaadin
 * service runs the bootstrap again. Until 00.86.00 the listener returned silently, marked the
 * bootstrap as done before it ran, and the demo started without deny-by-default.
 */
public class BootstrapServiceInitListener implements VaadinServiceInitListener, HasLogger {

  /**
   * Bootstrap mode of this demo. The insecure demo accounts are refused in
   * every other mode.
   */
  public static final JCustosBootstrapMode MODE = JCustosBootstrapMode.DEVELOPMENT;

  /**
   * Name of the demo policy registered through the V00.73 sub-builder so
   * the {@code PermissionDemoCard}'s Pattern D
   * {@code SecuredUi.button(...).requiresPolicy(...)} entry has a real
   * policy to evaluate against. Exposed as a constant so the card can
   * reference it instead of duplicating the string literal.
   */
  public static final String POLICY_ADMIN_OR_EDIT = "demo.admin-or-edit";

  /**
   * What to check when a service is not registered (SC116): the {@code META-INF/services}
   * entries that {@code JCustosAutoServiceProcessor} generates for {@code MyAuthenticationService}
   * and {@code MyAuthorizationService} ({@code @JCustosAutoService}) are missing at run time.
   */
  static final String MISSING_SERVICE_HINT = "the demo registers MyAuthenticationService and"
      + " MyAuthorizationService through @JCustosAutoService; check that"
      + " jCustos-autoservice-processor comes before jCustos-autoservice-annotations in"
      + " <annotationProcessorPaths>, that target/classes/META-INF/services holds the generated"
      + " entry, and that the packaging keeps META-INF/services (a shade plugin needs the"
      + " ServicesResourceTransformer)";

  /** Set only once the bootstrap was installed (SC116); guarded by {@link #LOCK}. */
  private static final AtomicBoolean DX_BOOTSTRAP_DONE = new AtomicBoolean();

  private static final Object LOCK = new Object();

  private final JCustosBootstrapMode mode;

  /** The listener {@code ServiceLoader} creates: starts in {@link #MODE}. */
  public BootstrapServiceInitListener() {
    this(MODE);
  }

  /**
   * @param mode the bootstrap mode to start in; tests start the listener in
   *             another mode than {@link #MODE}
   */
  BootstrapServiceInitListener(JCustosBootstrapMode mode) {
    this.mode = Objects.requireNonNull(mode, "mode");
  }

  @Override
  public void serviceInit(ServiceInitEvent event) {
    refuseInsecureDemoAccountsOutsideDevelopment(mode);
    BootstrapWiring.instance();
    bootstrapOnce(mode);
    // SL106 (CWE-613, CWE-770): per service, not once per JVM - every Vaadin service ends
    // its own sessions
    if (event != null) {
      event.getSource().addSessionDestroyListener(BootstrapServiceInitListener::forgetEndedSession);
    }
  }

  /**
   * SL106 (CWE-613, CWE-770): a session the container ends - idle timeout, invalidation -
   * takes its inventory record with it, so {@code AdminSessionsView} shows no ended session as
   * {@code ACTIVE} and the store does not grow with every login. A failure is logged with the
   * class of the exception only and never thrown: the session ends either way.
   */
  static void forgetEndedSession(SessionDestroyEvent event) {
    try {
      DemoSessionStoreProvider.forget(event.getSession());
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("The inventory record of an ended session could not be "
          + "removed ({})", failure.getClass().getName());
    }
  }

  /**
   * Refuses the start when the fixed-password demo accounts are requested in
   * a mode other than {@code DEVELOPMENT} (JS-SEC-137) - before the bootstrap
   * wiring issues a setup token and before the security bootstrap runs.
   */
  private static void refuseInsecureDemoAccountsOutsideDevelopment(JCustosBootstrapMode mode) {
    if (InMemoryDemoUserDirectory.insecureDemoAccountsRequested()
        && mode != JCustosBootstrapMode.DEVELOPMENT) {
      throw new IllegalStateException(InMemoryDemoUserDirectory.INSECURE_DEMO_ACCOUNTS_PROPERTY
          + " is a development switch and is refused in " + mode + " mode");
    }
  }

  /**
   * Runs the security bootstrap once per JVM; a second Vaadin service reuses the configuration.
   * The bootstrap counts as done only once it was installed (SC116): when it fails, the
   * exception reaches the caller and the next call runs it again.
   *
   * @param mode the bootstrap mode
   * @throws IllegalStateException when a service is missing or ambiguous
   */
  static void bootstrapOnce(JCustosBootstrapMode mode) {
    synchronized (LOCK) {
      if (DX_BOOTSTRAP_DONE.get()) {
        return;
      }
      runDxBootstrap(mode);
      DX_BOOTSTRAP_DONE.set(true);
    }
  }

  /**
   * The one implementation of {@code service} registered through {@code ServiceLoader} on the
   * thread's context class loader (SC116). Every registered implementation is looked at: two
   * would make the choice depend on the class path order.
   *
   * @param service the service type
   * @param <S>     the service type
   * @return the registered implementation
   * @throws IllegalStateException when none or more than one is registered
   */
  static <S> S requireSingleService(Class<S> service) {
    List<ServiceLoader.Provider<S>> providers = ServiceLoader.load(service).stream().toList();
    if (providers.isEmpty()) {
      throw refused("No " + service.getName()
          + " is registered, the security bootstrap cannot start: " + MISSING_SERVICE_HINT);
    }
    if (providers.size() > 1) {
      throw refused(providers.size() + " implementations of " + service.getName()
          + " are registered, exactly one is expected: "
          + providers.stream().map(provider -> provider.type().getName()).sorted().toList());
    }
    return providers.getFirst().get();
  }

  private static IllegalStateException refused(String message) {
    HasLogger.staticLogger().error("{}", message);
    return new IllegalStateException(message);
  }

  private static void runDxBootstrap(JCustosBootstrapMode mode) {
    // SC116 (CWE-636): no silent return - without the services the bootstrap never sets
    // deny-by-default nor the revocation store, and every route without a security
    // annotation would be open
    AuthenticationService<?, ?> authn = requireSingleService(AuthenticationService.class);
    AuthorizationService<?> authz = requireSingleService(AuthorizationService.class);
    // V00.73: typed sub-builders. .credentials(...) exposes the V00.71
    // password-hashing pipeline that BootstrapWiring already uses internally
    // so it shows up in JCustosRuntime.services().
    // SL068 (CWE-778, CWE-684): no .audit(...) - the demo's audit service is
    // DemoCompositeAuditService from META-INF/services (a store bounded to
    // DemoCompositeAuditService.DEMO_CAPACITY events plus the logging sink), the
    // pipeline AuditView describes. Until 00.87.00 .audit(a -> a.ringBuffer(256).logging())
    // replaced it silently with a ring buffer of 256 events.
    JCustosRuntime runtime = VaadinSecurity.bootstrap()
        .use(VaadinJCustosStarter.developmentDefaults())
        .mode(mode)
        .authentication(authn)
        .authorization(authz)
        .loginRoute("login")
        // JS-SEC-085 (CWE-1188): a route without a security annotation is
        // denied unless it is @PublicRoute (PublicView, MyLoginView, SetupView).
        .denyByDefault(true)
        // JS-SEC-152: no stepUpRoute(...) - the demo uses no step-up policy and
        // has no step-up view; a configured route without a view fails closed.
        // JS-SEC-131 (CWE-613): the session inventory is registered for the
        // per-request revocation check, so Revoke in AdminSessionsView ends
        // the session on its next request.
        .sessions(s -> s.storeBacked(DemoSessionStoreProvider.sessionStore()))
        // JS-SEC-134: the user directory and BootstrapWiring hash and verify through
        // this pipeline (ConfiguredHashingService), so the first administrator logs in.
        .credentials(c -> c.hashing(PasswordHashingServices.defaults()))
        // V00.73 + V00.74: register a Policy so the PermissionDemoCard's
        // Pattern D "SecuredUi.button(...).requiresPolicy(...)" entry has a
        // real policy to evaluate against. anyRoleOrPermission() is the
        // simplest pre-built shape: allow if ADMIN or holding demo:edit.
        // Role + permission strings are derived from the project's enums
        // so a rename in either AuthorizationRole or DemoPermission lands
        // here as a compile error, not as a silent runtime miss.
        .policies(p -> p.register(JCustosPolicies.anyRoleOrPermission(
            POLICY_ADMIN_OR_EDIT,
            Set.of(AuthorizationRole.ADMIN.name()),
            Set.of(DemoPermission.DEMO_EDIT.permissionName().value()))))
        .install();
    HasLogger.staticLogger().info("{}", runtime.log());
  }
}
