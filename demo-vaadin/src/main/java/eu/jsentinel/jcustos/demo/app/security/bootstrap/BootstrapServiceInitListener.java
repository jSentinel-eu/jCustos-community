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

  private static final AtomicBoolean DX_BOOTSTRAP_DONE = new AtomicBoolean();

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
    if (DX_BOOTSTRAP_DONE.compareAndSet(false, true)) {
      runDxBootstrap(mode);
    }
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

  private static void runDxBootstrap(JCustosBootstrapMode mode) {
    AuthenticationService<?, ?> authn = ServiceLoader.load(AuthenticationService.class)
        .findFirst().orElse(null);
    AuthorizationService<?> authz = ServiceLoader.load(AuthorizationService.class)
        .findFirst().orElse(null);
    if (authn == null || authz == null) {
      // Falls back to the legacy ServiceLoader path; the V00.72 bootstrap is
      // additive and not required for the demo to function.
      return;
    }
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
