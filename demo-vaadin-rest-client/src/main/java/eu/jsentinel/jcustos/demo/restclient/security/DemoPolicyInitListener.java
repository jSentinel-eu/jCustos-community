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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.demo.restclient.security.resource.DemoDocumentResolver;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.api.ResourcePredicates;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinServiceInitListener;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * <strong>V00.73 reference: the simplest possible Vaadin-side bootstrap.</strong>
 * <p>
 * This file is the entire security-init surface of {@code demo-vaadin-rest-client}.
 * Everything else is wired through {@code @JCustosAutoService}:
 * <ul>
 *   <li>{@code RestBackedAuthenticationService}  — {@code @JCustosAutoService(AuthenticationService.class)}</li>
 *   <li>{@code RestBackedAuthorizationService}   — {@code @JCustosAutoService(AuthorizationService.class)}</li>
 *   <li>{@code BackedLoginListener}              — {@code @JCustosAutoService(LoginListener.class)}</li>
 *   <li>{@code ProjectRoleAccessEvaluator}       — {@code @JCustosAutoService(AuthorizationEvaluator.class)}</li>
 * </ul>
 * No hand-written {@code META-INF/services/*} files for those SPIs.
 * <p>
 * SB76 (CWE-613): the {@code RemoteUser} those services cache is kept in step with the
 * backend by {@link BackendSnapshotRevalidator}, a {@code VaadinServiceInitListener} of its
 * own next to this one: it confirms the cached user before navigations (and, through
 * {@link BackendSnapshotRevalidator#confirmCurrent()}, before in-view actions the Vaadin tier
 * decides itself), ends the session on
 * a {@code 401} and signs a remaining token out at the backend when the session ends. It is
 * registered separately because this listener's bootstrap runs once per JVM, while the
 * revalidation has to be attached to every service instance.
 * <p>
 * The bootstrap that {@link #serviceInit(ServiceInitEvent)} runs shows the V00.73 way:
 * one fluent call to {@link VaadinSecurity#bootstrap()}, the
 * {@code VaadinJCustosStarter.developmentDefaults()} profile, and a
 * {@code .policies(...)} lambda that registers the three demo policies
 * and the document resource resolver — all inline through the fluent
 * surface, no direct {@code JCustosServiceResolver} calls.
 * <p>
 * SB34 (CWE-645, CWE-307): every user reaches {@code demo-rest} through this one server. The
 * browser's address therefore travels to the backend (see
 * {@code DemoBackendClient#login(Credentials, String)}), and the login throttle is set here
 * through {@code .bruteForce(...)} with an address counter ({@link #newLoginAttemptPolicy()}):
 * the module no longer registers a {@code LoginAttemptPolicy} in {@code META-INF/services},
 * because the no-argument constructor such a registration uses can carry no address counter.
 * <p>
 * The address counter only <em>slows</em> a browser that sprays sign-ins with changing user
 * names; it does not keep that browser below the backend's block threshold. The counter
 * starts afresh at every lockout, and the lockouts grow from one minute to 15, so a single
 * address still gets about 210 failed attempts through in its first hour - and successful
 * sign-ins are not throttled here at all, while the backend's abuse detection counts them
 * too. What closes the shared counter is the backend trusting this server's
 * {@code X-Forwarded-For} ({@code -Djcustos.demo.rest.trusted-proxies}): only then does
 * {@code demo-rest} count per browser instead of per Vaadin server.
 */
public final class DemoPolicyInitListener implements VaadinServiceInitListener, HasLogger {

  /** Name of the role-or-permission demo policy. */
  public static final String POLICY_EDITOR_OR_ADMIN = "documents.editor-or-admin";

  /** Name of the resource-based demo policy. */
  public static final String POLICY_DOCUMENT_OWNER_OR_ADMIN = "document.owner-or-admin";

  /**
   * Demo policy that unconditionally returns
   * {@link PolicyDecision.StepUpMethod#MFA StepUpRequired(MFA)} —
   * lets the Vaadin adapter reroute to the registered step-up route
   * without needing a real MFA backend.
   */
  public static final String POLICY_SENSITIVE_REQUIRES_MFA = "sensitive.requires-mfa";

  /**
   * Failed sign-ins from one browser address within 15 minutes that lock the address (SB34):
   * {@value}. This slows a sprayer, but it is no bound below the backend's block threshold
   * (120 attempts an hour, successful ones included): the count restarts after each lockout,
   * so one address can still send about 210 failures in an hour. Without a trusted proxy on
   * the backend, that threshold applies to the address of this server and therefore to every
   * user; only {@code -Djcustos.demo.rest.trusted-proxies} on the backend removes the shared
   * counter.
   *
   * @since 00.84.30
   */
  public static final int ADDRESS_FAILURE_THRESHOLD = 30;

  /**
   * Credential checks - backend calls - that may run at once (SB34): {@value}. An attempt
   * beyond waits briefly and is then deferred without a verdict.
   *
   * @since 00.84.30
   */
  public static final int MAX_CONCURRENT_CREDENTIAL_CHECKS = 8;

  private static final Duration ADDRESS_WINDOW = Duration.ofMinutes(15);
  private static final Duration ADDRESS_INITIAL_LOCKOUT = Duration.ofMinutes(1);
  private static final Duration ADDRESS_MAX_LOCKOUT = Duration.ofMinutes(15);

  /** Set only once the bootstrap was installed (SC116); guarded by {@link #LOCK}. */
  private static final AtomicBoolean DONE = new AtomicBoolean();

  private static final Object LOCK = new Object();

  /**
   * The login throttle of this demo (SB34): the default per-account thresholds plus an
   * address counter of {@value #ADDRESS_FAILURE_THRESHOLD} failures in 15 minutes (lockout
   * from one minute up to 15 minutes) and at most {@value #MAX_CONCURRENT_CREDENTIAL_CHECKS}
   * concurrent credential checks. Copy this when you put a Vaadin tier in front of a backend:
   * the account counters alone never trip when every attempt uses another user name. It slows
   * a sprayer down but does not replace forwarding the browser's address to a backend that
   * trusts this tier.
   *
   * @return a new policy; audit events go to the registered audit service
   * @since 00.84.30
   */
  public static InMemoryLoginAttemptPolicy newLoginAttemptPolicy() {
    return new InMemoryLoginAttemptPolicy(
        LoginAttemptLimits.defaults()
            .withAddressLimit(new LoginAttemptLimits.AddressLimit(
                ADDRESS_FAILURE_THRESHOLD, ADDRESS_WINDOW,
                ADDRESS_INITIAL_LOCKOUT, ADDRESS_MAX_LOCKOUT))
            .withMaxConcurrentCredentialChecks(MAX_CONCURRENT_CREDENTIAL_CHECKS),
        Clock.systemUTC(),
        null);
  }

  @Override
  public void serviceInit(ServiceInitEvent event) {
    // SC116 (CWE-636, CWE-392): the once-guard is set only after the bootstrap was installed,
    // so a failed start - a service missing or ambiguous - is retried by the next service
    synchronized (LOCK) {
      if (DONE.get()) {
        return;
      }
      JCustosRuntime runtime = installSecurity();
      DONE.set(true);
      logger().info("{}", runtime.log());
    }
  }

  /**
   * The bootstrap {@link #serviceInit(ServiceInitEvent)} runs once per JVM, without the
   * once-only guard, so a test can run it against a freshly reset registry and reset it again
   * afterwards.
   *
   * @return the installed runtime
   */
  static JCustosRuntime installSecurity() {
    // SC116 (CWE-636): exactly one implementation each - findFirst() would pick one of two by
    // class path order
    AuthenticationService<?, ?> authn = requireSingleService(AuthenticationService.class,
        "RestBackedAuthenticationService");
    AuthorizationService<?> authz = requireSingleService(AuthorizationService.class,
        "RestBackedAuthorizationService");

    VaadinJCustosBootstrap bootstrap = VaadinSecurity.bootstrap()
        .use(VaadinJCustosStarter.developmentDefaults())
        .authentication(authn)
        .authorization(authz)
        // SB34: throttle per browser address here. This slows a sprayer; only the backend
        // trusting this server's X-Forwarded-For removes the shared per-address counter.
        .bruteForce(newLoginAttemptPolicy())
        .loginRoute("login")
        // StepUpChallengeView is registered under this route (JS-SEC-152).
        .stepUpRoute("step-up")
        // JS-SEC-085 (CWE-1188): a route without a security annotation is denied
        // unless it is @PublicRoute (MyLoginView, SetupView, StepUpChallengeView).
        .denyByDefault(true)
        .policies(p -> p
            .resourceResolver(new DemoDocumentResolver())
            .register(Policy.named(POLICY_EDITOR_OR_ADMIN)
                .allowIf(SubjectPredicates.hasAnyRole("ROLE_ADMIN", "ROLE_EDITOR"))
                .orIf(SubjectPredicates.hasPermission("document:write"))
                .deny("must be ADMIN/EDITOR or hold document:write")
                .build())
            .register(Policy.named(POLICY_DOCUMENT_OWNER_OR_ADMIN)
                .allowIf(SubjectPredicates.hasRole("ROLE_ADMIN"))
                .orIf(ResourcePredicates.ownerMatchesSubject(
                    DemoDocumentResolver.RESOURCE_TYPE,
                    DemoDocumentResolver.OWNER_ATTRIBUTE))
                .deny("must be ADMIN or document owner")
                .build())
            .register(Policy.named(POLICY_SENSITIVE_REQUIRES_MFA)
                .stepUpRequiredIf(ctx -> true, PolicyDecision.StepUpMethod.MFA,
                    "MFA challenge required for sensitive operations")
                .build()))
        // V00.74: declarative token propagation. PassThrough is the
        // simplest default — every @PropagateToken-annotated call
        // forwards the cached Bearer to the downstream backend.
        // Token-exchange / client-credentials strategies ship in the
        // optional jCustos-propagation-oidc module.
        //
        // Note: this demo registers the strategy but does not yet use it.
        // Its DemoBackendClient still takes an explicit token parameter on
        // every method, so no @PropagateToken path runs here. The worked
        // example is demo-jcustos-vaadin-rest-client; converting this
        // client's token-threading API is separate work.
        .propagation(p -> p.passThrough());
    if (!clientAddressResolverRegistered()) {
      // Browsers connect to this server directly (jetty:run listens on loopback), so the
      // connection peer is the browser. Behind a reverse proxy, register
      // ClientAddressResolver.trustedProxies(...) instead - otherwise every browser has the
      // proxy's address and the address counter locks all of them out together. SC117
      // (SB27, CWE-348): each proxy listed must append the address it saw to X-Forwarded-For
      // or replace the header (nginx: proxy_set_header X-Forwarded-For $remote_addr;), see
      // docs/security/deployment/reverse-proxy.md - a proxy that passes the browser's header
      // on unchanged lets the browser choose the address counted here and forwarded to the
      // backend.
      bootstrap = bootstrap.clientAddress(ClientAddressResolver.remoteAddress());
    }
    return bootstrap.install();
  }

  /**
   * The one implementation of {@code service} registered through {@code ServiceLoader}
   * (SC116). Every registered implementation is looked at: two would make the choice depend on
   * the class path order.
   *
   * @param service  the service type
   * @param expected the simple name of the implementation this demo registers
   * @param <S>      the service type
   * @return the registered implementation
   * @throws IllegalStateException when none or more than one is registered
   */
  static <S> S requireSingleService(Class<S> service, String expected) {
    List<ServiceLoader.Provider<S>> providers = ServiceLoader.load(service).stream().toList();
    if (providers.isEmpty()) {
      throw new IllegalStateException("No " + service.getName() + " registered. Expected "
          + expected + " via @JCustosAutoService; check that jCustos-autoservice-processor comes"
          + " before jCustos-autoservice-annotations in <annotationProcessorPaths> and that the"
          + " packaging keeps META-INF/services.");
    }
    if (providers.size() > 1) {
      throw new IllegalStateException(providers.size() + " implementations of "
          + service.getName() + " are registered, exactly one is expected: "
          + providers.stream().map(provider -> provider.type().getName()).sorted().toList());
    }
    return providers.getFirst().get();
  }

  private static boolean clientAddressResolverRegistered() {
    try {
      return JCustosServiceResolver.findClientAddressResolver().isPresent();
    } catch (IllegalStateException severalImplementations) {
      return true;
    }
  }
}
