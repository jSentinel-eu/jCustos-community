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
package eu.jsentinel.jcustos.authorization.api;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.action.ActionAuthorizationService;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.audit.CorrelationIdResolver;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.TrustedPeerCorrelationIdResolver;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.NoopLogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.authentication.PasswordHasher;
import eu.jsentinel.jcustos.authentication.Pbkdf2PasswordHasher;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.credential.propagation.OutboundTokenStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.DefaultClientAddressResolver;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.impl.InMemoryResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;

import java.lang.reflect.Modifier;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

/**
 * Per-instance holder for security-related SPI services.
 * <p>
 * This is the instance-state counterpart to the static
 * {@link JCustosServiceResolver} facade. The facade delegates all of its
 * static accessors to a single process-wide default context
 * ({@link JCustosServiceResolver#current()}); applications and tests that
 * need an isolated, non-global service registry obtain a fresh context via
 * {@link #createIsolated()}.
 * <p>
 * Each service has two access patterns:
 * <ul>
 *   <li><b>Strict</b> ({@code authenticationService()}, etc.) — throws
 *       {@link IllegalStateException} with an actionable message if no
 *       SPI implementation is registered. The result is cached.</li>
 *   <li><b>Optional</b> ({@code findAuthenticationService()}, etc.) —
 *       returns {@link Optional#empty()} if no SPI implementation is
 *       registered. Delegates to the strict method internally, so a
 *       successful lookup is also cached.</li>
 * </ul>
 * <p>
 * Thread-safe: resolved services are cached via {@link AtomicReference} so
 * repeated lookups do not trigger SPI discovery again. The instance
 * {@link #resetAll()} clears only this context's fields.
 * <p>
 * Since 00.87.00 (ER36, CWE-1041) the {@link SubjectStore} is a slot of the
 * context like every other SPI service: an isolated context owns its own
 * subject store, and the static {@link SubjectStores} facade delegates to the
 * default context. Enforcement paths ({@link CurrentSubject}, the adapters)
 * still read the default context only.
 * <p>
 * <strong>Class loaders (SL022, CWE-665).</strong> A lookup asks the calling thread's
 * context class loader and, when that finds nothing, the class loader of jCustos as well.
 * The slots with a default - the client-address and correlation-id resolvers, the role
 * hierarchy, the login-attempt and session policies, the two hashing services, the policy
 * and resource-resolver registries - and the subject id resolver no longer keep "nothing
 * registered" for good: while the default is in force, a lookup is repeated once under each
 * further context class loader, and a registration found then replaces the default with a
 * {@code spi/late-registration} WARN line (state the default held, such as the counters of
 * the in-memory login policy, does not carry over). A default chosen on a thread whose
 * context class loader does not see jCustos is announced once per slot as
 * {@code spi/fallback-under-foreign-loader}. The DX bootstrap resolves the slots on the
 * starting thread (ER32), which remains the recommended way.
 *
 * @since 00.75.10
 */
@ExperimentalJCustosApi
public final class JCustosContext {

  /** SL173: the static factory {@link ServiceLoader} prefers in a named module. */
  private static final String PROVIDER_FACTORY_METHOD = "provider";

  private final AtomicReference<AuthenticationService<?, ?>> authenticationServiceRef =
      new AtomicReference<>();
  private final AtomicReference<AuthorizationService<?>> authorizationServiceRef =
      new AtomicReference<>();
  /** JS-SEC-080: one warning per JVM when the audit service silently falls back to Noop. */
  private static final AtomicBoolean NOOP_AUDIT_WARNED = new AtomicBoolean(false);
  /** Diagnostics: how many times the warning was actually written (0 or 1 per JVM unless re-armed). */
  private static final AtomicInteger NOOP_AUDIT_WARNINGS = new AtomicInteger();
  private final AtomicReference<JCustosAuditService> auditServiceRef =
      new AtomicReference<>();
  private final AtomicReference<ActionAuthorizationService<?>> actionAuthServiceRef =
      new AtomicReference<>();
  /** JS-SEC-124: one warning per JVM when login throttling is explicitly switched off. */
  private static final AtomicBoolean NOOP_LOGIN_ATTEMPT_WARNED = new AtomicBoolean(false);
  /** Diagnostics: how many times that warning was actually written. */
  private static final AtomicInteger NOOP_LOGIN_ATTEMPT_WARNINGS = new AtomicInteger();
  /** JS-SEC-124: one warning per JVM when the logout service silently falls back to Noop. */
  private static final AtomicBoolean NOOP_LOGOUT_WARNED = new AtomicBoolean(false);
  /** Diagnostics: how many times that warning was actually written. */
  private static final AtomicInteger NOOP_LOGOUT_WARNINGS = new AtomicInteger();
  private final AtomicReference<LoginAttemptPolicy> loginAttemptPolicyRef =
      new AtomicReference<>();
  /** Guards the creation of the secure default login policy; never the reference itself. */
  private final Object loginAttemptPolicyDefaultLock = new Object();
  /** JS-SEC-124: the policy {@link #loginAttemptPolicy()} created as its secure default, if any. */
  private volatile LoginAttemptPolicy defaultedLoginAttemptPolicy;
  /**
   * SB68: where the secure default reads its limits from when a test hands in other sources;
   * {@code null} reads the system properties and the environment.
   */
  private volatile LoginAttemptConfigurationLoader loginAttemptConfigurationLoaderOverride;
  /** JS-SEC-065: the policy {@link #sessionPolicy()} created as its secure default, if any. */
  private volatile SessionPolicy<?> defaultedSessionPolicy;
  private final AtomicReference<SessionPolicy<?>> sessionPolicyRef =
      new AtomicReference<>();
  private final AtomicReference<PasswordHasher> passwordHasherRef =
      new AtomicReference<>();
  // V00.84 (JS-SEC-073, CWE-684): the V00.71 credential pipeline, so the DX
  // .credentials(...) sub-builder has a resolver to wire into.
  private final AtomicReference<PasswordHashingService> credentialHashingServiceRef =
      new AtomicReference<>();
  private volatile PasswordHashingService defaultedCredentialHashingService;
  private final AtomicReference<CredentialAuditPublisher> credentialAuditPublisherRef =
      new AtomicReference<>();
  private final AtomicReference<LogoutService> logoutServiceRef =
      new AtomicReference<>();
  private final AtomicReference<PolicyRegistry> policyRegistryRef =
      new AtomicReference<>();
  private final AtomicReference<ResourceResolverRegistry> resourceResolverRegistryRef =
      new AtomicReference<>();
  private final AtomicReference<RoleHierarchy> roleHierarchyRef =
      new AtomicReference<>();
  private final AtomicReference<JCustosVersionStore> securityVersionStoreRef =
      new AtomicReference<>();
  private final AtomicReference<SubjectIdResolver<?>> subjectIdResolverRef =
      new AtomicReference<>();
  /** RF17: why the SPI lookup of the {@link SubjectIdResolver} failed - several registered. */
  private final AtomicReference<String> subjectIdResolverAmbiguityRef = new AtomicReference<>();
  // V00.84 (JS-SEC-061, CWE-348): which address identifies the client.
  private final AtomicReference<ClientAddressResolver> clientAddressResolverRef =
      new AtomicReference<>();
  // V00.84 (R5, JS-SEC-066, CWE-778): which correlation id a request's audit records carry.
  private final AtomicReference<CorrelationIdResolver> correlationIdResolverRef =
      new AtomicReference<>();
  /** R5: the resolver {@link #correlationIdResolver()} created as its default, if any. */
  private final AtomicReference<CorrelationIdResolver> defaultedCorrelationIdResolverRef =
      new AtomicReference<>();
  /** RF22: why the SPI lookup of the {@link CorrelationIdResolver} failed - several registered. */
  private final AtomicReference<String> correlationIdResolverAmbiguityRef =
      new AtomicReference<>();
  private final AtomicReference<String> stepUpRouteNameRef =
      new AtomicReference<>();
  private final AtomicReference<String> loginRouteNameRef =
      new AtomicReference<>();
  // JS-SEC-024 (CWE-862): opt-in deny-by-default for un-annotated targets.
  private final AtomicBoolean denyByDefaultRef = new AtomicBoolean(false);
  // V00.74: token-propagation surface. Store cached via SPI; strategies
  // registered explicitly through the .propagation(...) sub-builder.
  private final AtomicReference<TokenCredentialStore> tokenCredentialStoreRef =
      new AtomicReference<>();
  private final java.util.concurrent.ConcurrentMap<String, OutboundTokenStrategy>
      outboundStrategies = new java.util.concurrent.ConcurrentHashMap<>();
  // V00.76: JWT validator surface. Not SPI-discovered — assembled by the
  // JwtValidatorFactory and installed explicitly through the .jwt(...) sub-builder.
  private final AtomicReference<eu.jsentinel.jcustos.jwt.api.JwtValidator>
      jwtValidatorRef = new AtomicReference<>();
  // ER36 (CWE-1041): the subject store, formerly a process-wide cache in SubjectStores.
  private final AtomicReference<SubjectStore> subjectStoreRef = new AtomicReference<>();
  /**
   * SL022 (CWE-665): per thread-context class loader, the service types a lookup of this context
   * found nothing for. The lookup is not repeated under the same loader until a setter of the
   * slot or {@link #resetAll()} forgets it, but it is repeated under another loader, so a first
   * lookup on a thread whose context class loader cannot see the registrations no longer cements
   * the default. Weak keys: recording a loader does not keep it reachable.
   */
  private final Map<ClassLoader, Set<Class<?>>> emptyLookups =
      Collections.synchronizedMap(new WeakHashMap<>());
  /**
   * SL022: lock-free fast path of {@link #lookup(Class)} while a default is in force, so the
   * accessors of the defaulted slots - {@link #roleHierarchy()} runs on every role check - do not
   * take the lock of {@link #emptyLookups} on each call. Written only while that lock is held,
   * together with the state of {@link #emptyLookups} it mirrors, and cleared under the same lock
   * by every change that forgets an entry; so a hint never outlives the entry it repeats.
   */
  private final AtomicReference<EmptyLookupHint> emptyLookupHint = new AtomicReference<>();
  /**
   * SL022: the slots - keyed by their service type - that hold a default this context put there
   * rather than a registration or a set service. Used for the defaults that cannot be told apart
   * by identity: the shared {@link DefaultClientAddressResolver#INSTANCE} and
   * {@link NoopRoleHierarchy#INSTANCE}, and the fresh {@link Pbkdf2PasswordHasher},
   * {@link InMemoryPolicyRegistry} and {@link InMemoryResourceResolverRegistry}.
   */
  private final Set<Class<?>> defaultedSlots = ConcurrentHashMap.newKeySet();
  /** SL022: guards installing and replacing a default; never a slot itself. */
  private final Object defaultedSlotsLock = new Object();
  /** SL022: the slots whose fallback under a foreign context class loader was announced. */
  private final Set<Class<?>> announcedFallbacks = ConcurrentHashMap.newKeySet();

  /**
   * Creates a fresh, empty context. Use {@link #createIsolated()} for a
   * named, intention-revealing factory.
   */
  public JCustosContext() {
  }

  /**
   * Creates a fresh, isolated context whose service registry is completely
   * independent of the process-wide default context and of any other
   * isolated context.
   *
   * @return a new empty {@link JCustosContext}
   */
  public static JCustosContext createIsolated() {
    return new JCustosContext();
  }

  // ── AuthenticationService ──────────────────────────────────────

  /**
   * Returns the registered {@link AuthenticationService}.
   *
   * @param <T> the credentials type
   * @param <U> the subject type
   * @return the resolved service (cached after first lookup)
   * @throws IllegalStateException if no implementation is registered
   */
  @SuppressWarnings("unchecked")
  public <T, U> AuthenticationService<T, U> authenticationService() {
    AuthenticationService<?, ?> cached = authenticationServiceRef.get();
    if (cached != null) {
      return (AuthenticationService<T, U>) cached;
    }

    AuthenticationService<T, U> loaded = (AuthenticationService<T, U>) requireSingleService(
        AuthenticationService.class,
        services(AuthenticationService.class));

    authenticationServiceRef.compareAndSet(null, loaded);
    return (AuthenticationService<T, U>) authenticationServiceRef.get();
  }

  /**
   * Returns the registered {@link AuthenticationService}, or empty
   * if none is registered.
   *
   * @param <T> the credentials type
   * @param <U> the subject type
   * @return the service, or empty
   */
  @SuppressWarnings("unchecked")
  public <T, U> Optional<AuthenticationService<T, U>> findAuthenticationService() {
    AuthenticationService<?, ?> cached = authenticationServiceRef.get();
    if (cached != null) {
      return Optional.of((AuthenticationService<T, U>) cached);
    }

    Optional<AuthenticationService> loaded = findSingleService(
        AuthenticationService.class,
        services(AuthenticationService.class));
    loaded.ifPresent(service -> authenticationServiceRef.compareAndSet(null, service));
    return Optional.ofNullable((AuthenticationService<T, U>) authenticationServiceRef.get());
  }

  /**
   * Overrides the cached {@link AuthenticationService}. Primarily used by
   * tests and by deployments that compose the authentication service from
   * application code rather than via {@link ServiceLoader}. Pass {@code null}
   * to clear the cache and force the next call to consult the SPI again.
   *
   * @param service the service to cache, or {@code null} to clear
   * @param <T>     credentials type
   * @param <U>     subject type
   */
  public <T, U> void setAuthenticationService(AuthenticationService<T, U> service) {
    authenticationServiceRef.set(service);
  }

  // ── AuthorizationService ───────────────────────────────────────

  /**
   * Returns the registered {@link AuthorizationService}.
   *
   * @param <U> the subject type
   * @return the resolved service (cached after first lookup)
   * @throws IllegalStateException if no implementation is registered
   */
  @SuppressWarnings("unchecked")
  public <U> AuthorizationService<U> authorizationService() {
    AuthorizationService<?> cached = authorizationServiceRef.get();
    if (cached != null) {
      return (AuthorizationService<U>) cached;
    }

    AuthorizationService<U> loaded = (AuthorizationService<U>) requireSingleService(
        AuthorizationService.class,
        services(AuthorizationService.class));

    authorizationServiceRef.compareAndSet(null, loaded);
    return (AuthorizationService<U>) authorizationServiceRef.get();
  }

  /**
   * Overrides the cached {@link AuthorizationService}. Primarily used by
   * tests and by deployments that compose the authorization service from
   * application code rather than via {@link ServiceLoader}. Pass {@code null}
   * to clear the cache and force the next call to consult the SPI again.
   *
   * @param service the service to cache, or {@code null} to clear
   * @param <U>     subject type
   */
  public <U> void setAuthorizationService(AuthorizationService<U> service) {
    authorizationServiceRef.set(service);
  }

  /**
   * Returns the registered {@link AuthorizationService}, or empty
   * if none is registered.
   *
   * @param <U> the subject type
   * @return the service, or empty
   */
  @SuppressWarnings("unchecked")
  public <U> Optional<AuthorizationService<U>> findAuthorizationService() {
    AuthorizationService<?> cached = authorizationServiceRef.get();
    if (cached != null) {
      return Optional.of((AuthorizationService<U>) cached);
    }

    Optional<AuthorizationService> loaded = findSingleService(
        AuthorizationService.class,
        services(AuthorizationService.class));
    loaded.ifPresent(service -> authorizationServiceRef.compareAndSet(null, service));
    return Optional.ofNullable((AuthorizationService<U>) authorizationServiceRef.get());
  }

  // ── JCustosAuditService ───────────────────────────────────────

  /**
   * Returns the registered {@link JCustosAuditService}, or
   * {@link NoopJCustosAuditService#INSTANCE} if no SPI implementation is
   * registered. Unlike {@link #authenticationService()} and
   * {@link #authorizationService()}, a missing service is not an error —
   * auditing is optional infrastructure and the framework must not refuse
   * to operate when no sink is configured.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-audit-service} (ER32).
   *
   * @return the resolved audit service, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  public JCustosAuditService securityAuditService() {
    JCustosAuditService cached = auditServiceRef.get();
    if (cached != null) {
      return cached;
    }

    JCustosAuditService loaded = findSingleService(
        JCustosAuditService.class,
        services(JCustosAuditService.class))
        .orElse(null);
    if (loaded == null) {
      // JS-SEC-080 (CWE-778): running without an audit trail must never be silent.
      // The fallback is announced once per JVM, findJCustosAuditService() keeps
      // reporting "nothing configured", and the Noop is deliberately NOT cached:
      // ServiceLoader.load(Class) consults the thread-context class loader, so a
      // first lookup on a container thread must not cement a negative result. A
      // service that becomes visible later, or is set through the resolver, is
      // picked up by the next lookup.
      if (NOOP_AUDIT_WARNED.compareAndSet(false, true)) {
        NOOP_AUDIT_WARNINGS.incrementAndGet();
        HasLogger.staticLogger().warn("audit/noop-fallback: no JCustosAuditService is registered "
            + "(META-INF/services or JCustosServiceResolver.setJCustosAuditService); security events "
            + "are discarded until one is configured.");
      }
      return NoopJCustosAuditService.INSTANCE;
    }

    auditServiceRef.compareAndSet(null, loaded);
    return auditServiceRef.get();
  }

  /**
   * Diagnostics hook: whether the one-time {@code audit/noop-fallback} warning has been emitted.
   *
   * @return {@code true} once an audit lookup fell back to the Noop service
   */
  static boolean noopAuditFallbackWarned() {
    return NOOP_AUDIT_WARNED.get();
  }

  /**
   * Diagnostics hook: how often the {@code audit/noop-fallback} warning was written.
   *
   * @return the number of warnings since start-up or the last re-arm
   */
  static int noopAuditFallbackWarnings() {
    return NOOP_AUDIT_WARNINGS.get();
  }

  /** Test hook: re-arms the one-time {@code audit/noop-fallback} warning. */
  static void resetNoopAuditFallbackWarning() {
    NOOP_AUDIT_WARNED.set(false);
    NOOP_AUDIT_WARNINGS.set(0);
  }

  /**
   * Returns the registered {@link JCustosAuditService}, or empty if
   * the SPI is unconfigured. Use {@link #securityAuditService()} to
   * obtain the noop fallback instead.
   *
   * @return the SPI-registered service, or empty
   */
  public Optional<JCustosAuditService> findJCustosAuditService() {
    JCustosAuditService cached = auditServiceRef.get();
    // JS-SEC-080: any Noop - the shared INSTANCE or a fresh one the DX bootstrap
    // constructs - means "no audit configured"; detection by type, not identity,
    // like the other SPIs in this class.
    if (cached != null && !(cached instanceof NoopJCustosAuditService)) {
      return Optional.of(cached);
    }
    if (cached instanceof NoopJCustosAuditService) {
      return Optional.empty();
    }

    Optional<JCustosAuditService> loaded = findSingleService(
        JCustosAuditService.class,
        services(JCustosAuditService.class));
    loaded.ifPresent(service -> auditServiceRef.compareAndSet(null, service));
    return loaded;
  }

  /**
   * Replaces the cached {@link JCustosAuditService}. Intended for tests
   * and for applications that prefer programmatic wiring over SPI.
   *
   * @param service the audit service, or {@code null} to clear
   */
  public void setJCustosAuditService(JCustosAuditService service) {
    auditServiceRef.set(service);
  }

  // ── ActionAuthorizationService ─────────────────────────────────

  /**
   * Returns the registered {@link ActionAuthorizationService}.
   *
   * @param <U> the subject type
   * @return the resolved service
   * @throws IllegalStateException if no implementation is registered
   *                               or programmatically configured
   */
  @SuppressWarnings("unchecked")
  public <U> ActionAuthorizationService<U> actionAuthorizationService() {
    ActionAuthorizationService<?> cached = actionAuthServiceRef.get();
    if (cached != null) {
      return (ActionAuthorizationService<U>) cached;
    }

    ActionAuthorizationService<U> loaded =
        (ActionAuthorizationService<U>) requireSingleService(
            ActionAuthorizationService.class,
            services(ActionAuthorizationService.class));

    actionAuthServiceRef.compareAndSet(null, loaded);
    return (ActionAuthorizationService<U>) actionAuthServiceRef.get();
  }

  /**
   * Returns the registered {@link ActionAuthorizationService}, or empty
   * if none is configured.
   *
   * @param <U> the subject type
   * @return the service, or empty
   */
  @SuppressWarnings("unchecked")
  public <U> Optional<ActionAuthorizationService<U>> findActionAuthorizationService() {
    ActionAuthorizationService<?> cached = actionAuthServiceRef.get();
    if (cached != null) {
      return Optional.of((ActionAuthorizationService<U>) cached);
    }

    Optional<ActionAuthorizationService> loaded = findSingleService(
        ActionAuthorizationService.class,
        services(ActionAuthorizationService.class));
    loaded.ifPresent(service -> actionAuthServiceRef.compareAndSet(null, service));
    return Optional.ofNullable((ActionAuthorizationService<U>) actionAuthServiceRef.get());
  }

  /**
   * Replaces the cached {@link ActionAuthorizationService}. Intended for
   * tests and for applications that prefer programmatic wiring over SPI.
   *
   * @param service the action authorization service, or {@code null} to clear
   * @param <U>     subject type
   */
  public <U> void setActionAuthorizationService(ActionAuthorizationService<U> service) {
    actionAuthServiceRef.set(service);
  }

  // ── LoginAttemptPolicy ─────────────────────────────────────────

  /**
   * Returns the registered {@link LoginAttemptPolicy}, or the secure default - an
   * {@link InMemoryLoginAttemptPolicy} (JS-SEC-124) - if no SPI implementation is configured.
   * Since 00.85.00 (SB68) the default takes its limits from
   * {@link LoginAttemptConfigurationLoader#loadLimits()}, so {@code security.login.attempts.*} /
   * {@code SECURITY_LOGIN_ATTEMPTS_*} apply to it; without any of these keys the limits are those
   * of {@link LoginAttemptConfiguration#defaults()} as before.
   *
   * <p>The method throws only when the default has to be created and a key carries an invalid
   * value: the first resolution then fails with the {@link IllegalArgumentException} of the
   * loader, and so does the start of an application that resolves the policy while it starts -
   * fail closed rather than run with limits the operator did not ask for. Once a policy is
   * cached, it never throws.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-login-attempt-policy} (ER32).
   *
   * @return the resolved policy, never {@code null}
   * @throws IllegalArgumentException when the default is created and a login-throttle key is
   *                                  invalid
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  public LoginAttemptPolicy loginAttemptPolicy() {
    LoginAttemptPolicy cached = loginAttemptPolicyRef.get();
    if (cached == null || cached == defaultedLoginAttemptPolicy) {
      // SL022: while the default is in force, a lookup under another context class loader may
      // still find the registration; the default instance - and its counters - stays otherwise
      LoginAttemptPolicy loaded = lookup(LoginAttemptPolicy.class).orElse(null);
      if (loaded != null) {
        if (cached == null) {
          loginAttemptPolicyRef.compareAndSet(null, loaded);
        } else {
          replaceDefault(LoginAttemptPolicy.class, loginAttemptPolicyRef, cached, loaded);
        }
        cached = loginAttemptPolicyRef.get();
      } else if (cached == null) {
        cached = secureDefaultLoginAttemptPolicy();
      }
    }
    announceDisabledLoginThrottling(cached);
    return cached;
  }

  /**
   * JS-SEC-124 (CWE-1188, CWE-307): the resolver default is a throttling
   * {@link InMemoryLoginAttemptPolicy} - five failures in fifteen minutes lock the key for
   * fifteen minutes, doubling up to four hours - not the inert
   * {@link NoopLoginAttemptPolicy} it was until 00.83.00. An application that never thought
   * about brute force used to run without any limit and without a word in the log.
   * {@link #findLoginAttemptPolicy()} still reports the default as "not configured", so
   * diagnostics can tell a default from a registration; registering
   * {@link NoopLoginAttemptPolicy} explicitly remains the opt-out and is announced.
   *
   * <p>Created under a lock of the context so that two first callers cannot end up with two
   * defaults, one of which would then pass for a registration. The default publishes its audit
   * events through this context, not through the process-wide one.
   */
  private LoginAttemptPolicy secureDefaultLoginAttemptPolicy() {
    synchronized (loginAttemptPolicyDefaultLock) {
      LoginAttemptPolicy current = loginAttemptPolicyRef.get();
      if (current != null) {
        return current;
      }
      LoginAttemptConfigurationLoader override = loginAttemptConfigurationLoaderOverride;
      LoginAttemptConfigurationLoader loader = override != null
          ? override
          : new LoginAttemptConfigurationLoader();
      // SB68: an invalid key throws here, deliberately not caught - fail closed
      LoginAttemptLimits limits = loader.loadLimits();
      LoginAttemptPolicy created = new InMemoryLoginAttemptPolicy(
          limits, Clock.systemUTC(), contextAuditService());
      defaultedLoginAttemptPolicy = created;
      if (!loginAttemptPolicyRef.compareAndSet(null, created)) {
        defaultedLoginAttemptPolicy = null;
      } else {
        logDefaultLoginLimits(limits, loader.loginKeysSet());
        announceFallback(LoginAttemptPolicy.class, created);
      }
      return loginAttemptPolicyRef.get();
    }
  }

  /**
   * SB68: one INFO line per created default with the limits in force and the keys they came
   * from - names only, no values beyond the limits themselves, no user data.
   */
  private static void logDefaultLoginLimits(LoginAttemptLimits limits,
                                            Set<String> keysSet) {
    LoginAttemptConfiguration account = limits.perAccount();
    String address = limits.perAddress()
        .map(a -> a.failureThreshold() + " failures in " + a.window() + ", lockout "
            + a.initialLockout() + " up to " + a.maxLockout() + ", IPv6 per /"
            + a.ipv6PrefixLength())
        .orElse("off");
    int permits = limits.maxConcurrentCredentialChecks();
    String gate = permits == LoginAttemptLimits.UNBOUNDED_CREDENTIAL_CHECKS
        ? "unbounded"
        : permits + " permits, wait " + limits.gateWait()
            + ", retry after " + limits.gateRetryAfter();
    String source = keysSet.isEmpty()
        ? "no security.login.attempts.* key set, built-in defaults"
        : "keys " + String.join(", ", keysSet);
    HasLogger.staticLogger().info("bruteforce/default-policy: InMemoryLoginAttemptPolicy with "
            + "{} failures in {}, lockout {} up to {}; address limit: {}; credential-check gate: "
            + "{} ({})",
        account.failureThreshold(), account.window(), account.initialLockout(),
        account.maxLockout(), address, gate, source);
  }

  /**
   * Test seam (SB68): the loader the secure default of {@link #loginAttemptPolicy()} reads its
   * limits from. Takes effect for a default created after the call; {@link #resetAll()} returns
   * to the system properties and the environment.
   *
   * @param loader the loader, typically one with {@code Map::get} sources; non-null
   */
  void useLoginAttemptConfigurationLoader(LoginAttemptConfigurationLoader loader) {
    loginAttemptConfigurationLoaderOverride = Objects.requireNonNull(loader, "loader");
  }

  /** An audit sink that resolves this context's service on every event. */
  private JCustosAuditService contextAuditService() {
    return new JCustosAuditService() {
      @Override
      public void publish(eu.jsentinel.jcustos.audit.AuditEvent event) {
        securityAuditService().publish(event);
      }

      @Override
      public java.util.List<eu.jsentinel.jcustos.audit.AuditEvent> query(
          eu.jsentinel.jcustos.audit.AuditQuery query) {
        return securityAuditService().query(query);
      }
    };
  }

  /**
   * JS-SEC-124 (CWE-1188): switching the throttle off is allowed, but never silent. Detected by
   * type, not identity, so a fresh {@code new NoopLoginAttemptPolicy()} counts as well.
   */
  private static void announceDisabledLoginThrottling(LoginAttemptPolicy policy) {
    if (policy instanceof NoopLoginAttemptPolicy
        && NOOP_LOGIN_ATTEMPT_WARNED.compareAndSet(false, true)) {
      NOOP_LOGIN_ATTEMPT_WARNINGS.incrementAndGet();
      HasLogger.staticLogger().warn("bruteforce/noop-policy: NoopLoginAttemptPolicy is registered; "
          + "failed logins are neither counted nor throttled. Remove the registration to get the "
          + "default InMemoryLoginAttemptPolicy, or register a throttling LoginAttemptPolicy.");
    }
  }

  /**
   * Diagnostics hook: how often the {@code bruteforce/noop-policy} warning was written.
   *
   * @return the number of warnings since start-up or the last re-arm
   */
  static int noopLoginAttemptPolicyWarnings() {
    return NOOP_LOGIN_ATTEMPT_WARNINGS.get();
  }

  /** Test hook: re-arms the one-time {@code bruteforce/noop-policy} warning. */
  static void resetNoopLoginAttemptPolicyWarning() {
    NOOP_LOGIN_ATTEMPT_WARNED.set(false);
    NOOP_LOGIN_ATTEMPT_WARNINGS.set(0);
  }

  /**
   * Returns the registered {@link LoginAttemptPolicy}, or empty if none
   * is configured. The secure default of {@link #loginAttemptPolicy()} and an
   * explicitly registered {@link NoopLoginAttemptPolicy} both count as
   * "not configured" (JS-SEC-124: detected by type, not identity).
   *
   * @return the SPI-registered policy, or empty
   */
  public Optional<LoginAttemptPolicy> findLoginAttemptPolicy() {
    LoginAttemptPolicy cached = loginAttemptPolicyRef.get();
    if (cached != null && cached != defaultedLoginAttemptPolicy) {
      return cached instanceof NoopLoginAttemptPolicy ? Optional.empty() : Optional.of(cached);
    }

    // SL022: the default does not end the search - see loginAttemptPolicy()
    Optional<LoginAttemptPolicy> loaded = lookup(LoginAttemptPolicy.class);
    loaded.ifPresent(policy -> {
      if (cached == null) {
        loginAttemptPolicyRef.compareAndSet(null, policy);
      } else {
        replaceDefault(LoginAttemptPolicy.class, loginAttemptPolicyRef, cached, policy);
      }
    });
    return loaded.filter(policy -> !(policy instanceof NoopLoginAttemptPolicy));
  }

  /**
   * Whether login throttling has been switched off by registering a
   * {@link NoopLoginAttemptPolicy} - through {@code META-INF/services} or
   * {@link #setLoginAttemptPolicy(LoginAttemptPolicy)}. Unlike
   * {@link #loginAttemptPolicy()} this neither creates the default nor logs.
   *
   * <p>SL173 (since 00.87.00, CWE-392): while no policy is held, the registrations are judged
   * by their type ({@link ServiceLoader.Provider#type()}) and none is instantiated, so the
   * diagnostics run of {@code JCustosDiagnostics.inspect()} can ask without triggering the
   * constructor of a registered policy. Until 00.87.00 the lookup instantiated the registration.
   * One form of registration cannot be judged by its type: a provider in a named module that
   * declares a public static {@code provider()} factory, whose {@code Provider#type()} is the
   * class declaring the factory, not the policy it returns. Such a registration is still
   * instantiated, as before 00.87.00, so a factory that returns a {@link NoopLoginAttemptPolicy}
   * is reported.
   *
   * @return {@code true} when the effective policy is the no-op
   * @throws IllegalStateException when no policy is held and more than one implementation is
   *                               registered, as before
   * @since 00.84.00
   */
  public boolean isLoginThrottlingDisabled() {
    LoginAttemptPolicy cached = loginAttemptPolicyRef.get();
    if (cached != null) {
      return cached instanceof NoopLoginAttemptPolicy;
    }
    List<ServiceLoader.Provider<LoginAttemptPolicy>> registered =
        serviceProviders(LoginAttemptPolicy.class);
    if (registered.size() > 1) {
      throw multipleServiceTypes(LoginAttemptPolicy.class,
          registered.stream().map(ServiceLoader.Provider::type).toList());
    }
    if (registered.isEmpty()) {
      return false;
    }
    ServiceLoader.Provider<LoginAttemptPolicy> only = registered.getFirst();
    if (isProviderFactory(only.type())) {
      // SL173: the type declares provider(), it is not the policy; only the instance can tell
      return only.get() instanceof NoopLoginAttemptPolicy;
    }
    return NoopLoginAttemptPolicy.class.isAssignableFrom(only.type());
  }

  /**
   * SL173: whether {@link ServiceLoader} obtains the provider from a public static
   * {@code provider()} method of {@code type} rather than from its constructor - which it does
   * only for a type in a named module. Its {@link ServiceLoader.Provider#type()} is then the
   * class declaring the factory, and says nothing about the instance the factory returns.
   *
   * @param type the type a {@link ServiceLoader.Provider} reports
   * @return {@code true} when the registration has to be instantiated to be judged
   */
  static boolean isProviderFactory(Class<?> type) {
    if (!type.getModule().isNamed()) {
      return false;
    }
    try {
      int modifiers = type.getDeclaredMethod(PROVIDER_FACTORY_METHOD).getModifiers();
      return Modifier.isPublic(modifiers) && Modifier.isStatic(modifiers);
    } catch (NoSuchMethodException noFactory) {
      return false;
    }
  }

  /**
   * Replaces the cached {@link LoginAttemptPolicy}. Intended for tests
   * and for applications that prefer programmatic wiring over SPI.
   * Passing a {@link NoopLoginAttemptPolicy} switches throttling off and is
   * announced once as {@code bruteforce/noop-policy} (JS-SEC-124).
   *
   * @param policy the policy, or {@code null} to clear
   */
  public void setLoginAttemptPolicy(LoginAttemptPolicy policy) {
    loginAttemptPolicyRef.set(policy);
    forgetEmptyLookups(LoginAttemptPolicy.class);
    announceDisabledLoginThrottling(policy);
  }


  // ── ClientAddressResolver ──────────────────────────────────────

  /**
   * Returns the registered {@link ClientAddressResolver}, or the default
   * ({@link DefaultClientAddressResolver}: the connection peer, no header
   * consulted) if no SPI implementation is configured (JS-SEC-061, CWE-348).
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-client-address-resolver} (ER32).
   *
   * @return the resolver, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   * @since 00.84.00
   */
  public ClientAddressResolver clientAddressResolver() {
    ClientAddressResolver cached = clientAddressResolverRef.get();
    if (cached != null && !defaultedSlots.contains(ClientAddressResolver.class)) {
      return cached;
    }
    return registeredOrDefault(ClientAddressResolver.class, clientAddressResolverRef, cached,
        () -> DefaultClientAddressResolver.INSTANCE);
  }

  /**
   * Returns the registered {@link ClientAddressResolver}, or empty if none
   * is configured. Use {@link #clientAddressResolver()} for the default
   * fallback; diagnostics use this method to tell a default from a registration.
   *
   * @return the SPI-registered or explicitly set resolver, or empty
   * @since 00.84.00
   */
  public Optional<ClientAddressResolver> findClientAddressResolver() {
    ClientAddressResolver cached = clientAddressResolverRef.get();
    if (cached != null && !defaultedSlots.contains(ClientAddressResolver.class)) {
      return cached == DefaultClientAddressResolver.INSTANCE
          ? Optional.empty()
          : Optional.of(cached);
    }
    return registration(ClientAddressResolver.class, clientAddressResolverRef, cached);
  }

  /**
   * Replaces the cached {@link ClientAddressResolver}. Intended for the DX
   * bootstrap, tests and applications that prefer programmatic wiring over SPI.
   *
   * @param resolver the resolver, or {@code null} to clear
   * @since 00.84.00
   */
  public void setClientAddressResolver(ClientAddressResolver resolver) {
    setTracked(ClientAddressResolver.class, clientAddressResolverRef, resolver);
  }

  // ── CorrelationIdResolver ──────────────────────────────────────

  /**
   * Returns the registered {@link CorrelationIdResolver}, or the default if no
   * SPI implementation is configured (R5, JS-SEC-066, CWE-778): a
   * {@link TrustedPeerCorrelationIdResolver} that takes {@code X-Request-ID}
   * only from a peer this context's {@link #clientAddressResolver()} trusts —
   * looked up per request, so a client-address resolver registered later
   * applies — and generates a UUID otherwise.
   * <p>
   * RF22: more than one implementation registered through
   * {@code META-INF/services} is a misconfiguration this method reports with an
   * {@link IllegalStateException} naming them; it does not pick one.
   * {@code AuditCorrelation} then falls back to a UUID and warns once. A found
   * resolver and an ambiguity are kept until
   * {@link #setCorrelationIdResolver(CorrelationIdResolver)} or {@link #resetAll()}, so a
   * misconfigured application does not scan the class path on every request. Since 00.87.00
   * (SL022) the default does not end the search: a lookup that found nothing is repeated
   * once under each further thread-context class loader, and a resolver found then replaces
   * the default with a WARN line.
   *
   * @return the resolver, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered
   * @since 00.84.00
   */
  public CorrelationIdResolver correlationIdResolver() {
    CorrelationIdResolver cached = correlationIdResolverRef.get();
    CorrelationIdResolver defaulted = defaultedCorrelationIdResolverRef.get();
    if (cached != null && cached != defaulted) {
      return cached;
    }

    Optional<CorrelationIdResolver> registered = findCorrelationIdResolverRegistration();
    if (registered.isPresent()) {
      if (cached == null) {
        correlationIdResolverRef.compareAndSet(null, registered.get());
      } else {
        replaceDefault(CorrelationIdResolver.class, correlationIdResolverRef, cached,
            registered.get());
      }
    } else if (cached == null && correlationIdResolverRef.compareAndSet(null,
        defaultCorrelationIdResolver())) {
      announceFallback(CorrelationIdResolver.class, correlationIdResolverRef.get());
    }
    return correlationIdResolverRef.get();
  }

  /** The SPI registration; an ambiguous one is remembered and thrown again without a scan. */
  private Optional<CorrelationIdResolver> findCorrelationIdResolverRegistration() {
    String ambiguity = correlationIdResolverAmbiguityRef.get();
    if (ambiguity != null) {
      throw new IllegalStateException(ambiguity);
    }
    try {
      return lookup(CorrelationIdResolver.class);
    } catch (IllegalStateException ambiguous) {
      correlationIdResolverAmbiguityRef.compareAndSet(null, ambiguous.getMessage());
      throw ambiguous;
    }
  }

  /**
   * One default instance per context, recorded before it is cached, so
   * {@link #findCorrelationIdResolver()} recognises it even when two threads
   * resolve the default at the same time.
   */
  private CorrelationIdResolver defaultCorrelationIdResolver() {
    defaultedCorrelationIdResolverRef.compareAndSet(null, new TrustedPeerCorrelationIdResolver(
        this::clientAddressResolver, TrustedPeerCorrelationIdResolver.X_REQUEST_ID));
    return defaultedCorrelationIdResolverRef.get();
  }

  /**
   * Returns the registered {@link CorrelationIdResolver}, or empty if none is
   * configured. Use {@link #correlationIdResolver()} for the default fallback;
   * diagnostics use this method to tell a default from a registration.
   *
   * @return the SPI-registered or explicitly set resolver, or empty
   * @throws IllegalStateException when more than one implementation is registered
   *                               and none was set
   * @since 00.84.00
   */
  public Optional<CorrelationIdResolver> findCorrelationIdResolver() {
    CorrelationIdResolver cached = correlationIdResolverRef.get();
    if (cached != null && cached != defaultedCorrelationIdResolverRef.get()) {
      return Optional.of(cached);
    }

    Optional<CorrelationIdResolver> loaded = findCorrelationIdResolverRegistration();
    loaded.ifPresent(resolver -> {
      if (cached == null) {
        correlationIdResolverRef.compareAndSet(null, resolver);
      } else {
        replaceDefault(CorrelationIdResolver.class, correlationIdResolverRef, cached, resolver);
      }
    });
    return loaded;
  }

  /**
   * Replaces the cached {@link CorrelationIdResolver}. Intended for the DX
   * bootstrap, tests and applications that prefer programmatic wiring over SPI.
   * Forgets an ambiguous SPI registration found earlier.
   *
   * @param resolver the resolver, or {@code null} to clear
   * @since 00.84.00
   */
  public void setCorrelationIdResolver(CorrelationIdResolver resolver) {
    correlationIdResolverRef.set(resolver);
    correlationIdResolverAmbiguityRef.set(null);
    forgetEmptyLookups(CorrelationIdResolver.class);
  }

  // ── SessionPolicy ──────────────────────────────────────────────

  /**
   * Returns the registered {@link SessionPolicy}, or the secure default
   * ({@link TimeoutSessionPolicy#secureDefault(String)}, JS-SEC-065) if no SPI
   * implementation is configured. Like the audit and login-attempt accessors, a missing
   * policy is not an error — session policies are optional infrastructure.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-session-policy} (ER32).
   *
   * @param <U> subject type
   * @return the resolved policy, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  @SuppressWarnings("unchecked")
  public <U> SessionPolicy<U> sessionPolicy() {
    SessionPolicy<?> cached = sessionPolicyRef.get();
    if (cached != null && cached != defaultedSessionPolicy) {
      return (SessionPolicy<U>) cached;
    }

    // SL022: while the default is in force, a lookup under another context class loader may
    // still find the registration
    SessionPolicy<?> loaded = lookup(SessionPolicy.class)
        .map(p -> (SessionPolicy<?>) p)
        .orElse(null);
    if (loaded != null) {
      if (cached == null) {
        sessionPolicyRef.compareAndSet(null, loaded);
      } else {
        replaceDefault(SessionPolicy.class, sessionPolicyRef, cached, loaded);
      }
    } else if (cached == null && sessionPolicyRef.compareAndSet(null,
        secureDefaultSessionPolicy())) {
      announceFallback(SessionPolicy.class, sessionPolicyRef.get());
    }
    return (SessionPolicy<U>) sessionPolicyRef.get();
  }

  /**
   * JS-SEC-065 (CWE-1188): the resolver default is an enforcing
   * {@link TimeoutSessionPolicy} — 30 min idle, 12 h absolute lifetime, rotation
   * after login, login route from {@link #loginRouteName()} — not the inert
   * {@link NoopSessionPolicy} it was until 00.83.00. {@link #findSessionPolicy()}
   * still reports the default as "not configured", so bootstrap diagnostics can
   * tell a default from a registration; registering {@link NoopSessionPolicy}
   * explicitly remains the opt-out.
   */
  private SessionPolicy<?> secureDefaultSessionPolicy() {
    SessionPolicy<?> policy = TimeoutSessionPolicy.secureDefault("/" + loginRouteName());
    defaultedSessionPolicy = policy;
    return policy;
  }

  /**
   * Returns the registered {@link SessionPolicy}, or empty if none is
   * configured. Use {@link #sessionPolicy()} for the secure-default fallback.
   *
   * @param <U> subject type
   * @return the SPI-registered policy, or empty
   */
  @SuppressWarnings("unchecked")
  public <U> Optional<SessionPolicy<U>> findSessionPolicy() {
    SessionPolicy<?> cached = sessionPolicyRef.get();
    if (cached != null && cached != defaultedSessionPolicy) {
      return cached instanceof NoopSessionPolicy<?>
          ? Optional.empty()
          : Optional.of((SessionPolicy<U>) cached);
    }

    Optional<SessionPolicy> loaded = lookup(SessionPolicy.class);
    loaded.ifPresent(policy -> {
      if (cached == null) {
        sessionPolicyRef.compareAndSet(null, policy);
      } else {
        replaceDefault(SessionPolicy.class, sessionPolicyRef, cached, policy);
      }
    });
    return loaded.map(p -> (SessionPolicy<U>) p);
  }

  /**
   * Replaces the cached {@link SessionPolicy}. Intended for tests and for
   * applications that prefer programmatic wiring over SPI.
   *
   * @param policy the policy, or {@code null} to clear
   * @param <U>    subject type
   */
  public <U> void setSessionPolicy(SessionPolicy<U> policy) {
    sessionPolicyRef.set(policy);
    forgetEmptyLookups(SessionPolicy.class);
  }

  // ── PasswordHasher ─────────────────────────────────────────────

  /**
   * Returns the registered {@link PasswordHasher}, or a fresh
   * {@link Pbkdf2PasswordHasher} when none is configured. Like the
   * audit / login-attempt / session accessors, a missing hasher is not
   * an error — every application needs *some* hasher; falling back to
   * PBKDF2 with the {@code Pbkdf2Defaults.DEFAULT_ITERATIONS} iteration
   * count (600 000 since 00.84.00, JS-SEC-072) is the least-surprising
   * default.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-password-hasher} (ER32).
   *
   * @return the resolved hasher, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  public PasswordHasher passwordHashingService() {
    PasswordHasher cached = passwordHasherRef.get();
    if (cached != null && !defaultedSlots.contains(PasswordHasher.class)) {
      return cached;
    }
    return registeredOrDefault(PasswordHasher.class, passwordHasherRef, cached,
        Pbkdf2PasswordHasher::new);
  }

  /**
   * Returns the SPI-registered {@link PasswordHasher}, or empty when
   * the hasher is the default PBKDF2 fallback.
   *
   * @return the SPI-registered hasher, or empty
   */
  public Optional<PasswordHasher> findPasswordHashingService() {
    PasswordHasher cached = passwordHasherRef.get();
    if (cached != null && !defaultedSlots.contains(PasswordHasher.class)) {
      // a Pbkdf2PasswordHasher set explicitly still counts as "no SPI", as before
      return cached instanceof Pbkdf2PasswordHasher ? Optional.empty() : Optional.of(cached);
    }
    // SL022: the default does not end the search
    return registration(PasswordHasher.class, passwordHasherRef, cached);
  }

  /**
   * Replaces the cached {@link PasswordHasher}. Intended for tests and
   * for applications that prefer programmatic wiring over SPI.
   *
   * @param hasher the hasher, or {@code null} to clear
   */
  public void setPasswordHashingService(PasswordHasher hasher) {
    setTracked(PasswordHasher.class, passwordHasherRef, hasher);
  }

  // ── PasswordHashingService (credential pipeline) ───────────────

  /**
   * Returns the registered V00.71 {@link PasswordHashingService} — the
   * credential pipeline behind {@code .credentials(c -> c.hashing(...))},
   * {@code .modern()} and {@code .pbkdf2Defaults()} — or
   * {@link PasswordHashingServices#defaults()} when none is configured
   * (JS-SEC-073, CWE-684). Not to be confused with
   * {@link #passwordHashingService()}, which returns the legacy
   * {@link PasswordHasher}.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-credential-hashing-service} (ER32).
   *
   * @return the pipeline, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   * @since 00.84.00
   */
  public PasswordHashingService credentialHashingService() {
    PasswordHashingService cached = credentialHashingServiceRef.get();
    if (cached != null && cached != defaultedCredentialHashingService) {
      return cached;
    }
    // SL022: while the default is in force, a lookup under another context class loader may
    // still find the registration
    PasswordHashingService loaded = lookup(PasswordHashingService.class).orElse(null);
    if (loaded != null) {
      if (cached == null) {
        credentialHashingServiceRef.compareAndSet(null, loaded);
      } else {
        replaceDefault(PasswordHashingService.class, credentialHashingServiceRef, cached, loaded);
      }
    } else if (cached == null && credentialHashingServiceRef.compareAndSet(null,
        defaultCredentialHashingService())) {
      announceFallback(PasswordHashingService.class, credentialHashingServiceRef.get());
    }
    return credentialHashingServiceRef.get();
  }

  private PasswordHashingService defaultCredentialHashingService() {
    PasswordHashingService defaulted = defaultedCredentialHashingService;
    if (defaulted == null) {
      defaulted = PasswordHashingServices.defaults();
      defaultedCredentialHashingService = defaulted;
    }
    return defaulted;
  }

  /**
   * Returns the SPI-registered or explicitly set {@link PasswordHashingService},
   * or empty when only the default pipeline applies. Diagnostics use this to
   * tell a configured pipeline from the fallback.
   *
   * @return the configured pipeline, or empty
   * @since 00.84.00
   */
  public Optional<PasswordHashingService> findCredentialHashingService() {
    PasswordHashingService cached = credentialHashingServiceRef.get();
    if (cached != null && cached != defaultedCredentialHashingService) {
      return Optional.of(cached);
    }
    Optional<PasswordHashingService> loaded = lookup(PasswordHashingService.class);
    loaded.ifPresent(service -> {
      if (cached == null) {
        credentialHashingServiceRef.compareAndSet(null, service);
      } else {
        replaceDefault(PasswordHashingService.class, credentialHashingServiceRef, cached,
            service);
      }
    });
    return loaded;
  }

  /**
   * Replaces the cached {@link PasswordHashingService}. The DX bootstrap
   * wires {@code .credentials(...)} through this; tests and programmatic
   * wiring use it as well.
   *
   * @param service the pipeline, or {@code null} to clear
   * @since 00.84.00
   */
  public void setCredentialHashingService(PasswordHashingService service) {
    credentialHashingServiceRef.set(service);
  }

  // ── CredentialAuditPublisher ───────────────────────────────────

  /**
   * Returns the registered {@link CredentialAuditPublisher}, or empty when
   * none is registered (SB19). There is no SPI lookup and no fallback: an
   * application that finds none publishes no credential events, which is
   * what {@code .audit(a -> a.credentialEvents(false))} asks for.
   *
   * @return the registered publisher, or empty
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public Optional<CredentialAuditPublisher> findCredentialAuditPublisher() {
    return Optional.ofNullable(credentialAuditPublisherRef.get());
  }

  /**
   * Replaces the registered {@link CredentialAuditPublisher}. The DX
   * bootstrap registers one over the audit service in effect at
   * {@code install()}, whether {@code .audit(...)} built it or it was
   * registered through {@code META-INF/services} or the resolver (SB19).
   *
   * @param publisher the publisher, or {@code null} to clear
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public void setCredentialAuditPublisher(CredentialAuditPublisher publisher) {
    credentialAuditPublisherRef.set(publisher);
  }

  // ── LogoutService ──────────────────────────────────────────────

  /**
   * Returns the registered {@link LogoutService}, or
   * {@link NoopLogoutService#INSTANCE} when none is configured.
   * <p>
   * Like the audit / login-attempt / session accessors, a missing service
   * is not an error — logout is optional infrastructure.
   * Production applications register a real {@link LogoutService}
   * (e.g. {@link SubjectClearingLogoutService} or the Vaadin adapter's
   * {@code VaadinLogoutService}) during startup via
   * {@link #setLogoutService(LogoutService)} or through
   * {@code META-INF/services}.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-logout-service} (ER32).
   *
   * @return the resolved service, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  public LogoutService logoutService() {
    LogoutService cached = logoutServiceRef.get();
    if (cached != null) {
      return cached;
    }

    LogoutService loaded = findSingleService(
        LogoutService.class,
        services(LogoutService.class))
        .orElse(null);
    if (loaded == null) {
      // JS-SEC-124 (CWE-1188): a logout that does nothing must never be silent. Same shape as
      // JS-SEC-080 for the audit service: announced once per JVM, findLogoutService() keeps
      // reporting "nothing configured", and the Noop is deliberately NOT cached, so a service
      // that becomes visible later, or is set through the resolver, is picked up.
      if (NOOP_LOGOUT_WARNED.compareAndSet(false, true)) {
        NOOP_LOGOUT_WARNINGS.incrementAndGet();
        HasLogger.staticLogger().warn("logout/noop-fallback: no LogoutService is registered "
            + "(META-INF/services or JCustosServiceResolver.setLogoutService); logout requests "
            + "are discarded and sessions stay valid until one is configured.");
      }
      return NoopLogoutService.INSTANCE;
    }

    logoutServiceRef.compareAndSet(null, loaded);
    return logoutServiceRef.get();
  }

  /**
   * Diagnostics hook: how often the {@code logout/noop-fallback} warning was written.
   *
   * @return the number of warnings since start-up or the last re-arm
   */
  static int noopLogoutFallbackWarnings() {
    return NOOP_LOGOUT_WARNINGS.get();
  }

  /** Test hook: re-arms the one-time {@code logout/noop-fallback} warning. */
  static void resetNoopLogoutFallbackWarning() {
    NOOP_LOGOUT_WARNED.set(false);
    NOOP_LOGOUT_WARNINGS.set(0);
  }

  /**
   * Returns the SPI-registered {@link LogoutService}, or empty when
   * only the noop fallback is cached.
   *
   * @return the SPI-registered service, or empty
   */
  public Optional<LogoutService> findLogoutService() {
    LogoutService cached = logoutServiceRef.get();
    // JS-SEC-124: any Noop - the shared INSTANCE or a fresh one - means "no logout
    // configured"; detection by type, not identity.
    if (cached != null && !(cached instanceof NoopLogoutService)) {
      return Optional.of(cached);
    }
    if (cached instanceof NoopLogoutService) {
      return Optional.empty();
    }

    Optional<LogoutService> loaded = findSingleService(
        LogoutService.class,
        services(LogoutService.class));
    loaded.ifPresent(service -> logoutServiceRef.compareAndSet(null, service));
    return loaded.filter(service -> !(service instanceof NoopLogoutService));
  }

  /**
   * Replaces the cached {@link LogoutService}. Intended for tests and
   * for applications that prefer programmatic wiring over SPI.
   *
   * @param service the logout service, or {@code null} to clear
   */
  public void setLogoutService(LogoutService service) {
    logoutServiceRef.set(service);
  }

  // ── PolicyRegistry ─────────────────────────────────────────────

  /**
   * Returns the registered {@link PolicyRegistry}, or a fresh
   * {@link InMemoryPolicyRegistry} when none is configured. Like the
   * audit / login-attempt / session accessors, a missing registry is not
   * an error — the policy registry is optional infrastructure for
   * applications that use the {@code @RequiresPolicy} annotation. The
   * fallback registry is cached, so applications can register policies
   * into it at startup and they are visible on subsequent lookups.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-policy-registry} (ER32).
   *
   * @return the resolved registry, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  public PolicyRegistry policyRegistry() {
    PolicyRegistry cached = policyRegistryRef.get();
    if (cached != null && !defaultedSlots.contains(PolicyRegistry.class)) {
      return cached;
    }
    return registeredOrDefault(PolicyRegistry.class, policyRegistryRef, cached,
        InMemoryPolicyRegistry::new);
  }

  /**
   * Returns the SPI-registered {@link PolicyRegistry}, or empty when
   * only the default {@link InMemoryPolicyRegistry} fallback is in use.
   *
   * @return the SPI-registered registry, or empty
   */
  public Optional<PolicyRegistry> findPolicyRegistry() {
    PolicyRegistry cached = policyRegistryRef.get();
    if (cached != null && !defaultedSlots.contains(PolicyRegistry.class)) {
      // an InMemoryPolicyRegistry set explicitly still counts as "no SPI", as before
      return cached instanceof InMemoryPolicyRegistry ? Optional.empty() : Optional.of(cached);
    }
    // SL022: the default does not end the search
    return registration(PolicyRegistry.class, policyRegistryRef, cached);
  }

  /**
   * Replaces the cached {@link PolicyRegistry}. Intended for tests and
   * for applications that prefer programmatic wiring over SPI.
   *
   * @param registry the registry, or {@code null} to clear
   */
  public void setPolicyRegistry(PolicyRegistry registry) {
    setTracked(PolicyRegistry.class, policyRegistryRef, registry);
  }

  // ── ResourceResolverRegistry ──────────────────────────────────

  /**
   * Returns the registered {@link ResourceResolverRegistry}, or a
   * fresh {@link InMemoryResourceResolverRegistry} when none is
   * configured. Like the audit / policy accessors, a missing registry is
   * not an error — resource resolution is optional infrastructure for
   * applications that use {@code ResourcePredicates}. The fallback
   * registry is cached so resolvers registered at startup remain visible.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-resource-resolver-registry} (ER32).
   *
   * @return the resolved registry, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  public ResourceResolverRegistry resourceResolverRegistry() {
    ResourceResolverRegistry cached = resourceResolverRegistryRef.get();
    if (cached != null && !defaultedSlots.contains(ResourceResolverRegistry.class)) {
      return cached;
    }
    return registeredOrDefault(ResourceResolverRegistry.class, resourceResolverRegistryRef,
        cached, InMemoryResourceResolverRegistry::new);
  }

  /**
   * Returns the SPI-registered {@link ResourceResolverRegistry}, or
   * empty when only the default {@link InMemoryResourceResolverRegistry}
   * fallback is in use.
   *
   * @return the SPI-registered registry, or empty
   */
  public Optional<ResourceResolverRegistry> findResourceResolverRegistry() {
    ResourceResolverRegistry cached = resourceResolverRegistryRef.get();
    if (cached != null && !defaultedSlots.contains(ResourceResolverRegistry.class)) {
      return cached instanceof InMemoryResourceResolverRegistry
          ? Optional.empty()
          : Optional.of(cached);
    }
    // SL022: the default does not end the search
    return registration(ResourceResolverRegistry.class, resourceResolverRegistryRef, cached);
  }

  /**
   * Replaces the cached {@link ResourceResolverRegistry}. Intended
   * for tests and for applications that prefer programmatic wiring
   * over SPI.
   *
   * @param registry the registry, or {@code null} to clear
   */
  public void setResourceResolverRegistry(ResourceResolverRegistry registry) {
    setTracked(ResourceResolverRegistry.class, resourceResolverRegistryRef, registry);
  }

  // ── RoleHierarchy ─────────────────────────────────────────────

  /**
   * Returns the registered {@link RoleHierarchy}, or
   * {@link NoopRoleHierarchy#INSTANCE} when none is configured. Like
   * the audit / policy accessors, a missing hierarchy is not an error —
   * role inheritance is optional infrastructure.
   *
   * <p>It throws only while nothing is cached and more than one implementation is
   * registered through {@code META-INF/services}: it refuses to pick one, and the
   * {@link IllegalStateException} names them. The DX bootstrap refuses to start on such a
   * registration in every mode with {@code ambiguous-role-hierarchy} (ER32).
   *
   * @return the resolved hierarchy, never {@code null}
   * @throws IllegalStateException when more than one implementation is registered and none
   *                               was set
   */
  public RoleHierarchy roleHierarchy() {
    RoleHierarchy cached = roleHierarchyRef.get();
    if (cached != null && !defaultedSlots.contains(RoleHierarchy.class)) {
      return cached;
    }
    return registeredOrDefault(RoleHierarchy.class, roleHierarchyRef, cached,
        () -> NoopRoleHierarchy.INSTANCE);
  }

  /**
   * Returns the SPI-registered {@link RoleHierarchy}, or empty when
   * only the {@link NoopRoleHierarchy} fallback is in use.
   *
   * @return the SPI-registered hierarchy, or empty
   */
  public Optional<RoleHierarchy> findRoleHierarchy() {
    RoleHierarchy cached = roleHierarchyRef.get();
    if (cached != null && !defaultedSlots.contains(RoleHierarchy.class)) {
      return cached == NoopRoleHierarchy.INSTANCE ? Optional.empty() : Optional.of(cached);
    }
    // SL022: the default does not end the search
    return registration(RoleHierarchy.class, roleHierarchyRef, cached);
  }

  /**
   * Replaces the cached {@link RoleHierarchy}. Intended for tests and
   * for applications that prefer programmatic wiring over SPI.
   *
   * @param hierarchy the hierarchy, or {@code null} to clear
   */
  public void setRoleHierarchy(RoleHierarchy hierarchy) {
    setTracked(RoleHierarchy.class, roleHierarchyRef, hierarchy);
  }

  // ── JCustosVersionStore ──────────────────────────────────────

  /**
   * Returns the SPI-registered {@link JCustosVersionStore}, or
   * empty when no implementation is configured. Phase 4c
   * snapshot-capture in the Vaadin login flow only fires when this
   * resolver returns a value <em>and</em> a {@link SubjectIdResolver}
   * is configured.
   *
   * @return the registered store, or empty
   */
  public Optional<JCustosVersionStore> findJCustosVersionStore() {
    JCustosVersionStore cached = securityVersionStoreRef.get();
    if (cached != null) {
      return Optional.of(cached);
    }
    Optional<JCustosVersionStore> loaded = findSingleService(
        JCustosVersionStore.class,
        services(JCustosVersionStore.class));
    loaded.ifPresent(store -> securityVersionStoreRef.compareAndSet(null, store));
    return loaded;
  }

  /**
   * Replaces the cached {@link JCustosVersionStore}. Intended for
   * tests and for applications that prefer programmatic wiring
   * over SPI.
   *
   * @param store the store, or {@code null} to clear
   */
  public void setJCustosVersionStore(JCustosVersionStore store) {
    securityVersionStoreRef.set(store);
  }

  // ── SubjectIdResolver ─────────────────────────────────────────

  /**
   * Returns the SPI-registered {@link SubjectIdResolver}, or
   * empty when no implementation is configured.
   * <p>
   * RF17 (CWE-400): {@code CurrentSubject.subjectIdOf(...)} asks for the
   * resolver on every subject id, so the outcome of the SPI lookup is kept until
   * {@link #setSubjectIdResolver(SubjectIdResolver)} or {@link #resetAll()} -
   * the resolver, and an ambiguous registration (more than one implementation),
   * which is thrown again without another scan of the class path. Its absence is
   * kept per thread-context class loader since 00.87.00 (SL022): a lookup that found
   * nothing is repeated once under each further loader, so a first lookup on a thread
   * whose loader cannot see the registration no longer hides it for good.
   *
   * @param <U> application user type
   * @return the registered resolver, or empty
   * @throws IllegalStateException when more than one implementation is registered
   *                               and none was set
   */
  @SuppressWarnings("unchecked")
  public <U> Optional<SubjectIdResolver<U>> findSubjectIdResolver() {
    SubjectIdResolver<?> cached = subjectIdResolverRef.get();
    if (cached != null) {
      return Optional.of((SubjectIdResolver<U>) cached);
    }
    String ambiguity = subjectIdResolverAmbiguityRef.get();
    if (ambiguity != null) {
      throw new IllegalStateException(ambiguity);
    }
    Optional<SubjectIdResolver> loaded;
    try {
      // SL022: an empty result is remembered per context class loader, not for good
      loaded = lookup(SubjectIdResolver.class);
    } catch (IllegalStateException ambiguous) {
      subjectIdResolverAmbiguityRef.compareAndSet(null, ambiguous.getMessage());
      throw ambiguous;
    }
    loaded.ifPresent(resolver -> subjectIdResolverRef.compareAndSet(null, resolver));
    // a resolver set while the class path was scanned wins
    return Optional.ofNullable((SubjectIdResolver<U>) subjectIdResolverRef.get());
  }

  /**
   * Replaces the cached {@link SubjectIdResolver}. Intended for
   * tests and for applications that prefer programmatic wiring
   * over SPI. Forgets the outcome of an earlier SPI lookup, so
   * {@code null} makes the next lookup scan the class path again.
   *
   * @param resolver the resolver, or {@code null} to clear
   * @param <U>      application user type
   */
  public <U> void setSubjectIdResolver(SubjectIdResolver<U> resolver) {
    subjectIdResolverRef.set(resolver);
    subjectIdResolverAmbiguityRef.set(null);
    forgetEmptyLookups(SubjectIdResolver.class);
  }

  // ── Step-up route ─────────────────────────────────────────────

  /**
   * Returns the route name a Vaadin adapter reroutes to when a
   * {@link AuthorizationDecision.StepUpRequired} is mapped. Defaults
   * to {@link JCustosServiceResolver#DEFAULT_STEP_UP_ROUTE_NAME};
   * can be overridden via {@link #setStepUpRouteName(String)} at
   * application bootstrap.
   *
   * @return non-blank route name, never {@code null}
   */
  public String stepUpRouteName() {
    String configured = stepUpRouteNameRef.get();
    return configured == null
        ? JCustosServiceResolver.DEFAULT_STEP_UP_ROUTE_NAME : configured;
  }

  /**
   * Returns the explicitly configured step-up route name, or empty
   * when only the {@link JCustosServiceResolver#DEFAULT_STEP_UP_ROUTE_NAME}
   * fallback is in use. Symmetric to the other {@code findXxx()} accessors
   * so tests and bootstrap code can distinguish "default" from "configured".
   *
   * @return configured route name, or empty
   */
  public Optional<String> findStepUpRouteName() {
    return Optional.ofNullable(stepUpRouteNameRef.get());
  }

  /**
   * Overrides the step-up route name. Pass {@code null} to fall back
   * to {@link JCustosServiceResolver#DEFAULT_STEP_UP_ROUTE_NAME}.
   * Adapter-side routing reads the value on every navigation, so
   * reconfiguration takes effect immediately.
   *
   * @param routeName non-blank route name, or {@code null} to reset
   * @throws IllegalArgumentException if {@code routeName} is blank
   */
  public void setStepUpRouteName(String routeName) {
    if (routeName != null && routeName.isBlank()) {
      throw new IllegalArgumentException("stepUpRouteName must not be blank");
    }
    stepUpRouteNameRef.set(routeName);
  }

  // ── Login route ───────────────────────────────────────────────

  /**
   * Returns the route name a Vaadin adapter reroutes to when an
   * {@link AuthorizationDecision.Unauthenticated} is mapped. Defaults to
   * {@link JCustosServiceResolver#DEFAULT_LOGIN_ROUTE_NAME}; can be overridden
   * via {@link #setLoginRouteName(String)} at application bootstrap so apps that
   * name their login route differently are not silently broken (R025).
   *
   * @return non-blank route name, never {@code null}
   */
  public String loginRouteName() {
    String configured = loginRouteNameRef.get();
    return configured == null
        ? JCustosServiceResolver.DEFAULT_LOGIN_ROUTE_NAME : configured;
  }

  /**
   * Returns the explicitly configured login route name, or empty when only the
   * {@link JCustosServiceResolver#DEFAULT_LOGIN_ROUTE_NAME} fallback is in use.
   *
   * @return configured route name, or empty
   */
  public Optional<String> findLoginRouteName() {
    return Optional.ofNullable(loginRouteNameRef.get());
  }

  /**
   * Overrides the login route name. Pass {@code null} to fall back to
   * {@link JCustosServiceResolver#DEFAULT_LOGIN_ROUTE_NAME}.
   *
   * @param routeName non-blank route name, or {@code null} to reset
   * @throws IllegalArgumentException if {@code routeName} is blank
   */
  public void setLoginRouteName(String routeName) {
    if (routeName != null && routeName.isBlank()) {
      throw new IllegalArgumentException("loginRouteName must not be blank");
    }
    loginRouteNameRef.set(routeName);
  }

  // ── Deny-by-default (JS-SEC-024 / CWE-862) ─────────────────────

  /** @return {@code true} when un-annotated non-{@code @PublicRoute} targets fail closed. */
  public boolean isDenyByDefault() {
    return denyByDefaultRef.get();
  }

  /**
   * Enables/disables deny-by-default. Adapters read this on every navigation /
   * request, so reconfiguration is immediate.
   *
   * @param denyByDefault {@code true} to fail closed
   */
  public void setDenyByDefault(boolean denyByDefault) {
    denyByDefaultRef.set(denyByDefault);
  }

  // ── SubjectStore (ER36) ────────────────────────────────────────

  /**
   * Returns the {@link SubjectStore} of this context: the one installed through
   * {@link #setSubjectStore(SubjectStore)}, otherwise the single implementation
   * registered through {@link ServiceLoader}. The result is cached.
   * <p>
   * ER36 (CWE-1041): before 00.87.00 the store lived in a process-wide cache of
   * {@link SubjectStores}, so isolated contexts shared it.
   *
   * @return the resolved subject store
   * @throws IllegalStateException if no implementation, or more than one, is registered
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public SubjectStore subjectStore() {
    SubjectStore cached = subjectStoreRef.get();
    if (cached != null) {
      return cached;
    }

    SubjectStore loaded = requireSingleService(
        SubjectStore.class,
        services(SubjectStore.class));

    subjectStoreRef.compareAndSet(null, loaded);
    return subjectStoreRef.get();
  }

  /**
   * Returns the {@link SubjectStore} of this context, or empty if none is
   * installed and none is registered through {@link ServiceLoader}. A store
   * found through the {@link ServiceLoader} is cached.
   *
   * @return the subject store, or empty
   * @throws IllegalStateException if more than one implementation is registered
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<SubjectStore> findSubjectStore() {
    SubjectStore cached = subjectStoreRef.get();
    if (cached != null) {
      return Optional.of(cached);
    }

    Optional<SubjectStore> loaded = findSingleService(
        SubjectStore.class,
        services(SubjectStore.class));
    loaded.ifPresent(store -> subjectStoreRef.compareAndSet(null, store));
    return Optional.ofNullable(subjectStoreRef.get());
  }

  /**
   * Installs the {@link SubjectStore} of this context, overriding any
   * SPI-discovered or previously cached store. Pass {@code null} to clear the
   * slot so that the next lookup consults the {@link ServiceLoader} again.
   *
   * @param store the subject store, or {@code null} to reset
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void setSubjectStore(SubjectStore store) {
    subjectStoreRef.set(store);
  }

  /**
   * Returns the {@link SubjectStore} this context holds already - installed through
   * {@link #setSubjectStore(SubjectStore)} or cached by an earlier lookup - without consulting
   * the {@link ServiceLoader} and without caching anything (SL172). A bootstrap asks this first
   * to tell a store set before it ran from one it resolves itself.
   *
   * @return the store held by this context, or empty
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<SubjectStore> configuredSubjectStore() {
    return Optional.ofNullable(subjectStoreRef.get());
  }

  /**
   * Clears only the subject-store slot; backs {@link SubjectStores#reset()},
   * which must not wipe the other slots of the default context.
   */
  void resetSubjectStore() {
    subjectStoreRef.set(null);
  }

  // ── TokenCredentialStore / OutboundTokenStrategy ───────────────

  /**
   * V00.74 — resolve the {@link TokenCredentialStore}.
   *
   * <p>SPI-discovered + cached. Override via
   * {@link #setTokenCredentialStore(TokenCredentialStore)} or via the
   * {@code .propagation(p -> p.credentialStore(...))} bootstrap
   * sub-builder.
   *
   * @return the active store
   * @throws IllegalStateException if no SPI implementation is registered
   */
  @ExperimentalJCustosApi
  public TokenCredentialStore tokenCredentialStore() {
    TokenCredentialStore cached = tokenCredentialStoreRef.get();
    if (cached != null) return cached;
    TokenCredentialStore resolved = findSingleService(
        TokenCredentialStore.class, services(TokenCredentialStore.class))
        .orElseThrow(() -> missingService(TokenCredentialStore.class));
    tokenCredentialStoreRef.compareAndSet(null, resolved);
    return tokenCredentialStoreRef.get();
  }

  /**
   * V00.74 — optional lookup of the {@link TokenCredentialStore}.
   *
   * @return the resolved store, or empty if none registered
   */
  @ExperimentalJCustosApi
  public Optional<TokenCredentialStore> findTokenCredentialStore() {
    TokenCredentialStore cached = tokenCredentialStoreRef.get();
    if (cached != null) return Optional.of(cached);
    Optional<TokenCredentialStore> resolved = findSingleService(
        TokenCredentialStore.class, services(TokenCredentialStore.class));
    resolved.ifPresent(s -> tokenCredentialStoreRef.compareAndSet(null, s));
    return resolved;
  }

  /**
   * V00.74 — explicitly install a {@link TokenCredentialStore}.
   * Overrides any SPI-discovered or previously-cached value. Used by
   * the {@code .propagation(...)} bootstrap sub-builder.
   *
   * @param store the store, or {@code null} to reset
   */
  @ExperimentalJCustosApi
  public void setTokenCredentialStore(TokenCredentialStore store) {
    tokenCredentialStoreRef.set(store);
  }

  /**
   * V00.76 — optional lookup of the installed {@link
   * eu.jsentinel.jcustos.jwt.api.JwtValidator}. Not SPI-discovered; present
   * only after the {@code .jwt(...)} sub-builder installs one.
   *
   * @return the active validator, or empty
   */
  @ExperimentalJCustosApi
  public Optional<eu.jsentinel.jcustos.jwt.api.JwtValidator> findJwtValidator() {
    return Optional.ofNullable(jwtValidatorRef.get());
  }

  /**
   * V00.76 — install the {@link eu.jsentinel.jcustos.jwt.api.JwtValidator}.
   * Used by the {@code .jwt(...)} bootstrap sub-builder.
   *
   * @param validator the validator, or {@code null} to reset
   */
  @ExperimentalJCustosApi
  public void setJwtValidator(eu.jsentinel.jcustos.jwt.api.JwtValidator validator) {
    jwtValidatorRef.set(validator);
  }

  /**
   * V00.74 — register an {@link OutboundTokenStrategy} under a name.
   * Used by the {@code .propagation(p -> p.strategy(name, ...))} bootstrap
   * sub-builder.
   *
   * @param name     the lookup key
   * @param strategy the strategy
   */
  @ExperimentalJCustosApi
  public void registerOutboundTokenStrategy(String name, OutboundTokenStrategy strategy) {
    java.util.Objects.requireNonNull(name, "name");
    java.util.Objects.requireNonNull(strategy, "strategy");
    outboundStrategies.put(name, strategy);
  }

  /**
   * V00.74 — look up an {@link OutboundTokenStrategy} by name.
   * Returns {@link Optional#empty()} when the name is not registered;
   * STRICT-mode diagnostics raise on missing strategies elsewhere, not
   * here, so the advisor stays side-effect-free.
   *
   * @param name the lookup key
   * @return the strategy, or empty
   */
  @ExperimentalJCustosApi
  public Optional<OutboundTokenStrategy> findOutboundTokenStrategy(String name) {
    return Optional.ofNullable(outboundStrategies.get(name));
  }

  // ── Snapshot / restore (ER46) ──────────────────────────────────

  /**
   * ER46 (CWE-665): captures every slot of this context - the same slots {@link #resetAll()}
   * clears: cached SPI lookups, services installed through the setters, the remembered secure
   * defaults, the route names, the deny-by-default flag, the token credential store, the
   * {@link eu.jsentinel.jcustos.jwt.api.JwtValidator}, the registered
   * {@link OutboundTokenStrategy outbound token strategies} and, since ER36, the
   * {@link SubjectStore}.
   * <p>
   * A bootstrap takes a snapshot before it publishes anything and hands it to
   * {@link #restore(Snapshot)} when it refuses to start, so a failed {@code install()} leaves
   * the context as it found it instead of half configured. The JVM-wide warn-once flags of the
   * Noop fallbacks are not state of this context and are neither captured nor restored.
   * <p>
   * The snapshot holds references, not copies: a service whose own state changes after the
   * snapshot (a registry that receives further entries, for instance) is restored as the same
   * instance, with that state. Taking and restoring a snapshot is not atomic across slots; it is
   * meant for the bootstrap phase, before requests are served.
   *
   * @return a snapshot that only this context can restore; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Snapshot snapshot() {
    List<Runnable> restorers = new ArrayList<>();
    keep(restorers, authenticationServiceRef);
    keep(restorers, authorizationServiceRef);
    keep(restorers, auditServiceRef);
    keep(restorers, actionAuthServiceRef);
    keep(restorers, loginAttemptPolicyRef);
    LoginAttemptPolicy keptDefaultedLoginAttemptPolicy = defaultedLoginAttemptPolicy;
    restorers.add(() -> defaultedLoginAttemptPolicy = keptDefaultedLoginAttemptPolicy);
    LoginAttemptConfigurationLoader keptLoaderOverride = loginAttemptConfigurationLoaderOverride;
    restorers.add(() -> loginAttemptConfigurationLoaderOverride = keptLoaderOverride);
    keep(restorers, sessionPolicyRef);
    SessionPolicy<?> keptDefaultedSessionPolicy = defaultedSessionPolicy;
    restorers.add(() -> defaultedSessionPolicy = keptDefaultedSessionPolicy);
    keep(restorers, passwordHasherRef);
    keep(restorers, credentialHashingServiceRef);
    PasswordHashingService keptDefaultedCredentialHashingService = defaultedCredentialHashingService;
    restorers.add(() -> defaultedCredentialHashingService = keptDefaultedCredentialHashingService);
    keep(restorers, credentialAuditPublisherRef);
    keep(restorers, logoutServiceRef);
    keep(restorers, policyRegistryRef);
    keep(restorers, resourceResolverRegistryRef);
    keep(restorers, roleHierarchyRef);
    keep(restorers, securityVersionStoreRef);
    keep(restorers, subjectIdResolverRef);
    keep(restorers, subjectIdResolverAmbiguityRef);
    keep(restorers, clientAddressResolverRef);
    keep(restorers, correlationIdResolverRef);
    keep(restorers, defaultedCorrelationIdResolverRef);
    keep(restorers, correlationIdResolverAmbiguityRef);
    keep(restorers, stepUpRouteNameRef);
    keep(restorers, loginRouteNameRef);
    keep(restorers, denyByDefaultRef);
    keep(restorers, tokenCredentialStoreRef);
    Map<String, OutboundTokenStrategy> keptStrategies = Map.copyOf(outboundStrategies);
    restorers.add(() -> {
      outboundStrategies.clear();
      outboundStrategies.putAll(keptStrategies);
    });
    keep(restorers, jwtValidatorRef);
    keep(restorers, subjectStoreRef);
    keepEmptyLookups(restorers, emptyLookupHint);
    List<Class<?>> keptDefaultedSlots = List.copyOf(defaultedSlots);
    List<Class<?>> keptAnnouncedFallbacks = List.copyOf(announcedFallbacks);
    restorers.add(() -> {
      defaultedSlots.clear();
      defaultedSlots.addAll(keptDefaultedSlots);
      announcedFallbacks.clear();
      announcedFallbacks.addAll(keptAnnouncedFallbacks);
    });
    return new Snapshot(this, restorers);
  }

  /**
   * ER46 (CWE-665): puts every slot of this context back to the value it had when
   * {@code snapshot} was taken - see {@link #snapshot()}. A snapshot can be restored more than
   * once.
   *
   * @param snapshot a snapshot taken from this context; non-null
   * @throws IllegalArgumentException if {@code snapshot} was taken from another context
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void restore(Snapshot snapshot) {
    Objects.requireNonNull(snapshot, "snapshot");
    if (snapshot.owner != this) {
      throw new IllegalArgumentException(
          "The snapshot was taken from another JCustosContext and cannot be restored here.");
    }
    snapshot.restorers.forEach(Runnable::run);
  }

  /**
   * SL022: keeps {@link #emptyLookups} together with the hint that mirrors it, both read and put
   * back under the lock of the map, so the hint is valid again once its state is back. The values
   * of the map are immutable sets, so a shallow copy keeps the state exactly.
   */
  private <T> void keepEmptyLookups(List<Runnable> restorers, AtomicReference<T> hint) {
    Map<ClassLoader, Set<Class<?>>> kept;
    T keptHint;
    synchronized (emptyLookups) {
      kept = new java.util.HashMap<>(emptyLookups);
      keptHint = hint.get();
    }
    restorers.add(() -> {
      synchronized (emptyLookups) {
        emptyLookups.clear();
        emptyLookups.putAll(kept);
        hint.set(keptHint);
      }
    });
  }

  private static <T> void keep(List<Runnable> restorers, AtomicReference<T> slot) {
    T kept = slot.get();
    restorers.add(() -> slot.set(kept));
  }

  private static void keep(List<Runnable> restorers, AtomicBoolean slot) {
    boolean kept = slot.get();
    restorers.add(() -> slot.set(kept));
  }

  /**
   * The state of a {@link JCustosContext} at one point in time, taken by
   * {@link JCustosContext#snapshot()} and put back by {@link JCustosContext#restore(Snapshot)}.
   * Opaque: it exposes no slot.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final class Snapshot {

    private final JCustosContext owner;
    private final List<Runnable> restorers;

    private Snapshot(JCustosContext owner, List<Runnable> restorers) {
      this.owner = owner;
      this.restorers = List.copyOf(restorers);
    }
  }

  // ── Reset (for testing) ────────────────────────────────────────

  /**
   * Returns every slot of this context to the state of a freshly constructed
   * one: cached SPI lookups, services installed through the setters
   * (including the {@link eu.jsentinel.jcustos.jwt.api.JwtValidator}), the
   * remembered secure defaults, the route names, the deny-by-default flag,
   * the registered {@link OutboundTokenStrategy outbound token strategies}
   * and the {@link SubjectStore} of this context.
   * <p>
   * Since 00.87.00 (ER36) this method resets the context's own subject store;
   * on the default context that is the store {@link SubjectStores} hands out.
   * Other contexts are not touched. The JVM-wide warn-once flags of
   * the Noop fallbacks (JS-SEC-080, JS-SEC-124) are not state of this context
   * and deliberately survive a reset, so a reset does not repeat the
   * warnings.
   * <p>
   * ER29 (CWE-459): a slot added to this class must be cleared here as well - and, since
   * 00.87.00 (ER46), captured by {@link #snapshot()}; {@code JCustosResetAllGuardTest} fails the
   * build otherwise.
   */
  public void resetAll() {
    authenticationServiceRef.set(null);
    authorizationServiceRef.set(null);
    auditServiceRef.set(null);
    actionAuthServiceRef.set(null);
    loginAttemptPolicyRef.set(null);
    defaultedLoginAttemptPolicy = null;
    loginAttemptConfigurationLoaderOverride = null;
    sessionPolicyRef.set(null);
    defaultedSessionPolicy = null;
    passwordHasherRef.set(null);
    credentialHashingServiceRef.set(null);
    defaultedCredentialHashingService = null;
    credentialAuditPublisherRef.set(null);
    logoutServiceRef.set(null);
    policyRegistryRef.set(null);
    resourceResolverRegistryRef.set(null);
    roleHierarchyRef.set(null);
    securityVersionStoreRef.set(null);
    subjectIdResolverRef.set(null);
    subjectIdResolverAmbiguityRef.set(null);
    clientAddressResolverRef.set(null);
    correlationIdResolverRef.set(null);
    defaultedCorrelationIdResolverRef.set(null);
    correlationIdResolverAmbiguityRef.set(null);
    stepUpRouteNameRef.set(null);
    loginRouteNameRef.set(null);
    denyByDefaultRef.set(false);
    tokenCredentialStoreRef.set(null);
    outboundStrategies.clear();
    // ER29 (CWE-459): a validator installed by one bootstrap or test must not
    // keep validating tokens after the reset.
    jwtValidatorRef.set(null);
    // ER36 (CWE-1041): the subject store is a slot of the context since 00.87.00.
    subjectStoreRef.set(null);
    // SL022: the remembered empty lookups, the default marks and the announced fallbacks
    synchronized (emptyLookups) {
      emptyLookups.clear();
      emptyLookupHint.set(null);
    }
    defaultedSlots.clear();
    announcedFallbacks.clear();
  }

  // ── SPI lookup (SL022) ────────────────────────────────────────

  /**
   * SL022 (CWE-665): the registrations of {@code type} through {@code META-INF/services}. The
   * calling thread's context class loader is asked first, as {@code ServiceLoader.load(Class)}
   * does; when it finds nothing and is not the class loader of jCustos itself, that loader is
   * asked as well. A first lookup on a thread whose context class loader is the system or the
   * platform loader - a thread of the common fork-join pool, a timer or scheduler thread, some
   * container threads - therefore still finds what is registered next to jCustos, for instance
   * in the {@code WEB-INF/lib} of a web application.
   *
   * @param type the service type
   * @param <S>  the service type
   * @return the registrations found, possibly empty
   */
  static <S> List<S> services(Class<S> type) {
    ClassLoader context = Thread.currentThread().getContextClassLoader();
    List<S> found = load(type, context);
    ClassLoader own = JCustosContext.class.getClassLoader();
    if (!found.isEmpty() || context == own) {
      return found;
    }
    return load(type, own);
  }

  private static <S> List<S> load(Class<S> type, ClassLoader loader) {
    return StreamSupport.stream(ServiceLoader.load(type, loader).spliterator(), false).toList();
  }

  /**
   * SL173: the registrations {@link #services(Class)} would instantiate, looked up under the
   * same class loaders, without instantiating any of them.
   *
   * @param type the service type
   * @param <S>  the service type
   * @return the registered providers, possibly empty
   */
  static <S> List<ServiceLoader.Provider<S>> serviceProviders(Class<S> type) {
    ClassLoader context = Thread.currentThread().getContextClassLoader();
    List<ServiceLoader.Provider<S>> found = loadProviders(type, context);
    ClassLoader own = JCustosContext.class.getClassLoader();
    if (!found.isEmpty() || context == own) {
      return found;
    }
    return loadProviders(type, own);
  }

  private static <S> List<ServiceLoader.Provider<S>> loadProviders(Class<S> type,
                                                                   ClassLoader loader) {
    return ServiceLoader.load(type, loader).stream().toList();
  }

  /**
   * SL022: the single registration of {@code type} - see {@link #services(Class)} - or empty. An
   * empty result is remembered for the calling thread's context class loader, and the lookup is
   * not repeated under that loader until {@link #forgetEmptyLookups(Class)} or
   * {@link #resetAll()}; under another loader it is repeated. That bounds the class-path scans of
   * a slot whose default applies to one per context class loader.
   *
   * @throws IllegalStateException when more than one implementation is registered
   */
  private <S> Optional<S> lookup(Class<S> type) {
    ClassLoader context = Thread.currentThread().getContextClassLoader();
    EmptyLookupHint hint = emptyLookupHint.get();
    if (hint != null && hint.answers(context, type)) {
      // lock-free fast path while a default is in force (SL022)
      return Optional.empty();
    }
    synchronized (emptyLookups) {
      Set<Class<?>> inVain = emptyLookups.get(context);
      if (inVain != null && inVain.contains(type)) {
        emptyLookupHint.set(new EmptyLookupHint(context, inVain));
        return Optional.empty();
      }
    }
    Optional<S> found = findSingleService(type, services(type));
    if (found.isEmpty()) {
      synchronized (emptyLookups) {
        // immutable values, replaced on every change, so snapshot() can copy the map shallowly
        Set<Class<?>> known = emptyLookups.merge(context, Set.of(type),
            (recorded, added) -> recorded.contains(type)
                ? recorded
                : java.util.stream.Stream.concat(recorded.stream(), added.stream())
                    .collect(java.util.stream.Collectors.toUnmodifiableSet()));
        emptyLookupHint.set(new EmptyLookupHint(context, known));
      }
    }
    return found;
  }

  /** SL022: a setter of the slot {@code type} forgets the lookups that found nothing. */
  private void forgetEmptyLookups(Class<?> type) {
    synchronized (emptyLookups) {
      emptyLookups.replaceAll((loader, types) -> types.contains(type)
          ? types.stream().filter(known -> known != type)
              .collect(java.util.stream.Collectors.toUnmodifiableSet())
          : types);
      emptyLookupHint.set(null);
    }
  }

  /**
   * SL022: sets the slot {@code type} explicitly - the five slots tracked in
   * {@link #defaultedSlots}. The value is set and the default mark cleared under
   * {@link #defaultedSlotsLock}, the lock {@link #registration} holds while it replaces a
   * default, so a registration found concurrently never replaces an explicit choice - not even
   * when the value set is the same instance as the default ({@link NoopRoleHierarchy#INSTANCE},
   * {@link DefaultClientAddressResolver#INSTANCE}).
   */
  private <S> void setTracked(Class<S> type, AtomicReference<S> slot, S value) {
    synchronized (defaultedSlotsLock) {
      slot.set(value);
      defaultedSlots.remove(type);
    }
    forgetEmptyLookups(type);
  }

  /**
   * SL022: the empty lookups last recorded or confirmed for one context class loader, read
   * without a lock. It answers only for the loader it was taken under - held weakly, so the hint
   * keeps no loader reachable. Threads under different context class loaders take turns with the
   * hint and otherwise fall back to the synchronised {@link #emptyLookups}.
   */
  private static final class EmptyLookupHint {
    private final java.lang.ref.WeakReference<ClassLoader> loader;
    private final boolean nullLoader;
    private final Set<Class<?>> types;

    EmptyLookupHint(ClassLoader loader, Set<Class<?>> types) {
      this.loader = new java.lang.ref.WeakReference<>(loader);
      this.nullLoader = loader == null;
      this.types = types;
    }

    boolean answers(ClassLoader context, Class<?> type) {
      if (!types.contains(type)) {
        return false;
      }
      return context == null ? nullLoader : loader.get() == context;
    }
  }

  /**
   * SL022: the accessor of a slot tracked in {@link #defaultedSlots} once it is empty or holds
   * its default ({@code cached}): a registration found now is adopted - it replaces the default -
   * otherwise the default stays, or is installed when the slot is empty.
   */
  private <S> S registeredOrDefault(Class<S> type, AtomicReference<S> slot, S cached,
                                    java.util.function.Supplier<? extends S> fallback) {
    Optional<S> registered = registration(type, slot, cached);
    if (registered.isPresent()) {
      S current = slot.get();
      return current != null ? current : registered.get();
    }
    return cached != null ? cached : installDefault(type, slot, fallback.get());
  }

  /**
   * SL022: the {@code find...} side of a slot tracked in {@link #defaultedSlots} once it is
   * empty or holds its default ({@code cached}): the registration found now, adopted into the
   * slot, or empty.
   */
  private <S> Optional<S> registration(Class<S> type, AtomicReference<S> slot, S cached) {
    Optional<S> registered = lookup(type);
    registered.ifPresent(found -> {
      if (cached == null) {
        slot.compareAndSet(null, found);
        return;
      }
      synchronized (defaultedSlotsLock) {
        // a setter clears the mark: what it set is never replaced
        if (defaultedSlots.contains(type)) {
          replaceDefault(type, slot, cached, found);
        }
      }
    });
    return registered;
  }

  /**
   * SL022: puts {@code fallback} into {@code slot} as the default of the slot {@code type}, marked
   * in {@link #defaultedSlots}, unless the slot was filled meanwhile.
   *
   * @return what the slot holds afterwards
   */
  private <S> S installDefault(Class<?> type, AtomicReference<S> slot, S fallback) {
    synchronized (defaultedSlotsLock) {
      S current = slot.get();
      if (current != null) {
        return current;
      }
      defaultedSlots.add(type);
      if (slot.compareAndSet(null, fallback)) {
        announceFallback(type, fallback);
      } else {
        // a setter or a registration found on another thread won the race
        defaultedSlots.remove(type);
      }
      return slot.get();
    }
  }

  /**
   * SL022: replaces the default {@code defaulted} of the slot {@code type} by a registration a
   * later lookup found, and says so: state the default held - counters of an in-memory login
   * policy, policies registered into the in-memory registry - does not carry over. Nothing
   * happens when the slot no longer holds {@code defaulted}.
   */
  private <S> void replaceDefault(Class<?> type, AtomicReference<S> slot, S defaulted,
                                  S registered) {
    synchronized (defaultedSlotsLock) {
      if (!slot.compareAndSet(defaulted, registered)) {
        return;
      }
      defaultedSlots.remove(type);
    }
    Thread thread = Thread.currentThread();
    HasLogger.staticLogger().warn("spi/late-registration: {} {} replaces the default {} of this "
            + "context. An earlier lookup had found nothing, so the default was in use until now; "
            + "state it held does not carry over. Found on thread '{}' with context class loader "
            + "{}. Resolve the service while the application starts, or set it through the "
            + "bootstrap.", type.getSimpleName(), registered.getClass().getName(),
        defaulted.getClass().getName(), thread.getName(), thread.getContextClassLoader());
  }

  /**
   * SL022: announces once per slot that a default applies because nothing was found while the
   * calling thread's context class loader cannot see the class loader of jCustos. A registration
   * that only another loader sees is missed in that case, until a lookup runs under that loader.
   * A default chosen on a thread that does see jCustos is the ordinary case and not announced.
   */
  private void announceFallback(Class<?> type, Object fallback) {
    Thread thread = Thread.currentThread();
    ClassLoader context = thread.getContextClassLoader();
    if (seesJCustos(context) || !announcedFallbacks.add(type)) {
      return;
    }
    HasLogger.staticLogger().warn("spi/fallback-under-foreign-loader: no {} is registered; the "
            + "default {} applies. The lookup ran on thread '{}', whose context class loader {} "
            + "does not see the class loader of jCustos, so a registration visible only to the "
            + "application's loader was not found; it is picked up by a later lookup under that "
            + "loader. Resolve the service while the application starts, or set it through the "
            + "bootstrap.", type.getSimpleName(), fallback.getClass().getName(), thread.getName(),
        context);
  }

  /** Whether {@code context} is the class loader of jCustos or delegates to it. */
  private static boolean seesJCustos(ClassLoader context) {
    ClassLoader own = JCustosContext.class.getClassLoader();
    if (own == null) {
      return true;
    }
    for (ClassLoader loader = context; loader != null; loader = loader.getParent()) {
      if (loader == own) {
        return true;
      }
    }
    return false;
  }

  static <S> S requireSingleService(Class<S> serviceType, Iterable<? extends S> services) {
    return findSingleService(serviceType, services)
        .orElseThrow(() -> missingService(serviceType));
  }

  static <S> Optional<S> findSingleService(Class<S> serviceType, Iterable<? extends S> services) {
    var found = StreamSupport.stream(services.spliterator(), false)
        .toList();
    if (found.isEmpty()) {
      return Optional.empty();
    }
    if (found.size() > 1) {
      throw multipleServices(serviceType, found);
    }
    return Optional.of(found.getFirst());
  }

  private static IllegalStateException missingService(Class<?> serviceType) {
    return new IllegalStateException(
        "Unable to resolve " + serviceType.getSimpleName() + " — "
            + "no implementation found in META-INF/services/"
            + serviceType.getName()
            + ". Provide an implementation and register it "
            + "via the ServiceLoader mechanism.");
  }

  /** SL173: {@link #multipleServices} for registrations known by their type only. */
  private static IllegalStateException multipleServiceTypes(Class<?> serviceType,
                                                            List<? extends Class<?>> types) {
    return multipleImplementations(serviceType, types.stream()
        .map(Class::getName)
        .collect(Collectors.joining(", ")));
  }

  private static IllegalStateException multipleServices(Class<?> serviceType, Iterable<?> services) {
    return multipleImplementations(serviceType, StreamSupport.stream(services.spliterator(), false)
        .map(service -> service.getClass().getName())
        .collect(Collectors.joining(", ")));
  }

  private static IllegalStateException multipleImplementations(Class<?> serviceType,
                                                               String implementations) {
    return new IllegalStateException(
        "Unable to resolve " + serviceType.getSimpleName() + " — "
            + "multiple implementations found in META-INF/services/"
            + serviceType.getName()
            + ": " + implementations
            + ". Register exactly one implementation to avoid classpath-order dependent security behavior.");
  }
}
