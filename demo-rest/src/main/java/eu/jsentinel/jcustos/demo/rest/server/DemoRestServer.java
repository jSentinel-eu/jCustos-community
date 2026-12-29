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
package eu.jsentinel.jcustos.demo.rest.server;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetService;
import eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.InMemoryApiKeyStore;
import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.propagation.rest.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.dx.rest.bootstrap.RestSecurity;
import eu.jsentinel.jcustos.dx.rest.handlers.ClassScanningRestHandlerDiscovery;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitPolicy;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitStore;
import eu.jsentinel.jcustos.ratelimiting.RateLimitPolicy;

import java.time.Duration;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.BootstrapStartup;
import eu.jsentinel.jcustos.bootstrap.BootstrapStateService;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenGenerator;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.ConsoleBootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InitialAdminBootstrapService;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.domain.DemoDocumentStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoOwnedDocumentStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.impl.InMemoryResourceResolverRegistry;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.rest.RestJCustosVersionFilter;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/**
 * Demo REST server using only JDK APIs ({@link HttpServer}).
 * <p>
 * Demo-only — token handling, password storage, and user persistence are
 * intentionally simple. Production systems must use a real authentication
 * subsystem.
 * <p>
 * Bootstrap mode is controlled by system properties — see
 * {@link DemoBootstrapEnvironment}.
 * <p>
 * JS-SEC-137 (CWE-1188, CWE-798, CWE-319): the server listens on the loopback interface
 * only, and it creates no account with a fixed password unless the development switch
 * {@value DemoUserStore#INSECURE_SEED_ACCOUNTS_PROPERTY} is set (the overloads without a
 * {@code insecureSeedAccounts} argument read it; tests pass it explicitly). Without the
 * switch the first administrator comes from the bootstrap flow, and bootstrap mode
 * {@code DISABLED} - which has no other source of an administrator - refuses to start.
 * <p>
 * JS-SEC-131 (CWE-613): the bootstrap publishes an in-memory {@link SessionStore}; every
 * login is recorded there under its session reference, and a record set to
 * {@code REVOKED} ends the session on its next request.
 * <p>
 * SB33 (CWE-613, CWE-770): a session past the idle timeout or absolute lifetime of the
 * registered {@code SessionPolicy} is revoked on its first refused request - token and
 * session record - instead of being refreshed by it, and every login sweeps the tokens the
 * policy no longer rates {@code Active} (see {@link DemoSubjectResolver} and
 * {@link DemoTokenStore#revokeExpired}).
 * <p>
 * SB39 (CWE-613): only a request the REST filter accepted records session activity
 * ({@link DemoHttpRouter} calls {@link DemoSubjectResolver#recordActivity} from the handler);
 * a request refused with {@code 401} or {@code 403} does not extend the session.
 * <p>
 * SB08 (CWE-613, CWE-285): the refresh-token service checks the account on every issue and
 * rotation through a {@link CredentialStatusSignInGate} over the user store, and the
 * {@link CredentialLifecycleService} that moves account statuses revokes the subject's
 * refresh tokens and raises its security version when it disables, locks or marks an
 * account compromised ({@link RevokingCredentialChangeListener}). Copy both halves.
 * <p>
 * SB32 (CWE-613, CWE-269): withdrawing an account's rights ends both ways in - bearer tokens
 * and API keys. Deleting or demoting a user revokes the API keys held by the account and,
 * when it loses {@code admin:roles}, the keys it minted, together with its refresh tokens and
 * password-reset links; the subject resolver checks every key against its account and
 * reports the key's security-version snapshot to the version filter (see
 * {@link DemoSubjectResolver} and {@link DemoHandlers#deleteUser}). The account lifecycle
 * does the same for a status change: disabling, locking or marking an account compromised
 * revokes the keys it holds - the shipped {@link RevokingCredentialChangeListener} with
 * {@code apiKeys(...)} (SC007) - and the keys it issued, through the demo's own listener; the
 * {@link ApiKeyAuthenticationService} refuses a key of such an account through a
 * {@link CredentialStatusSignInGate} even before the revocation.
 * <p>
 * SB34 (CWE-645, CWE-307, CWE-778): the login rate limit and the abuse detection count per
 * client address. A tier in front of this server - {@code demo-vaadin-rest-client} - reaches
 * it from one address for all of its users, so unless the server trusts that tier's
 * {@code X-Forwarded-For} they share one counter, and 120 sign-ins in an hour (successful ones
 * included) lock all of them out for 30 minutes. Start the server with
 * {@code -D}{@value #TRUSTED_PROXIES_PROPERTY}{@code =<address of the tier>}: it then
 * registers {@link ClientAddressResolver#trustedProxies(java.util.Collection)} for exactly
 * those peers, unless a {@link ClientAddressResolver} is registered already. Without the
 * property no header is trusted (fail closed) and the start logs a warning. The server binds
 * to loopback only, so trusting {@code 127.0.0.1} lets every local process choose its
 * address; outside the demo, name the address of the tier, never a network.
 * <p>
 * SC114 (CWE-645): the throttle of {@code POST /api/bootstrap/admin} counts per resolved client
 * address ({@link DemoBootstrapHandlers}), so wrong bootstrap tokens from one client no longer
 * lock the creation of the first administrator for every other client. Without a trusted
 * proxy, all local clients share the address {@code 127.0.0.1} and therefore also the
 * bootstrap counter: a local process can then still lock the bootstrap. Where that separation
 * matters, put a proxy in front that sets the real client address and name it in
 * {@code -D}{@value #TRUSTED_PROXIES_PROPERTY}; the counters live in memory, so a restart
 * lifts such a lockout.
 * <p>
 * SB73, NB03 (CWE-306, CWE-640, CWE-770), since 00.85.00: the public routes are bounded.
 * {@code /api/auth/token/issue} requires a sign-in and issues for the signed-in subject only;
 * the password-reset request no longer returns the token - it goes to the notification sender,
 * a logging outbox here - unless the development switch
 * {@value #INSECURE_RESET_TOKEN_ECHO_PROPERTY} is set; the password-reset and refresh-token
 * routes count against a per-address limit of 60 requests a minute each ({@code 429} with
 * {@code Retry-After}); request bodies are capped at 64 KiB ({@code 413}); and a
 * housekeeping thread purges expired refresh tokens and reset links every five minutes until
 * {@link #stop()}.
 * <p>
 * SB74 (CWE-400, CWE-770), since 00.85.00: one slow client no longer stops the server.
 * <ul>
 *   <li>Every exchange runs on a virtual thread of its own ({@link HttpServer#setExecutor});
 *       until 00.84.30 the JDK default executor ran each handler on the server's single
 *       dispatcher thread, so one client holding back an announced body blocked every other
 *       request - login, bootstrap and revocation included.</li>
 *   <li>Every blocking step of a handler on its connection - reading the body, writing the
 *       answer, the drain of an unread body - has a total budget of
 *       {@link #REQUEST_DEADLINE} (10 seconds) and the connection is closed when it runs out,
 *       however steadily bytes trickle in ({@link DemoRequestDeadline}).</li>
 *   <li>{@link #main} also sets the JDK system property
 *       {@value #JDK_MAX_REQUEST_TIME_PROPERTY} to 10 (seconds) unless it is set already. It
 *       bounds the time from the first header byte until the body is read and so covers the
 *       request header, which the JDK reads before the handler runs. The property is read
 *       once per JVM, when the first {@link HttpServer} is created, and applies to every JDK
 *       HTTP server in that JVM; an embedding application decides it for itself.</li>
 *   <li>The body is read only for a served route, at most 64 KiB, and a declared
 *       {@code Content-Length} above that is answered with {@code 413} before the body is
 *       read ({@link DemoHttpRouter}); user names, display names and titles are limited to
 *       256 characters ({@link DemoHandlers}).</li>
 * </ul>
 * {@link #stop()} ends the handler threads and the deadline timer with the server.
 * <p>
 * SL074 (CWE-862, CWE-1188), since 00.87.00: the bootstrap runs in {@code STRICT} mode
 * ({@link #DEFAULT_BOOTSTRAP_MODE}; {@value #BOOTSTRAP_MODE_PROPERTY} chooses another) with
 * deny-by-default switched on, its own {@code AuthenticationService} and
 * {@code AuthorizationService}, and enumerates {@link #HANDLER_CLASSES}. A public handler
 * method that carries neither a restriction nor {@code @PublicRoute} is an ERROR finding and
 * refuses the start, and a request to it would be refused as well. Until 00.86.00 the demo
 * started in {@code DEVELOPMENT} mode without a handler list, so the check never ran - the
 * example that copied scaffolds follow is now the strict one. The routes anybody may call
 * and the routes the router authenticates without a permission carry {@code @PublicRoute}
 * (decision SL074-D1).
 * <p>
 * SL077 (CWE-346, CWE-350, CWE-352), since 00.87.00: <strong>the loopback binding does not
 * protect against requests a browser sends.</strong> A page the developer opens in a browser
 * on the same machine reaches {@code 127.0.0.1} as well: it can send simple cross-site
 * requests blind, and after DNS rebinding its own name resolves to {@code 127.0.0.1} and it
 * reads the answers. The router ({@link DemoHttpRouter}) therefore answers {@code 421} to a
 * {@code Host} other than {@code localhost}, {@code 127.0.0.1} or {@code [::1]} with the bound
 * port - further values, for a proxy in front of the demo, through
 * {@value #ALLOWED_HOSTS_PROPERTY} - runs the {@link RestOriginGuard} the bootstrap installs
 * ({@link RestOriginGuard#sameOrigin()}) for every route, the public ones included, and
 * answers {@code 415} to a body without {@code Content-Type: application/json}. Clients of the
 * demo send JSON with that content type and address the server as {@code localhost} or
 * {@code 127.0.0.1}. The development switch {@value DemoUserStore#INSECURE_SEED_ACCOUNTS_PROPERTY}
 * creates accounts whose passwords every page knows; the checks keep a foreign page from using
 * them, the loopback binding alone did not.
 * <p>
 * SL097 (CWE-521), since 00.87.00: one {@link PasswordPolicy} -
 * {@link MinimumLengthPasswordPolicy} with eight characters - serves the bootstrap of the first
 * administrator and {@code POST /api/admin/users}; until 00.86.00 the second applied none.
 */
public final class DemoRestServer {

  /**
   * System property with further {@code Host} values the server answers (SL077): {@value}.
   * Comma-separated, each compared case-insensitively with the whole header as the client
   * sends it, for example {@code demo.example:8443}. Without it the server answers only
   * {@code localhost}, {@code 127.0.0.1} and {@code [::1]} with its port.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ALLOWED_HOSTS_PROPERTY = "jcustos.demo.rest.allowed-hosts";

  /**
   * System property with the peers - IP literals or CIDR ranges, comma-separated - whose
   * {@code X-Forwarded-For} the server honours (SB34): {@value}. For the coupled demo on one
   * machine {@code 127.0.0.1,::1}.
   *
   * @since 00.84.30
   */
  public static final String TRUSTED_PROXIES_PROPERTY = "jcustos.demo.rest.trusted-proxies";

  /**
   * Insecure development switch (SB73, NB03): {@value}. Set to {@code true}, the
   * password-reset request answers with the plain token of an issued link and its expiry, as
   * it did until 00.84.30 - whoever knows a user name can then reset that account's password.
   * Off by default; the start logs a warning when it is on.
   *
   * @since 00.85.00
   */
  public static final String INSECURE_RESET_TOKEN_ECHO_PROPERTY =
      "jcustos.demo.insecure-reset-token-echo";

  /**
   * System property choosing the bootstrap mode (SL074): {@value}. Unset, the demo starts in
   * {@link #DEFAULT_BOOTSTRAP_MODE} ({@code STRICT}) and refuses to start on any ERROR finding.
   * A value names a {@link JCustosBootstrapMode} constant, case-insensitively; an unknown value
   * refuses the start. {@code DEVELOPMENT} is for a throw-away local instance only - the start
   * then logs a warning.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String BOOTSTRAP_MODE_PROPERTY = "jcustos.demo.rest.bootstrap-mode";

  /**
   * Bootstrap mode without {@value #BOOTSTRAP_MODE_PROPERTY} (SL074): {@code STRICT}. Until
   * 00.86.00 the demo was fixed to {@code DEVELOPMENT}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final JCustosBootstrapMode DEFAULT_BOOTSTRAP_MODE = JCustosBootstrapMode.STRICT;

  /**
   * The classes whose public methods serve the demo's requests, as the start-up check of
   * deny-by-default enumerates them (SL074, CWE-862).
   */
  static final List<Class<?>> HANDLER_CLASSES = List.of(DemoHandlers.class, DemoBootstrapHandlers.class);

  /**
   * Requests a minute that one client address may send to each public route group - the
   * password-reset request, the password-reset consumption and the refresh-token routes
   * (SB73): {@value}.
   */
  static final int PUBLIC_ENDPOINT_REQUESTS_PER_MINUTE = 60;

  /**
   * Budget of each blocking step a handler takes on its connection (SB74): 10 seconds. A body
   * that has not arrived within it, or an answer the client does not take within it, ends the
   * connection.
   */
  static final Duration REQUEST_DEADLINE = Duration.ofSeconds(10);

  /**
   * JDK system property bounding, in seconds, the time from the first byte of a request until
   * its body is read (SB74): {@value}. Read once per JVM; {@link #main} sets it when unset.
   */
  static final String JDK_MAX_REQUEST_TIME_PROPERTY = "sun.net.httpserver.maxReqTime";

  /** Interval of the purge of expired refresh tokens and reset links (SB73). */
  static final Duration PURGE_INTERVAL = Duration.ofMinutes(5);

  /** Demo subjects are keyed on their user name - the key the version store is bumped on. */
  private static final SubjectIdResolver<DemoUser> DEMO_SUBJECT_IDS =
      user -> SubjectId.of(user.username());

  private final HttpServer httpServer;
  private final int port;
  private final RestSubjectResolver subjectResolver;
  private final SessionStore sessionStore;
  private final CredentialLifecycleService accountLifecycle;
  private final ApiKeyStore apiKeyStore;
  private final JCustosVersionStore versionStore;
  private final TokenService tokenService;
  private final PasswordResetService passwordResetService;
  private final DemoNotificationOutbox notificationOutbox;
  private final JCustosRuntime runtime;
  private final ScheduledExecutorService housekeeping;
  private final ExecutorService requestThreads;
  private final ScheduledExecutorService deadlineTimer;
  private final DemoUserStore userStore;

  private DemoRestServer(HttpServer httpServer, ExecutorService requestThreads,
                         ScheduledExecutorService deadlineTimer, int port, DemoUserStore userStore,
                         RestSubjectResolver subjectResolver, SessionStore sessionStore,
                         CredentialLifecycleService accountLifecycle,
                         ApiKeyStore apiKeyStore, JCustosVersionStore versionStore,
                         TokenService tokenService, PasswordResetService passwordResetService,
                         DemoNotificationOutbox notificationOutbox, JCustosRuntime runtime) {
    this.httpServer = httpServer;
    this.requestThreads = requestThreads;
    this.deadlineTimer = deadlineTimer;
    this.port = port;
    this.userStore = userStore;
    this.subjectResolver = subjectResolver;
    this.sessionStore = sessionStore;
    this.accountLifecycle = accountLifecycle;
    this.apiKeyStore = apiKeyStore;
    this.versionStore = versionStore;
    this.tokenService = tokenService;
    this.passwordResetService = passwordResetService;
    this.notificationOutbox = notificationOutbox;
    this.runtime = runtime;
    // SB73 (CWE-770): expired records leave the stores on a timer, not only at their bound
    this.housekeeping = Executors.newSingleThreadScheduledExecutor(runnable -> {
      Thread thread = new Thread(runnable, "demo-rest-purge");
      thread.setDaemon(true);
      return thread;
    });
    long interval = PURGE_INTERVAL.toMillis();
    housekeeping.scheduleWithFixedDelay(this::purgeExpired, interval, interval,
        TimeUnit.MILLISECONDS);
  }

  /**
   * Removes the expired refresh tokens, password-reset links and - since SL073 - API keys
   * (SB73). Runs every
   * {@link #PURGE_INTERVAL}; a failure is logged and the next run tries again.
   *
   * @return the number of records removed
   */
  int purgeExpired() {
    int purged = 0;
    try {
      purged += tokenService.purgeExpired();
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("Purge of expired refresh tokens failed: {}",
          failure.getClass().getName());
    }
    try {
      purged += passwordResetService.purgeExpired();
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("Purge of expired password-reset links failed: {}",
          failure.getClass().getName());
    }
    // SL073: expired API keys leave the store and, by the expiry recorded with them, the
    // index behind the inventory as well; an entry whose key is still being minted stays
    try {
      Instant now = Instant.now(Clock.systemUTC());
      purged += apiKeyStore.purgeExpired(now);
      if (subjectResolver instanceof DemoSubjectResolver demo) {
        demo.apiKeyIndex().ifPresent(index -> index.purgeExpired(now));
      }
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("Purge of expired API keys failed: {}",
          failure.getClass().getName());
    }
    return purged;
  }

  /**
   * Publishes the API-key refusals the subject resolver still counts (SL011, CWE-779).
   *
   * @return the number of events published
   */
  int flushApiKeyRefusalAudit() {
    return subjectResolver instanceof DemoSubjectResolver demo ? demo.flushRefusalAudit() : 0;
  }

  /** @return {@code true} once the purge thread has been shut down by {@link #stop()} */
  boolean housekeepingStopped() {
    return housekeeping.isShutdown();
  }

  /**
   * @return {@code true} once the handler threads and the deadline timer have been shut down
   *         by {@link #stop()} (SB74)
   */
  boolean requestThreadsStopped() {
    return requestThreads.isShutdown() && deadlineTimer.isShutdown();
  }

  /**
   * @return whether {@value #INSECURE_RESET_TOKEN_ECHO_PROPERTY} is set to {@code true}
   * @since 00.85.00
   */
  public static boolean insecureResetTokenEchoRequested() {
    return Boolean.getBoolean(INSECURE_RESET_TOKEN_ECHO_PROPERTY);
  }

  public static DemoRestServer start(int port) throws IOException {
    return start(port, DemoBootstrapEnvironment.fromEnvironment());
  }

  public static DemoRestServer start(int port, BootstrapConfiguration bootstrapConfig) throws IOException {
    return start(port, bootstrapConfig, DemoUserStore.insecureSeedAccountsRequested());
  }

  /**
   * @param insecureSeedAccounts {@code true} creates the fixed-password demo accounts
   *                             (development and tests only, JS-SEC-137)
   */
  public static DemoRestServer start(int port,
                                     BootstrapConfiguration bootstrapConfig,
                                     boolean insecureSeedAccounts) throws IOException {
    return start(port, bootstrapConfig, new InMemoryLoginAttemptPolicy(),
        defaultBootstrapAttemptPolicy(), insecureSeedAccounts);
  }

  public static DemoRestServer start(int port,
                                     BootstrapConfiguration bootstrapConfig,
                                     LoginAttemptPolicy loginAttemptPolicy) throws IOException {
    return start(port, bootstrapConfig, loginAttemptPolicy, defaultBootstrapAttemptPolicy(),
        DemoUserStore.insecureSeedAccountsRequested());
  }

  public static DemoRestServer start(int port,
                                     BootstrapConfiguration bootstrapConfig,
                                     LoginAttemptPolicy loginAttemptPolicy,
                                     LoginAttemptPolicy bootstrapAttemptPolicy) throws IOException {
    return start(port, bootstrapConfig, loginAttemptPolicy, bootstrapAttemptPolicy,
        DemoUserStore.insecureSeedAccountsRequested());
  }

  /**
   * Full wiring.
   *
   * @param insecureSeedAccounts {@code true} creates the fixed-password demo accounts
   *                             {@code editor}, {@code viewer} and - in bootstrap mode
   *                             {@code DISABLED} - {@code admin} (development and tests
   *                             only, JS-SEC-137)
   * @throws IllegalStateException when bootstrap mode {@code DISABLED} is requested
   *                               without the seed accounts: nothing could create an
   *                               administrator
   */
  public static DemoRestServer start(int port,
                                     BootstrapConfiguration bootstrapConfig,
                                     LoginAttemptPolicy loginAttemptPolicy,
                                     LoginAttemptPolicy bootstrapAttemptPolicy,
                                     boolean insecureSeedAccounts) throws IOException {
    return start(port, bootstrapConfig, loginAttemptPolicy, bootstrapAttemptPolicy,
        insecureSeedAccounts, REQUEST_DEADLINE);
  }

  /**
   * Full wiring with the budget of each blocking step on a connection (SB74) - tests pass a
   * short one.
   *
   * @param requestDeadline budget of each blocking step a handler takes on its connection;
   *                        positive
   */
  static DemoRestServer start(int port,
                              BootstrapConfiguration bootstrapConfig,
                              LoginAttemptPolicy loginAttemptPolicy,
                              LoginAttemptPolicy bootstrapAttemptPolicy,
                              boolean insecureSeedAccounts,
                              Duration requestDeadline) throws IOException {
    return start(port, bootstrapConfig, loginAttemptPolicy, bootstrapAttemptPolicy,
        insecureSeedAccounts, requestDeadline, List.of());
  }

  /**
   * Full wiring with further handler classes for the start-up check of deny-by-default
   * (SL074) - tests pass a class with an unprotected handler.
   *
   * @param additionalHandlerClasses classes enumerated next to {@link #HANDLER_CLASSES}
   */
  static DemoRestServer start(int port,
                              BootstrapConfiguration bootstrapConfig,
                              LoginAttemptPolicy loginAttemptPolicy,
                              LoginAttemptPolicy bootstrapAttemptPolicy,
                              boolean insecureSeedAccounts,
                              Duration requestDeadline,
                              List<Class<?>> additionalHandlerClasses) throws IOException {
    return start(port, bootstrapConfig, loginAttemptPolicy, bootstrapAttemptPolicy,
        insecureSeedAccounts, requestDeadline, additionalHandlerClasses, List.of());
  }

  /**
   * Full wiring with further routes for the request-time check of deny-by-default (SL074) -
   * tests route a handler the start-up check did not enumerate and expect {@code 401} /
   * {@code 403} for it.
   *
   * @param additionalHandlerClasses classes enumerated next to {@link #HANDLER_CLASSES}
   * @param additionalRoutes         routes served after the demo's own, through the
   *                                 authorisation filter
   */
  static DemoRestServer start(int port,
                              BootstrapConfiguration bootstrapConfig,
                              LoginAttemptPolicy loginAttemptPolicy,
                              LoginAttemptPolicy bootstrapAttemptPolicy,
                              boolean insecureSeedAccounts,
                              Duration requestDeadline,
                              List<Class<?>> additionalHandlerClasses,
                              List<DemoHttpRouter.AdditionalRoute> additionalRoutes)
      throws IOException {
    // SL074: decided first - an unknown mode refuses the start before anything is wired
    JCustosBootstrapMode mode = bootstrapMode(System.getProperty(BOOTSTRAP_MODE_PROPERTY));
    boolean bootstrapMode = bootstrapConfig.mode() != BootstrapMode.DISABLED;
    if (!bootstrapMode && !insecureSeedAccounts) {
      // JS-SEC-137 (CWE-798): DISABLED used to create admin/admin silently.
      throw new IllegalStateException("Bootstrap mode DISABLED leaves the demo without an "
          + "administrator. Use bootstrap mode TRANSIENT_CONSOLE or PERSISTENT_FILE "
          + "(security.bootstrap.mode / SECURITY_BOOTSTRAP_MODE) to create the first "
          + "administrator, or - for a throw-away local instance only - set -D"
          + DemoUserStore.INSECURE_SEED_ACCOUNTS_PROPERTY + "=true.");
    }
    // SB34: decide whose X-Forwarded-For counts before anything resolves a client address.
    configureClientAddress(System.getProperty(TRUSTED_PROXIES_PROPERTY));
    DemoUserStore.InsecureSeed seed = !insecureSeedAccounts
        ? DemoUserStore.InsecureSeed.NONE
        : bootstrapMode
            ? DemoUserStore.InsecureSeed.DEMO_ACCOUNTS
            : DemoUserStore.InsecureSeed.DEMO_ACCOUNTS_AND_ADMINISTRATOR;
    PasswordHashingService hashingService =
        PasswordHashingServices.defaults();
    DemoUserStore users = new DemoUserStore(hashingService, seed);
    // JS-SEC-131: the store the REST filters consult on every request; the token store
    // records each login in it under the session reference.
    // SB33 (CWE-613, CWE-770): on every login the token store revokes the tokens the
    // registered session policy no longer rates Active - with their session records - so
    // neither grows with every login; the resolver revokes an expired token on its first
    // refused request.
    SessionStore sessionStore = new InMemorySessionStore();
    DemoTokenStore tokens = new DemoTokenStore(
        Clock.systemUTC(), sessionStore, JCustosServiceResolver::sessionPolicy);
    DemoDocumentStore documents = new DemoDocumentStore();
    DemoRolePermissionMapping mapping = new DemoRolePermissionMapping();
    // V00.70 Phase-7b API keys — the resolver checks X-Api-Key
    // ahead of the Bearer token (scopes win over session perms).
    ApiKeyStore apiKeyStore = new InMemoryApiKeyStore();
    Sha256TokenHasher apiKeyHasher = new Sha256TokenHasher();
    // SB08 (CWE-613, CWE-285): the status decisions of the account store, shared by the gates
    // of the API keys and of the refresh tokens.
    CredentialLifecycleService statusDecisions = new CredentialLifecycleService(
        users, JCustosServiceResolver.securityAuditService(), Clock.systemUTC());
    // SC007: the gate refuses a key whose account is not ACTIVE - without it, a key of a
    // disabled, locked or compromised account keeps authenticating.
    ApiKeyAuthenticationService apiKeyAuth = new ApiKeyAuthenticationService(
        apiKeyStore, apiKeyHasher,
        JCustosServiceResolver.securityAuditService())
        .withSignInGate(new CredentialStatusSignInGate(users, statusDecisions));
    // SB32 (CWE-613, CWE-269): the resolver checks every key against its account and
    // reports the key's version snapshot, so deleting or demoting the account ends the key.
    DemoApiKeyIndex apiKeyIndex = new DemoApiKeyIndex(apiKeyStore, apiKeyHasher);
    DemoSubjectResolver resolver = new DemoSubjectResolver(
        tokens, mapping, apiKeyAuth, apiKeyIndex, users);
    DemoOperationRegistry registry = new DemoOperationRegistry();
    JCustosVersionStore versionStore = new InMemoryJCustosVersionStore();
    // PasswordResetService requires a *deterministic* hasher so the
    // token-hash → record lookup actually matches. The SPI-resolved
    // PasswordHasher (PBKDF2 / Argon2id) is salted by design and would
    // produce a different hash every call — wrong tool for this job.
    // SB73, NB03 (CWE-640): the token goes to the account holder's channel - here a
    // logging outbox - never to the anonymous caller.
    DemoNotificationOutbox notificationOutbox = new DemoNotificationOutbox();
    // SB17 (CWE-799): the request endpoint is unauthenticated, so the service
    // asks a throttle (RESET_REQUEST per subject and per client address)
    // before it retires the link a subject already holds.
    // ER07-B: the links live on the single-use token core - issuing and redeeming are atomic,
    // and a displaced link stays stored as retired, so it is refused and audited as such.
    PasswordResetService passwordResetService = new PasswordResetService(
        new InMemorySingleUseTokenStore<>(),
        new Sha256TokenHasher(),
        JCustosServiceResolver.securityAuditService(),
        notificationOutbox,
        TenantId.DEFAULT,
        Clock.systemUTC())
        .withAbuseDetection(new InMemoryAbuseDetectionService(
            AbuseLimitsPolicy.defaults(), JCustosServiceResolver.securityAuditService()));
    // V00.70 Phase-7c per-IP login rate limiting — 200 attempts per minute.
    // Sits ahead of the per-username brute-force window so distributed
    // credential stuffing surfaces as 429 + Retry-After before the
    // per-username lockout even sees the request. The threshold is
    // deliberately high enough that the integration-test fixture (which
    // logs in as multiple demo users from the same loopback IP within a
    // minute) does not trip the limit; tests that need to exercise the
    // 429 path construct a dedicated InMemoryRateLimitPolicy with a
    // smaller limit (see DemoLoginRateLimitTest).
    RateLimitPolicy loginRateLimit = new InMemoryRateLimitPolicy(
        new InMemoryRateLimitStore(),
        JCustosServiceResolver.securityAuditService(),
        200,
        Duration.ofMinutes(1));
    // SB73 (CWE-770): the password-reset and refresh-token routes are public too; one
    // policy, a key per route group and client address, refused with 429 + Retry-After.
    RateLimitPolicy publicEndpointRateLimit = new InMemoryRateLimitPolicy(
        new InMemoryRateLimitStore(),
        JCustosServiceResolver.securityAuditService(),
        PUBLIC_ENDPOINT_REQUESTS_PER_MINUTE,
        Duration.ofMinutes(1));
    // V00.70 Phase-7b — rotating refresh tokens. Uses the same
    // Sha256TokenHasher as API keys (deterministic lookup) and a
    // dedicated InMemoryRefreshTokenStore. SB05 (CWE-770): every refresh keeps the
    // consumed token as replay anchor, so the store is bounded (100 000 records by
    // default) and sheds expired records itself; size it for the expected clients.
    // SB08 (CWE-613, CWE-285): the gate refuses issue and rotation for an account that
    // is not ACTIVE - without it, a disabled account renews its tokens without end.
    TokenService tokenService = new TokenService(
        new InMemoryRefreshTokenStore(),
        apiKeyHasher,
        JCustosServiceResolver.securityAuditService())
        .withSignInGate(new CredentialStatusSignInGate(users, statusDecisions));
    // ... and a status change that shuts the account revokes what it holds at once: the
    // shipped listener revokes its refresh tokens and the API keys it holds (SC007); SB32: the
    // keys it issued for other subjects go with it through the demo's own listener. SC047: the
    // session records are marked REVOKED as well, so the session-store check of the filters
    // refuses them even where no version filter sits in the chain.
    CredentialChangeListener revokingListener = RevokingCredentialChangeListener.builder()
        .versionStore(versionStore)
        .sessions(new StoreBackedSubjectSessionRegistry(sessionStore))
        .refreshTokens(tokenService)
        .apiKeys(apiKeyStore)
        .build();
    CredentialChangeListener apiKeyListener = apiKeyIndex.revokingOnAccountShutdown();
    // independent halves, like the steps of the shipped listener: a failure of the first must
    // not keep the keys alive. composite(...) calls both and passes on the method it was called
    // with, so a change reported with its tenant keeps it (SC002).
    CredentialLifecycleService accountLifecycle = statusDecisions.withCredentialChangeListener(
        CredentialChangeListener.composite(revokingListener, apiKeyListener));
    DemoHandlers handlers = new DemoHandlers(
        users, tokens, documents, registry, resolver, loginAttemptPolicy,
        versionStore, passwordResetService, loginRateLimit,
        apiKeyStore, apiKeyHasher, tokenService, publicEndpointRateLimit);
    if (insecureResetTokenEchoRequested()) {
      handlers.enableInsecureResetTokenEcho();
      HasLogger.staticLogger().warn("INSECURE development switch -D{} is on: the password-reset "
          + "request returns the reset token to any caller who names a user. Never use it "
          + "outside a throw-away local instance.", INSECURE_RESET_TOKEN_ECHO_PROPERTY);
    }

    // V00.70 Policy-DSL example — register the document.owner-or-admin
    // policy and the matching ResourceResolver, then inject the
    // owned-documents store into the handlers so the inspect handler
    // can serve the JSON body after the policy has cleared.
    DemoOwnedDocumentStore ownedDocumentStore = new DemoOwnedDocumentStore();
    handlers.setOwnedDocumentStore(ownedDocumentStore);
    PolicyRegistry policyRegistry = new InMemoryPolicyRegistry();
    ResourceResolverRegistry resourceRegistry = new InMemoryResourceResolverRegistry();

    // V00.73 fluent bootstrap. Replaces the V00.71 JCustosServiceResolver
    // direct-set calls for PolicyRegistry / ResourceResolverRegistry /
    // JCustosVersionStore and surfaces the V00.71 password-hashing pipeline.
    //
    // .audit(...) is intentionally NOT used here: ApiKeyAuthenticationService,
    // TokenService and the demo's PasswordResetService capture
    // JCustosServiceResolver.securityAuditService() at construction time
    // (lines above), so replacing the audit service at install() would
    // leave those references pointing at the previous instance. Demos
    // that have full control over construction order — like demo-vaadin
    // and demo-standalone — can use .audit(...) freely. The credential audit events
    // still flow: install() registers a CredentialAuditPublisher over the
    // META-INF/services audit service, which DemoUserStore uses (SB19).
    // Logout fans out to the token store: a session named by its reference is revoked
    // there. Registered through the bootstrap so install() knows a LogoutService exists
    // (logout/missing-service, JS-SEC-124).
    SubjectClearingLogoutService<DemoUser> logoutService = new SubjectClearingLogoutService<>(
        NoopSubjectStore.INSTANCE, DemoUser.class, tokens, null);
    logoutService.addListener((subjectId, sessionId, scope) -> {
      if (sessionId != null) {
        tokens.revokeSession(sessionId);
      }
    });

    // SL074 (CWE-1188, CWE-862): STRICT by default, so an ERROR finding refuses the start;
    // services of record for authentication and authorisation, deny-by-default and the
    // enumeration of every handler class - a handler without a restriction or @PublicRoute
    // is an ERROR at start-up and refused with 401/403 at request time.
    List<Class<?>> handlerClasses = new ArrayList<>(HANDLER_CLASSES);
    handlerClasses.addAll(additionalHandlerClasses);
    JCustosRuntime runtime =
        RestSecurity.bootstrap()
            .mode(mode)
            .denyByDefault(true)
            .discoverHandlers(new ClassScanningRestHandlerDiscovery(
                handlerClasses.toArray(Class<?>[]::new)))
            .authentication(new DemoAuthenticationService(users))
            .authorization(new DemoAuthorizationService(mapping))
            .subjectResolver(resolver)
            .credentials(c -> c.hashing(hashingService))
            .sessions(s -> s
                .securityVersion(versionStore)
                .subjectIdResolver(DEMO_SUBJECT_IDS)
                .storeBacked(sessionStore))
            .logout(logoutService)
            // SL077 (CWE-352): the router runs it first for every route, the filters again
            .originGuard(RestOriginGuard.sameOrigin())
            // SL074 (ER50): the REST adapter's store, named explicitly - a classpath that also
            // carries another adapter (the Vaadin REST client embeds this server in its tests)
            // would otherwise leave the store unset, an ERROR in STRICT
            .propagation(p -> p.credentialStore(new ThreadLocalTokenCredentialStore()))
            .policies(p -> p
                .registry(policyRegistry)
                .resourceRegistry(resourceRegistry)
                .register(DemoPolicies.documentOwnerOrAdmin())
                .resourceResolver(new DemoOwnedDocumentResolver(ownedDocumentStore)))
            .install();
    HasLogger.staticLogger().info("{}", runtime.log());

    JCustosVersionEnforcer versionEnforcer = new JCustosVersionEnforcer(
        versionStore, JCustosServiceResolver.securityAuditService());
    RestJCustosVersionFilter versionFilter = new RestJCustosVersionFilter(
        resolver, versionEnforcer);

    DemoAdministratorAccountStore adminStore = new DemoAdministratorAccountStore(users);
    BootstrapStateService stateService = new BootstrapStateService(adminStore, bootstrapConfig.mode());
    BootstrapTokenStore tokenStore = bootstrapTokenStore(bootstrapConfig);
    BootstrapTokenOutput tokenOutput = bootstrapTokenOutput(bootstrapConfig, port);
    // SL097 (CWE-521): one policy for the first administrator and every further account
    PasswordPolicy passwordPolicy = new MinimumLengthPasswordPolicy(
        DemoHandlers.DEFAULT_MIN_PASSWORD_LENGTH);
    handlers.usePasswordPolicy(passwordPolicy);
    InitialAdminBootstrapService bootstrapService = new InitialAdminBootstrapService(
        stateService, tokenStore, adminStore, hashingService, passwordPolicy,
        // SL005: the lifetime comes from the same configuration as the start-up's
        bootstrapConfig, java.time.Clock.systemUTC());
    DemoBootstrapHandlers bootstrapHandlers = new DemoBootstrapHandlers(
        stateService, bootstrapService, bootstrapAttemptPolicy);

    BootstrapStartup.initializeIfRequired(
        stateService, tokenStore, new BootstrapTokenGenerator(), tokenOutput, bootstrapConfig);

    // SB74 (CWE-400, CWE-770): a virtual thread per exchange - the JDK default executor runs
    // every handler on the single dispatcher thread - and a budget for every blocking step
    // of a handler on its connection.
    ScheduledExecutorService deadlineTimer = deadlineTimer();
    DemoHttpRouter router = new DemoHttpRouter(
        handlers, bootstrapHandlers, resolver, versionFilter,
        DemoRequestDeadline.of(deadlineTimer, requestDeadline), additionalRoutes,
        allowedHosts(System.getProperty(ALLOWED_HOSTS_PROPERTY)));
    // JS-SEC-137 (CWE-319, CWE-1188): plain HTTP, so loopback only.
    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
    ExecutorService requestThreads = Executors.newThreadPerTaskExecutor(
        Thread.ofVirtual().name("demo-rest-request-", 0).factory());
    server.setExecutor(requestThreads);
    server.createContext(DemoEndpoints.API_PREFIX, router);
    server.start();
    return new DemoRestServer(server, requestThreads, deadlineTimer,
        server.getAddress().getPort(), users, resolver, sessionStore,
        accountLifecycle, apiKeyStore, versionStore, tokenService, passwordResetService,
        notificationOutbox, runtime);
  }

  /**
   * The bootstrap mode for a value of {@value #BOOTSTRAP_MODE_PROPERTY} (SL074).
   *
   * @param configured the property value; {@code null} or blank selects
   *                   {@link #DEFAULT_BOOTSTRAP_MODE}
   * @return the mode
   * @throws IllegalStateException when the value names no {@link JCustosBootstrapMode}
   */
  static JCustosBootstrapMode bootstrapMode(String configured) {
    if (configured == null || configured.isBlank()) {
      return DEFAULT_BOOTSTRAP_MODE;
    }
    JCustosBootstrapMode mode;
    try {
      mode = JCustosBootstrapMode.valueOf(configured.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException unknown) {
      throw new IllegalStateException("-D" + BOOTSTRAP_MODE_PROPERTY + " names no bootstrap "
          + "mode; use one of " + Arrays.toString(JCustosBootstrapMode.values()) + ".");
    }
    if (mode == JCustosBootstrapMode.DEVELOPMENT) {
      HasLogger.staticLogger().warn("Development switch -D{}=DEVELOPMENT is on: ERROR findings "
          + "of the bootstrap no longer refuse the start. Never use it outside a throw-away "
          + "local instance.", BOOTSTRAP_MODE_PROPERTY);
    }
    return mode;
  }

  /**
   * The further {@code Host} values of {@value #ALLOWED_HOSTS_PROPERTY} (SL077).
   *
   * @param configured the property value; {@code null} or blank for none
   * @return the values, trimmed; blank entries are dropped
   */
  static Set<String> allowedHosts(String configured) {
    if (configured == null || configured.isBlank()) {
      return Set.of();
    }
    Set<String> hosts = Arrays.stream(configured.split(","))
        .map(String::strip)
        .filter(host -> !host.isEmpty())
        .collect(Collectors.toUnmodifiableSet());
    if (!hosts.isEmpty()) {
      HasLogger.staticLogger().info("Answering Host {} besides the loopback names (-D{})",
          hosts, ALLOWED_HOSTS_PROPERTY);
    }
    return hosts;
  }

  /** SB74: one daemon thread that fires the step deadlines; a finished step's task is removed. */
  private static ScheduledExecutorService deadlineTimer() {
    ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, runnable -> {
      Thread thread = new Thread(runnable, "demo-rest-deadline");
      thread.setDaemon(true);
      return thread;
    });
    timer.setRemoveOnCancelPolicy(true);
    return timer;
  }

  /**
   * SB74: sets {@value #JDK_MAX_REQUEST_TIME_PROPERTY} to the seconds of
   * {@link #REQUEST_DEADLINE} unless a value is set already - an operator's choice stands.
   * {@link #main} calls it with the system properties before the first server is created.
   *
   * @param properties the properties to complete
   * @return {@code true} when the default was set
   */
  static boolean defaultJdkRequestTimeLimit(Properties properties) {
    if (properties.getProperty(JDK_MAX_REQUEST_TIME_PROPERTY) != null) {
      return false;
    }
    properties.setProperty(JDK_MAX_REQUEST_TIME_PROPERTY,
        Long.toString(REQUEST_DEADLINE.toSeconds()));
    return true;
  }

  /**
   * SB34: registers a {@link ClientAddressResolver} that trusts the peers listed in
   * {@code trustedProxies}, unless a resolver is registered already. Without peers nothing is
   * registered - the connection peer stays the client address - and a warning says that every
   * sign-in through an upstream tier then counts against that tier's address.
   *
   * @param trustedProxies comma-separated IP literals or CIDR ranges, or {@code null}
   * @throws IllegalStateException when an entry is neither an IP literal nor a CIDR range
   */
  static void configureClientAddress(String trustedProxies) {
    List<String> peers = trustedProxies == null
        ? List.of()
        : Arrays.stream(trustedProxies.split(","))
            .map(String::strip)
            .filter(peer -> !peer.isEmpty())
            .toList();
    if (clientAddressResolverRegistered()) {
      if (!peers.isEmpty()) {
        HasLogger.staticLogger().warn("-D{} is ignored: a ClientAddressResolver is registered "
            + "already and decides the client address", TRUSTED_PROXIES_PROPERTY);
      }
      return;
    }
    if (peers.isEmpty()) {
      HasLogger.staticLogger().warn("No trusted proxy (-D{}): every sign-in that reaches this "
          + "server through an upstream tier such as demo-vaadin-rest-client counts against "
          + "that tier's address. Its users share one login rate limit and one abuse counter, "
          + "which blocks after 120 attempts an hour - successful ones included - for 30 "
          + "minutes. Name the tier's address to count per browser.", TRUSTED_PROXIES_PROPERTY);
      return;
    }
    ClientAddressResolver resolver;
    try {
      resolver = ClientAddressResolver.trustedProxies(peers);
    } catch (IllegalArgumentException invalid) {
      throw new IllegalStateException("-D" + TRUSTED_PROXIES_PROPERTY
          + " must list IP literals or CIDR ranges, comma-separated: " + invalid.getMessage(),
          invalid);
    }
    JCustosServiceResolver.setClientAddressResolver(resolver);
    HasLogger.staticLogger().info("Trusting X-Forwarded-For from {} (-D{}); requests from "
        + "these peers are counted and audited under the address they forward",
        resolver, TRUSTED_PROXIES_PROPERTY);
  }

  private static boolean clientAddressResolverRegistered() {
    try {
      return JCustosServiceResolver.findClientAddressResolver().isPresent();
    } catch (IllegalStateException severalImplementations) {
      return true;
    }
  }

  /** The strict bootstrap throttle of the default wiring; package-private for tests (SB74). */
  static LoginAttemptPolicy defaultBootstrapAttemptPolicy() {
    return new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.strictBootstrap(),
        Clock.systemUTC(),
        null);
  }

  private static BootstrapTokenStore bootstrapTokenStore(BootstrapConfiguration cfg) {
    return cfg.mode() == BootstrapMode.PERSISTENT_FILE
        ? new FileBootstrapTokenStore(cfg.tokenFilePath())
        : new InMemoryBootstrapTokenStore();
  }

  private static BootstrapTokenOutput bootstrapTokenOutput(BootstrapConfiguration cfg, int port) {
    return switch (cfg.mode()) {
      case PERSISTENT_FILE -> new FileBootstrapTokenOutput();
      case TRANSIENT_CONSOLE -> new ConsoleBootstrapTokenOutput(
          "Open the Vaadin setup page or POST to /api/bootstrap/admin "
              + "(server on port " + port + ").");
      case DISABLED -> (token, configuration) -> {
        // no output
      };
    };
  }

  /**
   * @return the runtime the bootstrap installed, with its findings (SL074)
   */
  JCustosRuntime runtime() {
    return runtime;
  }

  public int port() {
    return port;
  }

  /** @return the address the server is bound to - the loopback interface (JS-SEC-137) */
  public InetSocketAddress address() {
    return httpServer.getAddress();
  }

  /**
   * @return the lifecycle service that moves account statuses; a transition to
   *     {@code DISABLED}, {@code LOCKED} or {@code COMPROMISED} revokes the account's
   *     refresh tokens (SB08), the API keys it holds and the keys it issued (SB32). Test
   *     seam - the demo has no endpoint for it.
   */
  public CredentialLifecycleService accountLifecycle() {
    return accountLifecycle;
  }

  /**
   * @return the store the API keys are kept in (SB32); test seam - the demo lists no keys
   *     over HTTP
   * @since 00.84.30
   */
  public ApiKeyStore apiKeyStore() {
    return apiKeyStore;
  }

  /**
   * @return the security-version store the version filter checks bearer tokens and API keys
   *     against (SB32); test seam
   * @since 00.84.30
   */
  public JCustosVersionStore securityVersionStore() {
    return versionStore;
  }

  /**
   * @return the account store; test seam - tests of the clients bring in accounts the
   *     creation rules of 00.87.00 would refuse, as an earlier store may hold them (SL112)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public DemoUserStore userStore() {
    return userStore;
  }

  /** @return the session store the REST filters consult (JS-SEC-131); test seam */
  public SessionStore sessionStore() {
    return sessionStore;
  }

  /** @return the outbox the reset tokens are delivered to (SB73, NB03); test seam */
  DemoNotificationOutbox notificationOutbox() {
    return notificationOutbox;
  }

  /** @return the refresh-token service (SB73); test seam */
  TokenService tokenService() {
    return tokenService;
  }

  /**
   * Stops the server, the purge thread (SB73), the handler threads and the deadline timer
   * (SB74).
   */
  public void stop() {
    // SL011: the API-key refusals still counted are published before the server goes
    flushApiKeyRefusalAudit();
    housekeeping.shutdownNow();
    httpServer.stop(0);
    requestThreads.shutdownNow();
    deadlineTimer.shutdownNow();
  }

  /**
   * No-op {@link SubjectStore} for the REST demo. REST handlers don't bind
   * the current subject to a thread-local; the token store is authoritative.
   */
  private enum NoopSubjectStore implements SubjectStore {
    INSTANCE;

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.empty();
    }

    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
    }

    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
    }
  }

  public static void main(String[] args) throws IOException {
    int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
    // SB74: bound the request header too - before the first HttpServer reads the property
    defaultJdkRequestTimeLimit(System.getProperties());
    // V00.73: the RestSecurity.bootstrap() chain that prints the
    // JCustosRuntime diagnostic banner now lives inside start(...) —
    // every demo entry point (main, tests) sees the same wiring.
    DemoRestServer server = start(port);
    System.out.println("Demo REST server running on http://"
        + server.address().getAddress().getHostAddress() + ":" + server.port()
        + " (loopback only; requests must name localhost or 127.0.0.1 in Host and send "
        + "JSON as application/json).");
    if (DemoUserStore.insecureSeedAccountsRequested()) {
      System.out.println("INSECURE development switch " + DemoUserStore.INSECURE_SEED_ACCOUNTS_PROPERTY
          + " is on: demo accounts editor, viewer (and admin when bootstrap is disabled) "
          + "have fixed, publicly known passwords.");
    } else {
      System.out.println("No demo accounts: create the first administrator through the "
          + "bootstrap flow (POST " + DemoEndpoints.BOOTSTRAP_ADMIN + ").");
    }
    if (insecureResetTokenEchoRequested()) {
      System.out.println("INSECURE development switch " + INSECURE_RESET_TOKEN_ECHO_PROPERTY
          + " is on: the password-reset request returns the reset token to any caller.");
    }
    System.out.println("Press Ctrl+C to stop.");
    Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
  }

  /** @return the server's RestSubjectResolver — for V00.72 bootstrap wiring */
  public RestSubjectResolver subjectResolver() {
    return this.subjectResolver;
  }
}