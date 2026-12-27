package eu.jsentinel.jcustos.demo.skill.rest.handlers;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitPolicy;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitStore;
import eu.jsentinel.jcustos.ratelimiting.RateLimitDecision;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.ratelimiting.RateLimitPolicy;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestThrottleResponses;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import com.sun.net.httpserver.HttpExchange;
import eu.jsentinel.jcustos.demo.skill.rest.Json;
import eu.jsentinel.jcustos.demo.skill.rest.Router;
import eu.jsentinel.jcustos.demo.skill.rest.security.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenLogoutService;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.VerifiedLogin;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Auth endpoints:
 * <ul>
 *   <li>{@code POST /api/auth/login} — body
 *       {@code {"username":"...","password":"..."}} returns
 *       {@code {"token":"..."}}. The only response that ever carries
 *       a token.</li>
 *   <li>{@code POST /api/auth/logout} — Bearer token revoked through the
 *       registered {@link LogoutService} (SL099).</li>
 *   <li>{@code GET  /api/whoami} — subject summary as JSON.</li>
 * </ul>
 *
 * <p>The login runs the complete protocol of the library's
 * {@link LoginAttemptPolicy} (JS-SEC-123/124): an allowed
 * {@code beforeAttempt} is followed by exactly one of
 * {@code confirmSuccess}, {@code recordFailure} or
 * {@code abandonAttempt}. In front of it a per-address rate limit
 * caps password spraying across many names; a failed login is audited
 * as {@code LoginFailed} (by the policy's {@code recordFailure}, and here
 * for a login refused after the check); a verification shed under load is
 * "try again later" (503), not a wrong password (JS-SEC-126), while a check
 * that fails in any other way is a failed attempt (401). The password
 * check runs inside the policy's credential-check gate (JS-SEC-063); an
 * attempt the gate defers is given back and answered like a lockout, with
 * 429 and the {@code Retry-After} of {@link RestThrottleResponses}.
 *
 * <p>A password change or a deletion of the account while its password is
 * being checked wins over the login (SB38-C, CWE-367): after the token is
 * issued, the login asks the directory whether the credential version it
 * checked against is still current. If not, it revokes the token and the
 * session record it has just created, audits {@code LoginFailed} with
 * {@link #CREDENTIALS_CHANGED_REASON} and answers 401. A change that comes
 * after that question ends the token through {@code TokenStore.revokeAllOf}
 * in {@code UsersHandler}.
 *
 * <p>The {@link TokenStore} is bounded (SL110, since 00.87.00): an account
 * holds at most {@link TokenStore#MAX_SESSIONS_PER_USER} sessions, and the
 * login that would exceed it ends the account's oldest one. A login while the
 * store holds {@link TokenStore#MAX_SESSIONS} live sessions is answered with
 * 503 and {@code Retry-After}.
 *
 * <p>A user name longer than {@link Json#MAX_FIELD_LENGTH} characters or
 * with a control character is a {@code 400} before anything else of the
 * login runs (NB05, since 00.85.00).
 */
public final class AuthHandler {

  /** Login attempts per client address and {@link #LOGIN_RATE_WINDOW}. */
  public static final int LOGIN_RATE_LIMIT = 60;

  /** Window of {@link #LOGIN_RATE_LIMIT}. */
  public static final Duration LOGIN_RATE_WINDOW = Duration.ofMinutes(1);

  /** Retry-After of a shed verification. */
  public static final Duration VERIFICATION_RETRY_AFTER = Duration.ofSeconds(1);

  /** The {@code LoginFailed} reason of a credential check that threw: {@value}. */
  public static final String CHECK_FAILED_REASON = "Credential check failed";

  /**
   * The {@code LoginFailed} reason of a login whose account had its password
   * changed or was deleted while the password was being checked (SB38-C): {@value}.
   *
   * @since 00.85.00
   */
  public static final String CREDENTIALS_CHANGED_REASON =
      "Credentials changed while the attempt was in flight";

  private static final BearerTokenExtractor BEARER = new BearerTokenExtractor();

  private static volatile RateLimitPolicy loginRateLimit = defaultLoginRateLimit();

  private AuthHandler() {
  }

  @PublicRoute
  public static void login(HttpExchange exchange, JCustosSubject ignored) throws IOException {
    Map<String, String> body = Json.parseFlat(Router.readBody(exchange));
    String username = body.get("username");
    String password = body.get("password");
    if (username == null || password == null) {
      Router.respondJson(exchange, HttpStatus.BAD_REQUEST.code(),
          Json.encode(Map.of("error", "username and password required")));
      return;
    }
    // NB05 (CWE-770, CWE-117): refused before the name reaches the login-attempt
    // policy, an audit event or a log line
    if (!Json.boundedName(username)) {
      Router.respondJson(exchange, HttpStatus.BAD_REQUEST.code(),
          Json.encode(Map.of("error", "invalid username")));
      return;
    }
    RestRequest request = Router.restRequest(exchange);
    // JS-SEC-061: the client address comes from the registered ClientAddressResolver.
    // SB37: RestServer registers it explicitly (-Djcustos.demo.trusted-proxies). The limit
    // below keys on it: without the proxy named there, every client behind a reverse proxy
    // has the proxy's address and shares one bucket of LOGIN_RATE_LIMIT attempts.
    String clientAddress = RestClientAddress.resolve(request).orElse(null);

    RateLimitDecision rate = loginRateLimit.tryAcquire(new RateLimitKey(TenantId.DEFAULT,
        "login:ip:" + (clientAddress == null ? "unknown" : clientAddress)));
    // refuse every decision but Allowed: a block of an escalating policy as well (00.84.00)
    switch (rate) {
      case RateLimitDecision.Allowed allowed -> { }
      case RateLimitDecision.Throttled throttled -> {
        tooManyRequests(exchange, throttled.retryAfter());
        return;
      }
      case RateLimitDecision.Blocked blocked -> {
        tooManyRequests(exchange, blocked.retryAfter());
        return;
      }
    }

    LoginAttemptPolicy policy = JCustosServiceResolver.loginAttemptPolicy();
    LoginAttemptContext attempt = LoginAttemptContext.now(username, clientAddress, null);
    CredentialCheckGate gate = policy.credentialCheckGate();
    if (policy.beforeAttempt(attempt) instanceof LoginAttemptDecision.LockedOut lockout) {
      tooManyRequests(exchange, lockout.remaining());
      return;
    }

    // JS-SEC-063: at most maxConcurrentCredentialChecks password checks run at once
    CredentialCheckGate.Admission.Entered permit;
    switch (gate.enter()) {
      case CredentialCheckGate.Admission.Deferred deferred -> {
        policy.abandonAttempt(attempt);
        tooManyRequests(exchange, deferred.retryAfter());
        return;
      }
      case CredentialCheckGate.Admission.Entered entered -> permit = entered;
    }
    // SB38-C: one directory for the check and for the version check after the token is issued
    UserDirectory directory = UserDirectoryProvider.directory();
    Optional<VerifiedLogin> verified;
    try {
      verified = directory.verifyCredentials(new Credentials(username, password));
    } catch (CredentialVerificationUnavailableException shed) {
      // JS-SEC-126: no verdict - give the attempt back, count nothing, audit no failure.
      policy.abandonAttempt(attempt);
      exchange.getResponseHeaders().set(RestThrottleResponses.RETRY_AFTER,
          RestThrottleResponses.retryAfterValue(VERIFICATION_RETRY_AFTER));
      Router.respondJson(exchange, HttpStatus.SERVICE_UNAVAILABLE.code(),
          Json.encode(Map.of("error", "temporarily unavailable, try again later")));
      return;
    } catch (RuntimeException checkFailed) {
      // XR09-6 (CWE-755): only the exception above means "no verdict". Any other failure of
      // the check counts as a failed attempt and is answered like wrong credentials - given
      // back instead, input that makes the lookup throw would buy unlimited guesses. The
      // class only: the message may carry what was entered.
      HasLogger.staticLogger().warn("Login check failed with {}; counted as a failed attempt",
          checkFailed.getClass().getName());
      policy.recordFailure(attempt, CHECK_FAILED_REASON);
      Router.refuse(exchange, AuthorizationDecision.unauthenticated("invalid-credentials"));
      return;
    } finally {
      permit.close();
    }

    if (verified.isEmpty()) {
      // The library's login-attempt policies publish the LoginFailed event themselves.
      policy.recordFailure(attempt);
      Router.refuse(exchange, AuthorizationDecision.unauthenticated("invalid-credentials"));
      return;
    }
    // JS-SEC-123: the key may have been locked while the password was being checked.
    if (policy.confirmSuccess(attempt) instanceof LoginAttemptDecision.LockedOut lockout) {
      audit(new LoginFailed(now(), username, clientAddress,
          "Locked out while the attempt was in flight"));
      tooManyRequests(exchange, lockout.remaining());
      return;
    }

    User u = verified.get().user();
    JCustosVersionKey versionKey =
        new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of(String.valueOf(u.id())));
    JCustosVersion snapshot = JCustosServiceResolver.findJCustosVersionStore()
        .map(store -> store.current(versionKey))
        .orElse(null);
    String token;
    try {
      token = TokenStore.INSTANCE.issue(u.id(), snapshot);
    } catch (IllegalStateException full) {
      // SL110 (CWE-770): the token store holds TokenStore.MAX_SESSIONS live sessions
      exchange.getResponseHeaders().set(RestThrottleResponses.RETRY_AFTER,
          RestThrottleResponses.retryAfterValue(VERIFICATION_RETRY_AFTER));
      Router.respondJson(exchange, HttpStatus.SERVICE_UNAVAILABLE.code(),
          Json.encode(Map.of("error", "temporarily unavailable, try again later")));
      return;
    }
    TokenStore.Session session = TokenStore.INSTANCE.resolve(token).orElseThrow();
    // JS-SEC-131: the record the REST filters consult on every request - keyed by the
    // session reference, never by the token (JS-SEC-117).
    SessionStoreProvider.sessionStore().save(new SessionRecord(
        SessionId.of(session.reference()),
        versionKey.subjectId(),
        TenantId.DEFAULT,
        session.createdAt(),
        session.lastActivityAt(),
        snapshot == null ? JCustosVersion.INITIAL : snapshot,
        SessionStatus.ACTIVE));
    // SB38-C (CWE-367): a password change or deletion during the check wins. Asked after the
    // token exists, so a change after this question reaches it through revokeAllOf.
    if (!directory.isCredentialVersionCurrent(verified.get())) {
      TokenStore.INSTANCE.revoke(token);
      SessionStoreProvider.sessionStore().delete(SessionId.of(session.reference()));
      audit(new LoginFailed(now(), username, clientAddress, CREDENTIALS_CHANGED_REASON));
      Router.refuse(exchange, AuthorizationDecision.unauthenticated("invalid-credentials"));
      return;
    }
    audit(new LoginSucceeded(now(), username, clientAddress, session.reference()));
    Router.respondJson(exchange, HttpStatus.OK.code(), Json.encode(Map.of(
        "token", token,
        "user", u.name())));
  }

  /**
   * Ends the session of the request's bearer token through the registered
   * {@link LogoutService} (SL099): {@code RestServer} registers a
   * {@link TokenLogoutService}, which revokes the token, deletes the session
   * record and audits {@code LogoutPerformed}. Without a registered service a
   * {@code TokenLogoutService} does it. Whatever the registered service does,
   * the token is revoked here as well, in a {@code finally} block: a service
   * that throws fails the logout ({@code 500}), yet never leaves the token
   * valid.
   */
  @PublicRoute
  public static void logout(HttpExchange exchange, JCustosSubject subject) throws IOException {
    Optional<String> token = BEARER.extract(Router.restRequest(exchange));
    try {
      Optional<TokenStore.Session> session = token.flatMap(TokenStore.INSTANCE::resolve);
      if (session.isPresent()) {
        LogoutService service = JCustosServiceResolver.findLogoutService()
            .orElseGet(TokenLogoutService::new);
        SubjectId subjectId = SubjectId.of(String.valueOf(session.get().userId()));
        TokenLogoutService.inSessionOf(token.get(), () -> {
          service.logout(subjectId, LogoutScope.CurrentSession);
          return null;
        });
      }
    } finally {
      // fail closed whatever the registered service does, a throw included: this token ends here
      token.ifPresent(TokenStore.INSTANCE::revoke);
    }
    Router.respondJson(exchange, HttpStatus.OK.code(), "{\"ok\":true}");
  }

  @RequiresPermission("api:view")
  public static void whoami(HttpExchange exchange, JCustosSubject subject) throws IOException {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("id", subject.subjectId());
    body.put("displayName", subject.displayName());
    body.put("roles", subject.roles().stream().map(Object::toString).sorted().toList());
    body.put("permissions", subject.permissions().stream().map(Object::toString).sorted().toList());
    Router.respondJson(exchange, HttpStatus.OK.code(), Json.encode(body));
  }

  /** Test seam — replaces the per-address login rate limit. */
  public static void useLoginRateLimit(RateLimitPolicy replacement) {
    loginRateLimit = replacement == null ? defaultLoginRateLimit() : replacement;
  }

  private static RateLimitPolicy defaultLoginRateLimit() {
    return new InMemoryRateLimitPolicy(new InMemoryRateLimitStore(),
        JCustosServiceResolver.securityAuditService(), LOGIN_RATE_LIMIT, LOGIN_RATE_WINDOW);
  }

  private static void tooManyRequests(HttpExchange exchange, Duration retryAfter) throws IOException {
    // whole seconds rounded up, at least one - the client is not sent back before the limit lifts
    exchange.getResponseHeaders().set(RestThrottleResponses.RETRY_AFTER,
        RestThrottleResponses.retryAfterValue(retryAfter));
    Router.respondJson(exchange, HttpStatus.TOO_MANY_REQUESTS.code(),
        Json.encode(Map.of("error", "too many attempts, try again later")));
  }

  private static Instant now() {
    return Instant.now(Clock.systemUTC());
  }

  private static void audit(AuditEvent event) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(event);
    } catch (RuntimeException ignored) {
      // never block a login or logout because the audit sink failed
    }
  }
}
