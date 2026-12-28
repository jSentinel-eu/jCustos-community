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

import eu.jsentinel.jcustos.audit.ApiKeyRevoked;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresAnyPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.UsernameRule;
import eu.jsentinel.jcustos.demo.rest.domain.DemoOwnedDocument;
import eu.jsentinel.jcustos.demo.rest.domain.DemoOwnedDocumentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordPolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.domain.DemoDocument;
import eu.jsentinel.jcustos.demo.rest.domain.DemoDocumentStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoPermission;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRole;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStoreError;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.authorization.api.operations.SecuredOperationDescriptor;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.BodyRestRequest;
import eu.jsentinel.jcustos.rest.RestAuditCorrelation;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHeaders;
import eu.jsentinel.jcustos.rest.RestRateLimit;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestThrottleResponses;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetService;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenRecord;
import eu.jsentinel.jcustos.accountlifecycle.TokenRequestRefusal;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.ratelimiting.RateLimitPolicy;
import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

import java.time.Duration;

import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Demo REST handlers. Permission-protected handlers carry
 * {@link RequiresPermission} so that {@code RestAuthorizationFilter} can
 * enforce them. Authenticated-only endpoints are handled by the router.
 * <p>
 * SL074 (CWE-862, since 00.87.00): the server bootstraps with deny-by-default and enumerates
 * every public method of this class at start-up. Each handler therefore either carries a
 * restriction or is marked {@link PublicRoute}; one without either refuses the start in mode
 * {@code STRICT} and is answered with {@code 401}/{@code 403} when the router hands it to the
 * authorisation filter. {@code @PublicRoute} marks two groups: the anonymous routes
 * ({@link #login}, {@link #jwtDemo}, the password-reset and the refresh-token rotation and
 * revocation handlers), and the authenticated-only routes ({@link #me}, {@link #operations},
 * {@link #logout}, {@link #issueTokenPair}), which need no permission and are guarded by the
 * router through {@code RestAuthenticationFilter.requireAuthenticated} instead (decision
 * SL074-D1). Wire a new handler through the authorisation filter with a restriction; methods
 * that are no handlers are not public.
 * <p>
 * {@link #login(RestRequest, RestResponse)} runs the complete login-attempt protocol
 * (JS-SEC-123, JS-SEC-124, JS-SEC-126): every attempt the {@link LoginAttemptPolicy}
 * allowed is reported back exactly once - {@code confirmSuccess}, {@code recordFailure}
 * or {@code abandonAttempt}. A rejected password is audited as {@link LoginFailed} by the
 * policy's {@code recordFailure}, a login the policy refuses after the check by the handler
 * itself, and a verification the KDF limiter shed is answered with {@code 503}, without
 * counting a failure; a check that fails in any other way is a failed attempt and answered
 * with {@code 401}. The password check runs inside the policy's credential-check gate
 * (JS-SEC-063); an attempt the gate defers is given back and answered like every other
 * refusal of the login: {@code 429} with a {@code Retry-After} header, written by
 * {@link RestThrottleResponses}. Every {@code 401} written here goes through the published decision mapper
 * (JS-SEC-086) and so carries a {@code WWW-Authenticate} challenge. Sessions are named by
 * their {@linkplain DemoTokenStore#sessionReference(String) reference}, never by the
 * bearer token (JS-SEC-117).
 * <p>
 * The per-address login rate limit is answered through {@link RestRateLimit}, so a block of
 * an escalating policy is refused like a throttle (00.84.00). The public handlers that audit
 * outside the REST filters - {@link #login}, the refresh-token rotation and revocation and the
 * password-reset handlers - run inside {@link RestAuditCorrelation#run} (R5, JS-SEC-066):
 * their audit events carry the request's correlation id.
 * <p>
 * SB73, NB03 (since 00.85.00): {@link #issueTokenPair} requires a sign-in and issues for the
 * signed-in subject only; {@link #requestPasswordReset} no longer returns the reset token
 * (development switch {@link #enableInsecureResetTokenEcho()}); the public password-reset and
 * refresh-token routes count against a per-address rate limit.
 * <p>
 * SL097, SL112 (CWE-521, CWE-20, CWE-116), since 00.87.00: {@link #createUser} applies the
 * rules of the bootstrap to every further account - the {@link PasswordPolicy} the server
 * shares with {@code InitialAdminBootstrapService} ({@link #usePasswordPolicy}; at least
 * {@link #DEFAULT_MIN_PASSWORD_LENGTH} characters by default) and the user-name rule
 * {@link UsernameRule}, which leaves no character that means something in a URI path. Until
 * 00.86.00 a one-character password and names such as {@code admin } or {@code bob?x} were
 * accepted.
 */
public final class DemoHandlers {

  /** {@code Retry-After} answer, in seconds, when a verification was shed (JS-SEC-126). */
  static final long VERIFICATION_UNAVAILABLE_RETRY_AFTER_SECONDS = 1L;

  /** The {@code LoginFailed} reason of a credential check that threw: {@value}. */
  static final String CHECK_FAILED_REASON = "Credential check failed";

  /**
   * Lifetime of an API key minted without {@code expiresAt}, and the longest one a caller
   * may ask for (SB32): 90 days. A key used to live forever.
   */
  static final Duration API_KEY_MAX_LIFETIME = Duration.ofDays(90);

  /**
   * Longest {@code subjectId} the public password-reset and refresh-token routes accept
   * (SB73): {@value} characters. A longer one, or one with a control character, is a
   * {@code 400}.
   */
  static final int MAX_SUBJECT_ID_LENGTH = 256;

  /**
   * Longest user name, display name or document title the handlers accept (SB74): {@value}
   * characters. A longer value is a {@code 400} before it reaches a rate-limit key, an attempt
   * counter, an audit event or a log line; a user name with a control character as well.
   */
  static final int MAX_FIELD_LENGTH = 256;

  /**
   * Body of the {@code 409} that refuses to delete the last administrator (SL076): {@value}.
   *
   * @since 00.87.00
   */
  static final String LAST_ADMINISTRATOR_DELETE_MESSAGE =
      "the last administrator cannot be deleted";

  /**
   * Body of the {@code 409} that refuses to take {@code ROLE_ADMIN} from the last administrator
   * (SL076): {@value}.
   *
   * @since 00.87.00
   */
  static final String LAST_ADMINISTRATOR_ROLE_MESSAGE =
      "the last administrator cannot lose the ADMIN role";

  /**
   * Shortest password the default {@link PasswordPolicy} of {@link #createUser} accepts
   * (SL097): {@value} characters - the minimum the bootstrap has always applied to the first
   * administrator.
   *
   * @since 00.87.00
   */
  static final int DEFAULT_MIN_PASSWORD_LENGTH = 8;

  /** Rate-limit key prefix of {@code POST /api/password-reset/request} (SB73): {@value}. */
  static final String RESET_REQUEST_RATE_LIMIT_SCOPE = "reset:ip:";

  /** Rate-limit key prefix of {@code POST /api/password-reset/consume} (SB73): {@value}. */
  static final String RESET_CONSUME_RATE_LIMIT_SCOPE = "reset-consume:ip:";

  /** Rate-limit key prefix of the {@code /api/auth/token/*} routes (SB73): {@value}. */
  static final String TOKEN_RATE_LIMIT_SCOPE = "token:ip:";

  private final DemoUserStore userStore;
  private final DemoTokenStore tokenStore;
  private final DemoDocumentStore documents;
  private final DemoOperationRegistry registry;
  private final DemoSubjectResolver subjectResolver;
  private final LoginAttemptPolicy loginAttemptPolicy;
  private final AbuseDetectionService abuseDetection;
  private final CompromisedPasswordChecker compromisedChecker;
  private final CompromisedPasswordPolicy compromisedPolicy;
  private final JCustosVersionStore securityVersionStore;
  private final PasswordResetService passwordResetService;
  private final RateLimitPolicy loginRateLimit;
  private final ApiKeyStore apiKeyStore;
  private final TokenHasher apiKeyHasher;
  private final TokenService tokenService;
  private final RateLimitPolicy publicEndpointRateLimit;
  /** SB73, NB03: the reset token goes to the notification sender only, unless switched on. */
  private volatile boolean echoResetToken;
  /** SL097: the rule every new password of {@link #createUser} meets. */
  private volatile PasswordPolicy passwordPolicy =
      new MinimumLengthPasswordPolicy(DEFAULT_MIN_PASSWORD_LENGTH);
  /**
   * Pure data accessor for the Policy-DSL example — the policy
   * machinery does the authorization, this field only feeds the
   * inspect-handler with the response body. Stays nullable so the
   * eight-argument constructor (used by tests) still compiles.
   */
  private DemoOwnedDocumentStore ownedDocumentStore;

  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        NoopLoginAttemptPolicy.INSTANCE);
  }

  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy,
        defaultAbuseDetection(),
        defaultCompromisedChecker(),
        CompromisedPasswordPolicy.defaults());
  }

  /**
   * Wires {@code DemoHandlers} with a shared
   * {@link JCustosVersionStore} so role mutations bump versions
   * against the same instance that the
   * {@link eu.jsentinel.jcustos.rest.RestJCustosVersionFilter}
   * checks against.
   */
  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      JCustosVersionStore securityVersionStore) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy, securityVersionStore, null);
  }

  /**
   * Wires {@code DemoHandlers} with both the shared
   * {@link JCustosVersionStore} <em>and</em> the Phase-7a
   * {@link PasswordResetService}. Pass {@code null} for
   * {@code passwordResetService} to leave the password-reset
   * endpoints disabled (they will return 503).
   */
  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy,
        defaultAbuseDetection(),
        defaultCompromisedChecker(),
        CompromisedPasswordPolicy.defaults(),
        securityVersionStore,
        passwordResetService);
  }

  /**
   * Full constructor including the V00.70 Phase-7c per-IP login
   * {@link RateLimitPolicy}. Pass {@code null} to leave the
   * additional rate-limit layer off (the per-username
   * {@link LoginAttemptPolicy} still applies).
   */
  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService,
      RateLimitPolicy loginRateLimit) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy,
        defaultAbuseDetection(),
        defaultCompromisedChecker(),
        CompromisedPasswordPolicy.defaults(),
        securityVersionStore,
        passwordResetService,
        loginRateLimit,
        null,
        null,
        null);
  }

  /**
   * Full constructor including the V00.70 Phase-7b API-key admin
   * endpoints. Pass {@code null} for {@code apiKeyStore} /
   * {@code apiKeyHasher} to leave the admin endpoints disabled
   * (they will return 503).
   */
  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService,
      RateLimitPolicy loginRateLimit,
      ApiKeyStore apiKeyStore,
      TokenHasher apiKeyHasher) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy, securityVersionStore, passwordResetService,
        loginRateLimit, apiKeyStore, apiKeyHasher, null);
  }

  /**
   * Full constructor including the V00.70 Phase-7b
   * {@link TokenService} for rotating refresh tokens.
   */
  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService,
      RateLimitPolicy loginRateLimit,
      ApiKeyStore apiKeyStore,
      TokenHasher apiKeyHasher,
      TokenService tokenService) {
    this(userStore, tokenStore, documents, registry, subjectResolver, loginAttemptPolicy,
        securityVersionStore, passwordResetService, loginRateLimit, apiKeyStore, apiKeyHasher,
        tokenService, null);
  }

  /**
   * Full constructor including the per-address rate limit of the public password-reset and
   * refresh-token routes (SB73).
   *
   * @param publicEndpointRateLimit counts the requests to {@code /api/password-reset/*} and
   *                                {@code /api/auth/token/*} per client address and answers a
   *                                refused one with {@code 429} and {@code Retry-After};
   *                                {@code null} leaves these routes without that limit
   * @since 00.85.00
   */
  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService,
      RateLimitPolicy loginRateLimit,
      ApiKeyStore apiKeyStore,
      TokenHasher apiKeyHasher,
      TokenService tokenService,
      RateLimitPolicy publicEndpointRateLimit) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy,
        defaultAbuseDetection(),
        defaultCompromisedChecker(),
        CompromisedPasswordPolicy.defaults(),
        securityVersionStore,
        passwordResetService,
        loginRateLimit,
        apiKeyStore,
        apiKeyHasher,
        tokenService,
        publicEndpointRateLimit);
  }

  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      AbuseDetectionService abuseDetection,
      CompromisedPasswordChecker compromisedChecker,
      CompromisedPasswordPolicy compromisedPolicy) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy, abuseDetection, compromisedChecker, compromisedPolicy,
        new InMemoryJCustosVersionStore());
  }

  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      AbuseDetectionService abuseDetection,
      CompromisedPasswordChecker compromisedChecker,
      CompromisedPasswordPolicy compromisedPolicy,
      JCustosVersionStore securityVersionStore) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy, abuseDetection, compromisedChecker,
        compromisedPolicy, securityVersionStore, null);
  }

  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      AbuseDetectionService abuseDetection,
      CompromisedPasswordChecker compromisedChecker,
      CompromisedPasswordPolicy compromisedPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService) {
    this(userStore, tokenStore, documents, registry, subjectResolver,
        loginAttemptPolicy, abuseDetection, compromisedChecker,
        compromisedPolicy, securityVersionStore, passwordResetService, null,
        null, null, null);
  }

  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      AbuseDetectionService abuseDetection,
      CompromisedPasswordChecker compromisedChecker,
      CompromisedPasswordPolicy compromisedPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService,
      RateLimitPolicy loginRateLimit,
      ApiKeyStore apiKeyStore,
      TokenHasher apiKeyHasher,
      TokenService tokenService) {
    this(userStore, tokenStore, documents, registry, subjectResolver, loginAttemptPolicy,
        abuseDetection, compromisedChecker, compromisedPolicy, securityVersionStore,
        passwordResetService, loginRateLimit, apiKeyStore, apiKeyHasher, tokenService, null);
  }

  /**
   * Full wiring.
   *
   * @param publicEndpointRateLimit per-address rate limit of the public password-reset and
   *                                refresh-token routes (SB73); {@code null} leaves them
   *                                without it
   * @since 00.85.00
   */
  public DemoHandlers(
      DemoUserStore userStore,
      DemoTokenStore tokenStore,
      DemoDocumentStore documents,
      DemoOperationRegistry registry,
      DemoSubjectResolver subjectResolver,
      LoginAttemptPolicy loginAttemptPolicy,
      AbuseDetectionService abuseDetection,
      CompromisedPasswordChecker compromisedChecker,
      CompromisedPasswordPolicy compromisedPolicy,
      JCustosVersionStore securityVersionStore,
      PasswordResetService passwordResetService,
      RateLimitPolicy loginRateLimit,
      ApiKeyStore apiKeyStore,
      TokenHasher apiKeyHasher,
      TokenService tokenService,
      RateLimitPolicy publicEndpointRateLimit) {
    this.userStore = userStore;
    this.tokenStore = tokenStore;
    this.documents = documents;
    this.registry = registry;
    this.subjectResolver = subjectResolver;
    this.loginAttemptPolicy = Objects.requireNonNull(loginAttemptPolicy, "loginAttemptPolicy");
    this.abuseDetection = Objects.requireNonNull(abuseDetection, "abuseDetection");
    this.compromisedChecker = Objects.requireNonNull(compromisedChecker, "compromisedChecker");
    this.compromisedPolicy = Objects.requireNonNull(compromisedPolicy, "compromisedPolicy");
    this.securityVersionStore = Objects.requireNonNull(securityVersionStore,
        "securityVersionStore");
    this.passwordResetService = passwordResetService;
    this.loginRateLimit = loginRateLimit;
    this.apiKeyStore = apiKeyStore;
    this.apiKeyHasher = apiKeyHasher;
    this.tokenService = tokenService;
    this.publicEndpointRateLimit = publicEndpointRateLimit;
  }

  /**
   * Turns on the insecure development switch
   * {@value DemoRestServer#INSECURE_RESET_TOKEN_ECHO_PROPERTY} (SB73, NB03): from now on
   * {@link #requestPasswordReset} writes the plain token of an issued link and its expiry
   * into the answer. Whoever knows a user name can then reset that account's password
   * without access to its mailbox - development only. There is no way to turn it off again
   * short of a new instance.
   *
   * @since 00.85.00
   */
  void enableInsecureResetTokenEcho() {
    this.echoResetToken = true;
  }

  /**
   * Sets the password policy {@link #createUser} applies (SL097). {@link DemoRestServer} passes
   * the instance it gives to {@code InitialAdminBootstrapService}, so the first administrator
   * and every further account meet the same rule. Without this call the handlers apply
   * {@link MinimumLengthPasswordPolicy} with {@link #DEFAULT_MIN_PASSWORD_LENGTH}.
   *
   * @param policy the policy; non-null
   * @since 00.87.00
   */
  void usePasswordPolicy(PasswordPolicy policy) {
    this.passwordPolicy = Objects.requireNonNull(policy, "policy");
  }

  /** @return the password policy {@link #createUser} applies (SL097); test seam */
  PasswordPolicy passwordPolicy() {
    return passwordPolicy;
  }

  /** Test seam — exposes the wired store so integration tests can bump. */
  JCustosVersionStore securityVersionStore() {
    return securityVersionStore;
  }

  /**
   * Server-side setter for the {@link DemoOwnedDocumentStore} that
   * backs the {@code /api/owned-documents/{id}} endpoint. Used by
   * {@link DemoRestServer} to inject the singleton store after
   * constructor wiring without growing yet another overload.
   */
  void setOwnedDocumentStore(DemoOwnedDocumentStore store) {
    this.ownedDocumentStore = store;
  }

  /**
   * V00.70 Policy-DSL example —
   * {@code GET /api/owned-documents/{id}}. The handler itself only
   * resolves the document and returns it; authorization is owned by
   * {@code @RequiresPolicy("document.owner-or-admin")} on the
   * declared element. {@link DemoHttpRouter} threads the
   * {@code ResourceRef} into the {@code AccessContext.attributes()}
   * map so the {@code RequiresPolicyEvaluator} can resolve owner /
   * admin paths through {@link DemoOwnedDocumentResolver}.
   */
  @RequiresPolicy(DemoPolicies.DOCUMENT_OWNER_OR_ADMIN)
  public void inspectOwnedDocument(RestRequest request, RestResponse response) {
    if (ownedDocumentStore == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    String path = request.path();
    String prefix = eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints.OWNED_DOCUMENT_BY_ID;
    if (!path.startsWith(prefix) || path.length() <= prefix.length()) {
      writeError(response, HttpStatus.NOT_FOUND);
      return;
    }
    String id = path.substring(prefix.length());
    Optional<DemoOwnedDocument> doc;
    try {
      doc = ownedDocumentStore.findById(Long.parseLong(id));
    } catch (NumberFormatException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    if (doc.isEmpty()) {
      writeError(response, HttpStatus.NOT_FOUND);
      return;
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("id", doc.get().id());
    payload.put("title", doc.get().title());
    payload.put("ownerId", doc.get().ownerId());
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  /**
   * Demo-grade abuse detector. Defaults to the V00.71 in-memory
   * sliding-window service, sharing audit through the resolved
   * {@link JCustosAuditService}.
   */
  private static AbuseDetectionService defaultAbuseDetection() {
    JCustosAuditService audit = JCustosServiceResolver.securityAuditService();
    return new InMemoryAbuseDetectionService(
        AbuseLimitsPolicy.defaults(), audit);
  }

  /**
   * Demo-grade compromised-password checker. Ships with a short
   * blocklist of obviously-bad entries that the user-create flow
   * rejects up-front. Operators upgrading to {@code jCustos-credentials-hibp}
   * swap this for a {@code HaveIBeenPwnedCompromisedPasswordChecker} - and
   * choose the {@code CheckFailurePolicy} with it: the local list cannot fail,
   * an online checker can. {@code CompromisedPasswordPolicy.defaults()}
   * ({@code ALLOW}) lets a password through without a verdict and logs the
   * outage once a minute; {@code new CompromisedPasswordPolicy(true, false,
   * CheckFailurePolicy.WARN)} logs every failed check, and
   * {@code CompromisedPasswordPolicy.failClosed()} refuses the change until the
   * service answers again. Every check without a verdict is audited as
   * {@code CompromisedPasswordCheckFailed} (since 00.87.00, SL034).
   */
  private static CompromisedPasswordChecker defaultCompromisedChecker() {
    return new LocalBlocklistCompromisedPasswordChecker(
        List.of(
            "password", "password1", "password123",
            "qwerty", "qwerty123", "letmein",
            "admin", "admin123", "administrator",
            "welcome", "welcome1",
            "12345678", "123456789", "abc12345",
            "iloveyou", "monkey", "dragon",
            "hunter2", "trustno1"));
  }

  /**
   * {@code POST /api/login}. Audits outside the REST filters - the login-attempt policy's
   * events, {@code LoginSucceeded}, {@code RateLimitExceeded} - so it opens the request's
   * correlation scope itself (R5, JS-SEC-066).
   * <p>
   * SB74 (CWE-400, CWE-770), since 00.85.00: a user name longer than
   * {@link #MAX_FIELD_LENGTH} characters or with a control character is a {@code 400} - no
   * rate-limit key, attempt counter, abuse event, audit event or log line is created for it.
   * <p>
   * RF06 (CWE-367, CWE-613), since 00.85.00: the token's security-version snapshot is taken
   * before the account is read. A role change or a deletion that runs while the login is in
   * flight therefore either shows in the account the token is issued for, or leaves the
   * token stale - it is refused with {@code 401 SessionStale} on its first use and never
   * carries the old role at the new version.
   */
  @PublicRoute
  public void login(RestRequest request, RestResponse response) {
    RestAuditCorrelation.run(request, () -> loginInScope(request, response));
  }

  private void loginInScope(RestRequest request, RestResponse response) {
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object usernameValue = body.get("username");
    Object passwordValue = body.get("password");
    if (!(usernameValue instanceof String username) || !(passwordValue instanceof String password)) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    // SB74 (CWE-770): refused before the name becomes a key, a counter or an audit entry
    if (!boundedName(username)) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }

    // JS-SEC-061 (CWE-348): resolved through the registered ClientAddressResolver.
    String clientAddress = RestClientAddress.resolve(request).orElse(null);

    // V00.70 Phase-7c per-IP rate limit — refuses with 429 + Retry-After
    // before the per-username brute-force policy. Configured for an order
    // of magnitude more attempts than the brute-force window: it catches
    // distributed credential stuffing rather than single-user lockouts.
    // RestRateLimit refuses every decision but Allowed - a block of an
    // escalating policy as well as a throttle (00.84.00).
    if (loginRateLimit != null) {
      RateLimitKey key = new RateLimitKey(TenantId.DEFAULT,
          "login:ip:" + (clientAddress == null ? "unknown" : clientAddress));
      if (RestRateLimit.respond(loginRateLimit.tryAcquire(key), response)) {
        return;
      }
    }

    LoginAttemptContext attempt = LoginAttemptContext.now(username, clientAddress, null);
    AbuseAttemptContext abuseContext = new AbuseAttemptContext(
        AbuseAttemptType.LOGIN,
        Optional.of(username),
        Optional.ofNullable(clientAddress),
        TenantId.DEFAULT,
        Instant.now(Clock.systemUTC()));

    // SB02 (CWE-367): admit decides and counts in one step; the read-only evaluate let a
    // concurrent burst past the limit. Every decision but Block admits the attempt, and from
    // here on every path reports it back exactly once - complete or abandon.
    AbuseDecision abuseDecision = abuseDetection.admit(abuseContext);
    if (abuseDecision instanceof AbuseDecision.Block block) {
      RestThrottleResponses.tooManyRequests(response, block.retryAfter());
      return;
    }

    CredentialCheckGate gate = loginAttemptPolicy.credentialCheckGate();
    LoginAttemptDecision decision = loginAttemptPolicy.beforeAttempt(attempt);
    if (decision instanceof LoginAttemptDecision.LockedOut lockout) {
      abuseDetection.abandon(abuseContext);
      RestThrottleResponses.tooManyRequests(response, lockout.remaining());
      return;
    }

    // JS-SEC-123: the allowed attempt is a reservation. From here on every path reports it
    // back exactly once - confirmSuccess, recordFailure or abandonAttempt.
    CredentialCheckGate.Admission.Entered permit;
    switch (gate.enter()) {
      case CredentialCheckGate.Admission.Deferred deferred -> {
        // JS-SEC-063 (CWE-770): every credential-check permit stayed busy - no verdict
        loginAttemptPolicy.abandonAttempt(attempt);
        abuseDetection.abandon(abuseContext);
        RestThrottleResponses.tooManyRequests(response, deferred.retryAfter());
        return;
      }
      case CredentialCheckGate.Admission.Entered entered -> permit = entered;
    }
    JCustosVersion snapshot;
    Optional<DemoUser> user;
    try {
      // RF06 (CWE-367, CWE-613): the version snapshot is taken before the account is read.
      // setUserRole and deleteUser change the account first and bump the version second, and
      // handlers run in parallel since SB74. A bump after this snapshot leaves the token
      // stale at once; a change before it is already visible in the account read below.
      // Before 00.85.00 the snapshot followed the account read, and once the handlers ran in
      // parallel a demotion or deletion between the two reads let the token carry the old
      // role at the new version. current() only reads, so an unknown user name leaves no
      // entry behind; a blank name is no account (createUser refuses it) and no SubjectId
      // either - it is answered like any unknown name below. The read sits inside this try:
      // a store that throws is closed out like any other failed check - the permit is
      // released and the reservation and the abuse admission are reported back once.
      snapshot = username.isBlank()
          ? JCustosVersion.INITIAL
          : securityVersionStore.current(
              new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of(username)));
      user = userStore.authenticate(username, password);
    } catch (CredentialVerificationUnavailableException unavailable) {
      // JS-SEC-126 (CWE-703): the KDF limiter shed the verification. That is no verdict on
      // the password: give the attempt back, count nothing, audit no LoginFailed.
      loginAttemptPolicy.abandonAttempt(attempt);
      abuseDetection.abandon(abuseContext);
      response.header(RestThrottleResponses.RETRY_AFTER,
          Long.toString(VERIFICATION_UNAVAILABLE_RETRY_AFTER_SECONDS));
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    } catch (RuntimeException checkFailed) {
      // XR09-6 (CWE-755): only the exception above means "no verdict". Any other failure of the
      // check counts as a failed attempt and is answered like wrong credentials - given back
      // instead, input that makes the lookup throw would buy unlimited guesses. The class only:
      // the message may carry what was entered.
      HasLogger.staticLogger().warn("Login check failed with {}; counted as a failed attempt",
          checkFailed.getClass().getName());
      loginAttemptPolicy.recordFailure(attempt, CHECK_FAILED_REASON);
      abuseDetection.complete(abuseContext, AttemptOutcome.FAILURE);
      unauthenticated(response, "invalid-credentials");
      return;
    } finally {
      permit.close();
    }
    if (user.isEmpty()) {
      // The shipped policies publish LoginFailed from recordFailure; no second event here.
      loginAttemptPolicy.recordFailure(attempt);
      abuseDetection.complete(abuseContext, AttemptOutcome.FAILURE);
      unauthenticated(response, "invalid-credentials");
      return;
    }
    // JS-SEC-123 (CWE-367): the key can have been locked while the password was being
    // checked; a correct password neither lifts that lockout nor passes it.
    if (loginAttemptPolicy.confirmSuccess(attempt)
        instanceof LoginAttemptDecision.LockedOut lockout) {
      abuseDetection.abandon(abuseContext);
      auditLoginFailed(username, clientAddress, "Locked out while the attempt was in flight");
      RestThrottleResponses.tooManyRequests(response, lockout.remaining());
      return;
    }
    abuseDetection.complete(abuseContext, AttemptOutcome.SUCCESS);
    DemoUser u = user.get();
    String token = tokenStore.issue(u, snapshot);
    // JS-SEC-117 (CWE-522): the audit trail names the session by its reference - the token
    // is a credential and is returned to its owner in this response only.
    auditLoginSucceeded(u.username(), clientAddress, DemoTokenStore.sessionReference(token));
    JCustosSubject subject = subjectResolver
        .resolveSubject(withAuth(request, token))
        .orElseThrow();
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("token", token);
    payload.put("displayName", u.displayName());
    payload.put("roles", subject.roles().stream().map(r -> r.value()).sorted().toList());
    payload.put("permissions",
        subject.permissions().stream().map(p -> p.value()).sorted().toList());
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  private static void auditLoginSucceeded(String username, String clientAddress,
                                          String sessionReference) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(new LoginSucceeded(
          Instant.now(Clock.systemUTC()), username, clientAddress, sessionReference));
    } catch (RuntimeException ignored) {
      // never block a successful login because the audit sink failed
    }
  }

  private static void auditLoginFailed(String username, String clientAddress, String reason) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(new LoginFailed(
          Instant.now(Clock.systemUTC()), username, clientAddress, reason));
    } catch (RuntimeException ignored) {
      // never block the login answer because the audit sink failed
    }
  }

  /**
   * JS-SEC-086 (CWE-778): a 401 written by a handler goes through the mapper the bootstrap
   * published - the same seam the REST filters render through - so it carries the
   * {@code WWW-Authenticate} challenge and the configured error body.
   */
  private static void unauthenticated(RestResponse response, String reason) {
    RestDecisionContext.mapperOrDefault()
        .apply(AuthorizationDecision.unauthenticated(reason), response);
  }

  // SL074: authenticated by the router (RestAuthenticationFilter.requireAuthenticated),
  // no permission needed - see the class Javadoc
  @PublicRoute
  public void me(RestRequest request, RestResponse response) {
    JCustosSubject subject = subjectResolver.resolveSubject(request).orElseThrow();
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("subjectId", subject.subjectId());
    payload.put("displayName", subject.displayName());
    payload.put("roles", subject.roles().stream().map(r -> r.value()).sorted().toList());
    payload.put("permissions",
        subject.permissions().stream().map(p -> p.value()).sorted().toList());
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  /**
   * V00.76 — validate an inbound JWT bearer token against the configured
   * {@link JwtValidator} (wired via {@code .jwt(...)} bootstrap, resolved at
   * runtime through {@code JCustosServiceResolver}). On success returns the
   * issuer / subject / algorithm; on a missing validator, or a missing or
   * invalid token, it returns 401. The raw token is never echoed.
   */
  @PublicRoute
  public void jwtDemo(RestRequest request, RestResponse response) {
    Optional<JwtValidator> validator = JCustosServiceResolver.findJwtValidator();
    Optional<String> bearer = new BearerTokenExtractor().extract(request);
    if (validator.isEmpty() || bearer.isEmpty()) {
      unauthenticated(response, "no-valid-jwt");
      return;
    }
    Optional<ValidatedJwt> validated = validator.get().validate(bearer.get()).toOptional();
    if (validated.isEmpty()) {
      unauthenticated(response, "no-valid-jwt");
      return;
    }
    ValidatedJwt jwt = validated.get();
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("issuer", jwt.issuer().orElse(null));
    payload.put("subject", jwt.subject().orElse(null));
    payload.put("algorithm", jwt.header().alg());
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  // SL074: authenticated by the router (RestAuthenticationFilter.requireAuthenticated),
  // no permission needed - see the class Javadoc
  @PublicRoute
  public void operations(RestRequest request, RestResponse response) {
    JCustosSubject subject = subjectResolver.resolveSubject(request).orElseThrow();
    List<Map<String, Object>> ops = registry.visibleFor(subject).stream()
        .map(DemoHandlers::descriptorToJson)
        .toList();
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("operations", ops)));
  }

  // SL074: authenticated by the router (RestAuthenticationFilter.requireAuthenticated),
  // no permission needed - see the class Javadoc
  @PublicRoute
  public void logout(RestRequest request, RestResponse response) {
    Optional<String> token = DemoSubjectResolver.extractToken(request);
    Optional<DemoUser> user = token.flatMap(tokenStore::resolve);
    token.ifPresent(tokenStore::revoke);
    user.ifPresent(u -> JCustosServiceResolver.logoutService()
        .logout(SubjectId.of(u.username()), LogoutScope.CurrentSession));
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("status", "logged-out")));
  }

  /**
   * V00.70 Phase-7b — mints a long-lived API key.
   * <p>
   * Body: {@code {"name":"…", "subjectId":"…", "scopes":[…], "expiresAt":"…"?}}.
   * Returns {@code {"plainKey":"…","keyHash":"…","name":"…",
   * "subjectId":"…","scopes":[…],"createdAt":"…","expiresAt":"…"}} — the plain key
   * is shown exactly once; only its hash is persisted. Clients pass
   * the plain value via {@code X-Api-Key} on subsequent requests.
   * Requires {@code admin:roles}.
   * <p>
   * SB32 (CWE-613, CWE-269), since 00.84.30:
   * <ul>
   *   <li>{@code subjectId} has to name an existing account, otherwise {@code 400}. A key
   *       for a free-chosen name would be revived by a later account of that name.</li>
   *   <li>The key expires after {@link #API_KEY_MAX_LIFETIME} (90 days); an ISO-8601
   *       {@code expiresAt} may shorten that, a later or past instant is a {@code 400}.</li>
   *   <li>The subject's current security version and the accounts accountable for the key
   *       - the caller, and when the caller used an API key, everyone accountable for that
   *       key - are recorded. A later version bump answers the key with
   *       {@code 401 SessionStale}; deleting or demoting an accountable administrator
   *       revokes it.</li>
   *   <li>When used, the key grants only those of its scopes the subject's role grants as
   *       well ({@link DemoSubjectResolver}).</li>
   *   <li>Minting is not atomic with {@link #deleteUser} and {@link #setUserRole}. After the
   *       key is saved, the handler checks once more that the subject exists and that every
   *       accountable account still holds {@code admin:roles}; if not, it revokes the key
   *       at once and answers {@code 409}.</li>
   * </ul>
   * SL073 (CWE-778, since 00.87.00): a stored key is published as {@link ApiKeyIssued} -
   * subject, issuer, scopes, expiry and the first characters of the hash, never the plain key
   * or the full hash - right after the save and before the post-save re-check, so every
   * revocation in the trail follows the issue of its key: a key the re-check revokes is then
   * published as {@link ApiKeyRevoked} with reason {@code MINT_RACE}, a key a concurrent
   * deletion or demotion revoked first with that change's reason. A failing audit sink does
   * not change the answer.
   */
  @RequiresPermission("admin:roles")
  public void createApiKey(RestRequest request, RestResponse response) {
    if (apiKeyStore == null || apiKeyHasher == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object nameValue = body.get("name");
    Object subjectValue = body.get("subjectId");
    Object scopesValue = body.get("scopes");
    if (!(nameValue instanceof String name) || name.isBlank()
        || !(subjectValue instanceof String subjectId) || subjectId.isBlank()
        || !(scopesValue instanceof List<?> rawScopes) || rawScopes.isEmpty()) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Set<PermissionName> scopes = new LinkedHashSet<>();
    for (Object scope : rawScopes) {
      if (!(scope instanceof String s) || s.isBlank()) {
        writeError(response, HttpStatus.BAD_REQUEST);
        return;
      }
      scopes.add(new PermissionName(s));
    }
    // SB32 (CWE-269): only an existing account can hold a key.
    if (userStore.findUser(subjectId).isEmpty()) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Instant now = Instant.now(Clock.systemUTC());
    Result<Instant, String> expiry = apiKeyExpiry(body.get("expiresAt"), now);
    if (expiry.isFailure()) {
      HasLogger.staticLogger().info("API key for {} refused: {}", subjectId,
          expiry.fold(ignored -> "", reason -> reason));
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Instant expiresAt = expiry.getOrThrow();

    String plainKey = generateApiKey();
    String keyHash = apiKeyHasher.hash(plainKey.toCharArray());
    ApiKeyRecord record = new ApiKeyRecord(
        keyHash, TenantId.DEFAULT, SubjectId.of(subjectId), name,
        Set.copyOf(scopes), now,
        Optional.of(expiresAt), Optional.empty(), Optional.empty());
    // SB32: register before the key exists in the store, so no request can see it without
    // its version snapshot and its accountable accounts.
    Set<String> accountable = accountableFor(request);
    String issuedBy = callerName(request);
    apiKeyIndex().ifPresent(index -> index.register(keyHash,
        securityVersionStore.current(
            new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of(subjectId))),
        accountable, issuedBy, expiresAt));
    apiKeyStore.save(record);
    // SL073 (CWE-778): the issue of a long-lived credential is an event of its own. Published
    // before the re-check: the key exists from the save on, and a concurrent deleteUser /
    // setUserRole may revoke it before the re-check runs - its ApiKeyRevoked must not stand
    // in the trail without the ApiKeyIssued it ends.
    DemoApiKeyIndex.auditIssued(record, issuedBy);
    // SB32: the subject check, the version snapshot and the save above are not atomic with
    // deleteUser / setUserRole. Those first change the account and then revoke the keys they
    // find; this re-check runs after the save. Whichever comes second sees the other: either
    // the revocation finds the saved key, or the re-check finds the changed account.
    if (!accountsStillValid(subjectId, accountable)) {
      if (apiKeyStore.revoke(keyHash, Instant.now(Clock.systemUTC()))) {
        // SL073: the key existed for a moment - its end is on record as well
        DemoApiKeyIndex.auditRevoked(record, issuedBy, ApiKeyRevoked.Reason.MINT_RACE);
      }
      HasLogger.staticLogger().info(
          "API key for {} revoked at once: its subject or issuer changed while it was minted",
          subjectId);
      writeError(response, HttpStatus.CONFLICT);
      return;
    }

    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("plainKey", plainKey);
    payload.put("keyHash", keyHash);
    payload.put("name", name);
    payload.put("subjectId", subjectId);
    payload.put("scopes", scopes.stream().map(PermissionName::value).sorted().toList());
    payload.put("createdAt", now.toString());
    payload.put("expiresAt", expiresAt.toString());
    response.status(HttpStatus.CREATED);
    response.body(DemoJson.encode(payload));
  }

  /**
   * The expiry of a new key: {@link #API_KEY_MAX_LIFETIME} from {@code now} when the body
   * names none, otherwise the named instant if it lies after {@code now} and no later than
   * that (SB32).
   *
   * @return the expiry, or a failure naming why the requested value is not acceptable
   */
  private static Result<Instant, String> apiKeyExpiry(Object requested, Instant now) {
    Instant latest = now.plus(API_KEY_MAX_LIFETIME);
    if (requested == null) {
      return Result.success(latest);
    }
    if (!(requested instanceof String text) || text.isBlank()) {
      return Result.failure("expiresAt is not an ISO-8601 instant");
    }
    Instant expiresAt;
    try {
      expiresAt = Instant.parse(text);
    } catch (DateTimeParseException e) {
      return Result.failure("expiresAt is not an ISO-8601 instant");
    }
    if (!expiresAt.isAfter(now)) {
      return Result.failure("expiresAt lies in the past");
    }
    if (expiresAt.isAfter(latest)) {
      return Result.failure("expiresAt lies more than " + API_KEY_MAX_LIFETIME.toDays()
          + " days ahead");
    }
    return Result.success(expiresAt);
  }

  /**
   * The post-save re-check of {@link #createApiKey} (SB32): the subject still exists and
   * every accountable account still exists and still holds {@code admin:roles}.
   */
  private boolean accountsStillValid(String subjectId, Set<String> accountable) {
    if (userStore.findUser(subjectId).isEmpty()) {
      return false;
    }
    PermissionName adminRoles = DemoPermission.ADMIN_ROLES.permissionName();
    for (String account : accountable) {
      Optional<DemoUser> user = userStore.findUser(account);
      if (user.isEmpty() || !permissionsOf(user.get().role()).contains(adminRoles)) {
        return false;
      }
    }
    return true;
  }

  /**
   * The accounts accountable for a key minted by this request (SB32): the caller and, when
   * the caller came with an API key, everyone accountable for that key - so a key minted
   * with a key falls together with the administrator behind the first one.
   */
  private Set<String> accountableFor(RestRequest request) {
    Set<String> accountable = new LinkedHashSet<>();
    subjectResolver.resolveSubject(request)
        .ifPresent(caller -> accountable.add(caller.subjectId()));
    subjectResolver.activeApiKey(request).ifPresent(callerKey -> accountable.addAll(
        apiKeyIndex().map(index -> index.accountable(callerKey.keyHash())).orElse(Set.of())));
    return accountable;
  }

  private Optional<DemoApiKeyIndex> apiKeyIndex() {
    return subjectResolver == null ? Optional.empty() : subjectResolver.apiKeyIndex();
  }

  /**
   * SL073 (CWE-1053, since 00.87.00) — the inventory of the API keys:
   * {@code GET /api/admin/api-keys}. Requires {@code admin:roles}.
   * <p>
   * Answers {@code {"apiKeys":[{"name","subjectId","scopes","createdAt","lastUsedAt",
   * "expiresAt","revoked","revokedAt","issuedBy","keyHash"}]}}, oldest first. The
   * {@code keyHash} is what {@link #revokeApiKey} expects; the plain key is never part of the
   * answer, it exists only in the answer of {@link #createApiKey}. Expired keys are purged
   * from the store and from the index before the list is built. The list covers the keys the
   * demo minted ({@link DemoApiKeyIndex#inventory()}, decision SL073-D1); a key whose index
   * entry is registered but whose save has not happened yet is not listed by this call and
   * keeps its entry (SB32).
   */
  @RequiresPermission("admin:roles")
  public void listApiKeys(RestRequest request, RestResponse response) {
    if (apiKeyStore == null || apiKeyIndex().isEmpty()) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    Instant now = Instant.now(Clock.systemUTC());
    apiKeyStore.purgeExpired(now);
    apiKeyIndex().get().purgeExpired(now);
    List<Map<String, Object>> keys = new ArrayList<>();
    for (DemoApiKeyIndex.InventoryEntry entry : apiKeyIndex().get().inventory()) {
      ApiKeyRecord key = entry.record();
      Map<String, Object> json = new LinkedHashMap<>();
      json.put("name", key.name());
      json.put("subjectId", key.subjectId().value());
      json.put("scopes", key.scopes().stream().map(PermissionName::value).sorted().toList());
      json.put("createdAt", key.createdAt().toString());
      json.put("lastUsedAt", key.lastUsedAt().map(Instant::toString).orElse(null));
      json.put("expiresAt", key.expiresAt().map(Instant::toString).orElse(null));
      json.put("revoked", key.isRevoked());
      json.put("revokedAt", key.revokedAt().map(Instant::toString).orElse(null));
      json.put("issuedBy", entry.issuedBy());
      json.put("keyHash", key.keyHash());
      keys.add(json);
    }
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("apiKeys", keys)));
  }

  /** The subject id of the caller, as the subject resolver reports it; {@code null} if none. */
  private String callerName(RestRequest request) {
    return subjectResolver == null ? null
        : subjectResolver.resolveSubject(request).map(JCustosSubject::subjectId).orElse(null);
  }

  /**
   * V00.70 Phase-7b — revokes an API key. Body
   * {@code {"keyHash":"…"}}. Idempotent: revoking an
   * already-revoked key still returns 200. Requires
   * {@code admin:roles}.
   * <p>
   * SL073 (CWE-778, since 00.87.00): the call that revokes the key publishes
   * {@link ApiKeyRevoked} with reason {@code MANUAL} and the calling account; a repeated call
   * publishes nothing. The {@code keyHash} comes from the answer of {@link #createApiKey} or
   * from {@link #listApiKeys}.
   */
  @RequiresPermission("admin:roles")
  public void revokeApiKey(RestRequest request, RestResponse response) {
    if (apiKeyStore == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object hashValue = body.get("keyHash");
    if (!(hashValue instanceof String keyHash) || keyHash.isBlank()) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Optional<ApiKeyRecord> existing = apiKeyStore.findByHash(keyHash);
    if (existing.isEmpty()) {
      writeError(response, HttpStatus.NOT_FOUND);
      return;
    }
    // SL073: one event per key, only when this call revoked it - a repeated call stays 200
    // and publishes nothing
    if (apiKeyStore.revoke(keyHash, Instant.now(Clock.systemUTC()))) {
      DemoApiKeyIndex.auditRevoked(existing.get(), callerName(request),
          ApiKeyRevoked.Reason.MANUAL);
    }
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("keyHash", keyHash, "revoked", true)));
  }

  /**
   * V00.70 Phase-7b — issues a fresh {@link TokenService.TokenPair} for the signed-in
   * subject.
   * <p>
   * SB73 (CWE-306, CWE-770), since 00.85.00: the route sits behind the
   * {@code RestAuthenticationFilter}, so a request without a valid bearer token or API key
   * gets {@code 401} before this handler runs, and the pair is issued for the authenticated
   * subject only. The body may be empty; a {@code subjectId} in it has to name that subject,
   * any other is answered with {@code 403}. Until 00.84.30 the route was anonymous and issued
   * a pair for whatever subject id the body named. Requests count against the per-address
   * limit of the token routes ({@code 429} with {@code Retry-After}).
   * <p>
   * SB08: the subject has to be an account that admits a sign-in; any other subject
   * - disabled, locked, compromised - is answered with 401.
   */
  // SL074: authenticated by the router (RestAuthenticationFilter.requireAuthenticated),
  // no permission needed - see the class Javadoc
  @PublicRoute
  public void issueTokenPair(RestRequest request, RestResponse response) {
    // R5 (JS-SEC-066): audited by the service, inside the request's scope
    RestAuditCorrelation.run(request, () -> issueTokenPairInScope(request, response));
  }

  private void issueTokenPairInScope(RestRequest request, RestResponse response) {
    if (tokenService == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    Optional<JCustosSubject> caller = subjectResolver.resolveSubject(request);
    if (caller.isEmpty()) {
      // the router runs this behind the authentication filter; a direct call without a
      // credential is refused the same way
      unauthenticated(response, "token-issue-requires-sign-in");
      return;
    }
    if (rateLimited(request, response, TOKEN_RATE_LIMIT_SCOPE)) {
      return;
    }
    String subjectId = caller.get().subjectId();
    String rawBody = request instanceof BodyRestRequest bodyRequest ? bodyRequest.bodyAsUtf8() : "";
    if (!rawBody.isBlank()) {
      Map<String, Object> body;
      try {
        body = DemoJson.decodeObject(rawBody);
      } catch (RuntimeException e) {
        writeError(response, HttpStatus.BAD_REQUEST);
        return;
      }
      Object requested = body.get("subjectId");
      if (requested != null) {
        if (!(requested instanceof String requestedId) || !wellFormedSubjectId(requestedId)) {
          writeError(response, HttpStatus.BAD_REQUEST);
          return;
        }
        if (!requestedId.equals(subjectId)) {
          // SB73: a signed-in caller never obtains a pair for somebody else
          writeError(response, HttpStatus.FORBIDDEN);
          return;
        }
      }
    }
    TokenService.TokenPair pair;
    try {
      pair = tokenService.issue(SubjectId.of(subjectId));
    } catch (IllegalStateException refused) {
      // SB08 (account not active) or JS-SEC-129 (revoked meanwhile): no pair.
      unauthenticated(response, "token-issue-refused");
      return;
    }
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(tokenPairToJson(pair)));
  }

  /**
   * V00.70 Phase-7b — rotates a refresh token. Body
   * {@code {"refreshToken":"…"}}. On success returns a fresh pair
   * + 200; on every failure mode (unknown, replayed, revoked,
   * expired, and since 00.84.30 an account that no longer admits a
   * sign-in, SB08) returns 401 + {@code WWW-Authenticate: TokenRotated}.
   * Public - the refresh token is the credential - but counted against the per-address
   * limit of the token routes (SB73, since 00.85.00).
   */
  @PublicRoute
  public void rotateTokenPair(RestRequest request, RestResponse response) {
    // R5 (JS-SEC-066): dispatched without the REST filters, audited by the service
    RestAuditCorrelation.run(request, () -> rotateTokenPairInScope(request, response));
  }

  private void rotateTokenPairInScope(RestRequest request, RestResponse response) {
    if (tokenService == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    if (rateLimited(request, response, TOKEN_RATE_LIMIT_SCOPE)) {
      return;
    }
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object refreshValue = body.get("refreshToken");
    if (!(refreshValue instanceof String refreshToken) || refreshToken.isBlank()) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Optional<TokenService.TokenPair> rotated = tokenService.rotate(refreshToken);
    if (rotated.isEmpty()) {
      // JS-SEC-086: rendered through the published mapper; the more specific challenge
      // replaces the mapper's generic Bearer challenge.
      unauthenticated(response, "refresh-token-rejected");
      response.header(RestHeaders.WWW_AUTHENTICATE, "TokenRotated");
      return;
    }
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(tokenPairToJson(rotated.get())));
  }

  /**
   * V00.70 Phase-7b — revokes a still-active refresh token.
   * Idempotent: revoking an unknown / already-revoked / replaced
   * token returns 200 with {@code revoked:false}. Public, counted against the per-address
   * limit of the token routes (SB73, since 00.85.00).
   */
  @PublicRoute
  public void revokeTokenPair(RestRequest request, RestResponse response) {
    // R5 (JS-SEC-066): dispatched without the REST filters, audited by the service
    RestAuditCorrelation.run(request, () -> revokeTokenPairInScope(request, response));
  }

  private void revokeTokenPairInScope(RestRequest request, RestResponse response) {
    if (tokenService == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    if (rateLimited(request, response, TOKEN_RATE_LIMIT_SCOPE)) {
      return;
    }
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object refreshValue = body.get("refreshToken");
    if (!(refreshValue instanceof String refreshToken) || refreshToken.isBlank()) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    boolean revoked = tokenService.revoke(refreshToken);
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("revoked", revoked)));
  }

  private static Map<String, Object> tokenPairToJson(TokenService.TokenPair pair) {
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("subjectId", pair.subjectId().value());
    payload.put("accessToken", pair.accessToken());
    payload.put("accessExpiresAt", pair.accessExpiresAt().toString());
    payload.put("refreshToken", pair.refreshToken());
    payload.put("refreshExpiresAt", pair.refreshExpiresAt().toString());
    return payload;
  }

  /**
   * Generates a fresh 32-byte plain API key, hex-encoded
   * ({@code 64 chars}). Demo-only — production deployments would
   * sample from {@code SecureRandom} into a more compact alphabet
   * (URL-safe base64 etc) and might prefix a key-version segment
   * for rotation.
   */
  private static String generateApiKey() {
    byte[] bytes = new byte[32];
    new java.security.SecureRandom().nextBytes(bytes);
    return java.util.HexFormat.of().formatHex(bytes);
  }

  /**
   * V00.70 Phase-7a account-lifecycle — request a single-use
   * password-reset token for a known subject. The token reaches the account holder only
   * through the {@link eu.jsentinel.jcustos.accountlifecycle.JCustosNotificationSender}
   * the service is wired with - in the demo a logging outbox.
   * <p>
   * Unauthenticated endpoint. SB17 (CWE-799, CWE-640, CWE-770): only a
   * subject id that names an existing demo account reaches the service,
   * which is wired with a throttle ({@code RESET_REQUEST}, per subject and
   * per client address), so repeated requests cannot keep retiring the
   * link the owner holds or fill the token store with invented subjects.
   * An unknown subject, a throttled request and a full store all get the
   * same generic answer ({@code 200}, {@code subjectId} and
   * {@code status: accepted}). The service publishes a
   * {@code PasswordResetRequested} audit event for every issued link.
   * <p>
   * SB73, NB03 (CWE-640, CWE-200, CWE-203, CWE-770), since 00.85.00: an issued link gets the
   * same generic answer - until 00.84.30 it added the plain {@code token} and
   * {@code expiresAt}, so whoever knew a user name could reset that account's password.
   * Only the insecure development switch
   * {@value DemoRestServer#INSECURE_RESET_TOKEN_ECHO_PROPERTY}
   * ({@link #enableInsecureResetTokenEcho()}) brings the two fields back. A
   * {@code subjectId} longer than 256 characters or with a control character
   * is a {@code 400}, and the route counts against a per-address limit ({@code 429} with
   * {@code Retry-After}) in front of the service's own throttle.
   */
  @PublicRoute
  public void requestPasswordReset(RestRequest request, RestResponse response) {
    // R5 (JS-SEC-066): dispatched without the REST filters, audited by the service
    RestAuditCorrelation.run(request, () -> requestPasswordResetInScope(request, response));
  }

  private void requestPasswordResetInScope(RestRequest request, RestResponse response) {
    if (passwordResetService == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    if (rateLimited(request, response, RESET_REQUEST_RATE_LIMIT_SCOPE)) {
      return;
    }
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object subjectValue = body.get("subjectId");
    if (!(subjectValue instanceof String subjectId) || !wellFormedSubjectId(subjectId)) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("subjectId", subjectId);
    payload.put("status", "accepted");
    // SB17 (CWE-203): an unknown account ends here with the same answer and
    // without a store entry; a known one goes through the throttled service.
    if (userStore.findByUsername(subjectId).isPresent()) {
      String clientAddress = RestClientAddress.resolve(request).orElse(null);
      Result<PasswordResetService.IssuedToken, TokenRequestRefusal> issued =
          passwordResetService.request(SubjectId.of(subjectId), Duration.ofMinutes(15),
              clientAddress);
      // SB73, NB03 (CWE-640): the service has handed the token to the notification
      // sender - the account holder's channel. The caller gets it only behind the
      // insecure development switch.
      if (echoResetToken) {
        issued.peek(token -> {
          payload.put("token", token.plainToken());
          payload.put("expiresAt", token.record().expiresAt().toString());
        });
      }
    }
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  /**
   * V00.70 Phase-7a account-lifecycle — consume a previously
   * issued password-reset token. Returns 200 with the resolved
   * subjectId on success, 404 when the token is unknown / expired
   * / wrong tenant, 410 when the token has already been consumed.
   * Counted against its own per-address limit (SB73, since 00.85.00), so a throttled
   * request route does not keep the holder of a link from redeeming it.
   */
  @PublicRoute
  public void consumePasswordReset(RestRequest request, RestResponse response) {
    // R5 (JS-SEC-066): dispatched without the REST filters, audited by the service
    RestAuditCorrelation.run(request, () -> consumePasswordResetInScope(request, response));
  }

  private void consumePasswordResetInScope(RestRequest request, RestResponse response) {
    if (passwordResetService == null) {
      writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
      return;
    }
    if (rateLimited(request, response, RESET_CONSUME_RATE_LIMIT_SCOPE)) {
      return;
    }
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object tokenValue = body.get("token");
    if (!(tokenValue instanceof String token) || token.isBlank()) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    // First check validity — distinguishes "unknown" from "already
    // consumed" since consume() is idempotent on the unknown branch.
    Optional<PasswordResetTokenRecord> live = passwordResetService.validate(token);
    if (live.isEmpty()) {
      // Could be unknown, expired, or already consumed. The store
      // intentionally hides which to deny an enumeration oracle —
      // we still differentiate consume-twice via the consume call.
      Optional<PasswordResetTokenRecord> consumed = passwordResetService.consume(token);
      if (consumed.isEmpty()) {
        writeError(response, HttpStatus.NOT_FOUND);
        return;
      }
      // Race — became valid then consumed between validate + consume.
      Map<String, Object> payload = new LinkedHashMap<>();
      payload.put("subjectId", consumed.get().subjectId().value());
      response.status(HttpStatus.OK);
      response.body(DemoJson.encode(payload));
      return;
    }
    Optional<PasswordResetTokenRecord> consumed = passwordResetService.consume(token);
    if (consumed.isEmpty()) {
      // Already consumed between our validate() and our consume() —
      // surface 410 Gone so the caller can distinguish from "unknown".
      writeError(response, HttpStatus.GONE);
      return;
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("subjectId", consumed.get().subjectId().value());
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  /**
   * Combined documents inspector — exposes a JSON summary to any
   * subject with <em>either</em> {@code document:read} or
   * {@code document:create}. Demonstrates the V00.70 OR-semantics
   * {@code @RequiresAnyPermission} evaluator (vs the all-of
   * {@code @RequiresAllPermissions} / single-permission
   * {@code @RequiresPermission}).
   */
  @RequiresAnyPermission({"document:read", "document:create"})
  public void inspectDocuments(RestRequest request, RestResponse response) {
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of(
        "documentCount", documents.list().size(),
        "permissions", List.of("document:read", "document:create"),
        "semantics", "ANY")));
  }

  @RequiresPermission("document:read")
  public void listDocuments(RestRequest request, RestResponse response) {
    List<Map<String, Object>> docs = documents.list().stream()
        .map(DemoHandlers::documentToJson)
        .toList();
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("documents", docs)));
  }

  /**
   * {@code POST /api/documents}: creates a document from {@code {"title"}}. A missing or
   * blank title is a {@code 400}, and - SB74 - one longer than {@link #MAX_FIELD_LENGTH}
   * characters.
   */
  @RequiresPermission("document:create")
  public void createDocument(RestRequest request, RestResponse response) {
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object titleValue = body.get("title");
    // SB74 (CWE-770): at most MAX_FIELD_LENGTH characters
    if (!(titleValue instanceof String title) || title.isBlank()
        || title.length() > MAX_FIELD_LENGTH) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    DemoDocument created = documents.create(title);
    response.status(HttpStatus.CREATED);
    response.body(DemoJson.encode(documentToJson(created)));
  }

  @RequiresPermission("document:delete")
  public void deleteDocument(RestRequest request, RestResponse response) {
    String path = request.path();
    String prefix = DemoEndpoints.DOCUMENT_BY_ID;
    if (!path.startsWith(prefix)) {
      writeError(response, HttpStatus.NOT_FOUND);
      return;
    }
    long id;
    try {
      id = Long.parseLong(path.substring(prefix.length()));
    } catch (NumberFormatException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    if (!documents.delete(id)) {
      writeError(response, HttpStatus.NOT_FOUND);
      return;
    }
    response.status(HttpStatus.NO_CONTENT);
    response.body("");
  }

  @RequiresPermission("admin:access")
  public void adminStatus(RestRequest request, RestResponse response) {
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("status", "ok", "message", "Admin endpoint executed.")));
  }

  /**
   * Returns every registered user with {@code username}, {@code displayName}
   * and current {@code role}. Backs the rest-client Role-Admin view.
   */
  @RequiresPermission("admin:roles")
  public void listUsers(RestRequest request, RestResponse response) {
    List<Map<String, Object>> users = userStore.listAll().stream()
        .map(DemoHandlers::userToJson)
        .toList();
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("users", users)));
  }

  /**
   * Replaces the role of {@code /api/admin/users/{username}}. Body shape:
   * {@code {"role":"ROLE_EDITOR"}}. Returns the updated user; emits
   * {@code RoleRevoked} (old role) + {@code RoleAssigned} (new role) audit
   * events when a real change is applied.
   * <p>
   * A real change ends the user's rights on both ways in (SB32, CWE-613, CWE-269): it bumps
   * the security version - bearer tokens and API keys of the user are refused with
   * {@code 401 SessionStale} from then on - and revokes the API keys held by the user, its
   * refresh tokens and password-reset links; when the new role lacks {@code admin:roles},
   * also every key the user is accountable for as its issuer.
   * <p>
   * The last administrator cannot lose {@code ROLE_ADMIN} (SL076, sibling of JS-SEC-132,
   * CWE-269): the store refuses atomically, the answer is {@code 409} with
   * {@value #LAST_ADMINISTRATOR_ROLE_MESSAGE}, and neither the version is bumped nor anything
   * revoked. An unknown user is answered {@code 404}.
   */
  @RequiresPermission("admin:roles")
  public void setUserRole(RestRequest request, RestResponse response) {
    String path = request.path();
    String prefix = DemoEndpoints.ADMIN_USER_BY_NAME;
    if (!path.startsWith(prefix) || path.length() <= prefix.length()) {
      writeError(response, HttpStatus.NOT_FOUND);
      return;
    }
    String username = path.substring(prefix.length());

    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object roleValue = body.get("role");
    if (!(roleValue instanceof String roleName)) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    DemoRole role;
    try {
      role = DemoRole.valueOf(roleName);
    } catch (IllegalArgumentException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }

    Result<DemoUserStore.RoleChange, DemoUserStoreError> outcome =
        userStore.setRole(username, role, callerName(request));
    if (outcome.isFailure()) {
      // SL076: refused before anything is bumped or revoked
      refuseAccountChange(response, outcome.fold(ignored -> null, error -> error),
          LAST_ADMINISTRATOR_ROLE_MESSAGE);
      return;
    }
    DemoUserStore.RoleChange change = outcome.fold(c -> c, ignored -> null);
    boolean changed = change.changed();
    if (changed) {
      bumpJCustosVersion(username);
      revokeCredentialArtifacts(username, !permissionsOf(role).contains(
          DemoPermission.ADMIN_ROLES.permissionName()), callerName(request));
    }
    Map<String, Object> payload = new LinkedHashMap<>(userToJson(change.user()));
    payload.put("changed", changed);
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  /**
   * Bumps {@code username}'s {@link JCustosVersion} so any
   * already-issued tokens drift on the next request and
   * {@link eu.jsentinel.jcustos.rest.RestJCustosVersionFilter}
   * refuses them with {@code 401 + WWW-Authenticate: SessionStale}.
   */
  private void bumpJCustosVersion(String username) {
    securityVersionStore.increment(new JCustosVersionKey(
        TenantId.DEFAULT, SubjectId.of(username)));
  }

  /**
   * Revokes the credential artefacts of {@code username} that outlive a version bump
   * (SB32, CWE-613, CWE-269): the API keys held by the account, its refresh tokens and
   * password-reset links, and - when {@code issuerRightsLost} - every API key the account
   * is accountable for as its issuer. Each store is optional in the demo's wiring; a missing
   * one is skipped.
   *
   * @param username         the account whose rights were withdrawn
   * @param issuerRightsLost {@code true} when the account was deleted or lost
   *                         {@code admin:roles}
   * @param actor            the administrator whose request withdrew the rights; may be
   *                         {@code null}
   */
  private void revokeCredentialArtifacts(String username, boolean issuerRightsLost,
                                         String actor) {
    Instant now = Instant.now(Clock.systemUTC());
    SubjectId subject = SubjectId.of(username);
    // SL073: every key revoked here is published as ApiKeyRevoked, with its reason and actor
    int keys = apiKeyStore == null ? 0 : DemoApiKeyIndex.revokeHeldBy(apiKeyStore, subject, now,
        actor, ApiKeyRevoked.Reason.SUBJECT_REMOVED);
    if (issuerRightsLost) {
      keys += apiKeyIndex().map(index -> index.revokeAccountableTo(username, now, actor,
          ApiKeyRevoked.Reason.ISSUER_RIGHTS_LOST)).orElse(0);
    }
    int refreshTokens = tokenService == null ? 0 : tokenService.revokeAll(subject);
    int resetLinks = passwordResetService == null ? 0 : passwordResetService.revokeAll(subject);
    HasLogger.staticLogger().info(
        "Rights of {} withdrawn: {} API keys, {} refresh tokens, {} reset links revoked",
        username, keys, refreshTokens, resetLinks);
  }

  private Set<PermissionName> permissionsOf(DemoRole role) {
    DemoRolePermissionMapping mapping = subjectResolver == null
        ? new DemoRolePermissionMapping()
        : subjectResolver.mapping();
    return mapping.permissionsFor(role.roleName());
  }

  /**
   * SL076: {@code 404} for an unknown account, {@code 409} with a neutral message for the last
   * administrator. The message is plain text, as every other refusal of the demo
   * ({@link #writeError}); the finding suggested a JSON body {@code {"error":"..."}}, which the
   * demo would only adopt together with its other error bodies.
   */
  private static void refuseAccountChange(RestResponse response, DemoUserStoreError error,
                                          String lastAdministratorMessage) {
    if (error == DemoUserStoreError.LAST_ADMINISTRATOR) {
      response.status(HttpStatus.CONFLICT);
      response.body(lastAdministratorMessage);
    } else {
      writeError(response, HttpStatus.NOT_FOUND);
    }
  }

  private static Map<String, Object> userToJson(DemoUser user) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("username", user.username());
    map.put("displayName", user.displayName());
    map.put("role", user.role().name());
    return map;
  }

  /**
   * Creates a new user. Body shape:
   * {@code {"username","password","displayName?","role"}}.
   * Returns {@code 201} + the new user JSON, {@code 409} if the username
   * already exists - since 00.87.00 compared without regard to case (SL097) - {@code 400} for
   * malformed body or unknown role, and - SB74 - for a user
   * name or display name longer than {@link #MAX_FIELD_LENGTH} characters or a user name with
   * a control character.
   * <p>
   * SL097, SL112 (since 00.87.00): also {@code 400}, with the generic body of every other
   * refusal, for a user name outside {@link UsernameRule} ({@code [A-Za-z0-9._-]}, 1 to 64
   * characters) and a password the {@linkplain #usePasswordPolicy password policy} refuses -
   * checked before the compromised-password lookup.
   * Emits {@link eu.jsentinel.jcustos.audit.UserCreated}.
   */
  @RequiresPermission("admin:roles")
  public void createUser(RestRequest request, RestResponse response) {
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(requireBody(request));
    } catch (RuntimeException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    Object usernameValue = body.get("username");
    Object passwordValue = body.get("password");
    Object roleValue = body.get("role");
    Object displayNameValue = body.get("displayName");
    if (!(usernameValue instanceof String username) || username.isBlank()
        || !(passwordValue instanceof String password) || password.isEmpty()
        || !(roleValue instanceof String roleName)) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    // SB74 (CWE-770): bounded user and display names
    if (!boundedName(username)
        || (displayNameValue instanceof String named && named.length() > MAX_FIELD_LENGTH)) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    // SL097, SL112 (CWE-20, CWE-116): the bootstrap's name rule - no white space, no case
    // twin of an existing name (the store), nothing that is a delimiter in a URI path
    if (!UsernameRule.isValid(username)) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    // SL097 (CWE-521): the bootstrap's password policy; the reason is not echoed (CWE-209)
    if (!passwordPolicy.validate(password.toCharArray()).valid()) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    DemoRole role;
    try {
      role = DemoRole.valueOf(roleName);
    } catch (IllegalArgumentException e) {
      writeError(response, HttpStatus.BAD_REQUEST);
      return;
    }
    String displayName = displayNameValue instanceof String s && !s.isBlank() ? s : username;

    if (compromisedPolicy.checkOnSetOrChange()
        && !(compromisedChecker instanceof NoOpCompromisedPasswordChecker)) {
      CompromisedPasswordResult check = compromisedChecker.check(
          SecretValue.ofString(password));
      if (check instanceof CompromisedPasswordResult.Pwned) {
        // Generic perimeter message — CWE-209: do not echo which
        // dictionary or count matched.
        writeError(response, HttpStatus.BAD_REQUEST);
        return;
      }
      if (check instanceof CompromisedPasswordResult.CheckFailed
          && compromisedPolicy.onFailure() == CheckFailurePolicy.BLOCK) {
        writeError(response, HttpStatus.SERVICE_UNAVAILABLE);
        return;
      }
    }

    DemoUser created;
    try {
      // SL113 (CWE-778): the acting administrator is audited as createdBy
      created = userStore.create(username, password, displayName, role, callerName(request));
    } catch (IllegalStateException duplicate) {
      writeError(response, HttpStatus.CONFLICT);
      return;
    }
    response.status(HttpStatus.CREATED);
    response.body(DemoJson.encode(userToJson(created)));
  }

  /**
   * Removes the user identified by {@code /api/admin/users/{username}}.
   * Returns {@code 204} on success, {@code 404} if unknown, {@code 409} for the last
   * administrator.
   * Emits {@link eu.jsentinel.jcustos.audit.UserDeleted}.
   * <p>
   * The deletion ends the user's access on both ways in (SB32, CWE-613, CWE-269): it bumps
   * the security version, revokes the API keys held by the user and every key the user is
   * accountable for as its issuer, its refresh tokens and password-reset links, and removes
   * the documents the user owned, so that a later account of the same name inherits neither
   * keys nor documents.
   * <p>
   * The last administrator cannot be deleted (SL076, sibling of JS-SEC-132, CWE-269): nothing
   * could administer the demo afterwards, and the bootstrap token of a running instance is
   * spent. The store refuses atomically, the answer is {@code 409} with
   * {@value #LAST_ADMINISTRATOR_DELETE_MESSAGE}, and nothing is bumped, revoked or removed.
   */
  @RequiresPermission("admin:roles")
  public void deleteUser(RestRequest request, RestResponse response) {
    String path = request.path();
    String prefix = DemoEndpoints.ADMIN_USER_BY_NAME;
    if (!path.startsWith(prefix) || path.length() <= prefix.length()) {
      writeError(response, HttpStatus.NOT_FOUND);
      return;
    }
    String username = path.substring(prefix.length());
    Result<DemoUser, DemoUserStoreError> removed =
        userStore.deleteUser(username, callerName(request));
    if (removed.isFailure()) {
      // SL076: refused before anything is bumped, revoked or removed
      refuseAccountChange(response, removed.fold(ignored -> null, error -> error),
          LAST_ADMINISTRATOR_DELETE_MESSAGE);
      return;
    }
    bumpJCustosVersion(username);
    revokeCredentialArtifacts(username, true, callerName(request));
    if (ownedDocumentStore != null) {
      ownedDocumentStore.removeByOwner(username);
    }
    response.status(HttpStatus.NO_CONTENT);
    response.body("");
  }

  /**
   * Returns the recent audit events from the backend's
   * {@code RingBufferAuditSink}. Optional query parameters:
   * <ul>
   *   <li>{@code type} — exact {@code AuditEvent} subtype short name
   *       (e.g. {@code LoginSucceeded}, {@code AccessDenied})</li>
   *   <li>{@code subject} — exact subject id / username</li>
   * </ul>
   * Newest first. Symmetric to the Vaadin {@code /audit}-route.
   */
  @RequiresPermission("audit:read")
  public void auditEvents(RestRequest request, RestResponse response) {
    String typeParam = request.queryParameters().get("type");
    String subjectParam = request.queryParameters().get("subject");
    if (subjectParam != null && subjectParam.isBlank()) {
      subjectParam = null;
    }

    AuditQuery query = new AuditQuery(
        Set.of(),
        subjectParam,
        null, null, 0);

    List<AuditEvent> all = JCustosServiceResolver.securityAuditService().query(query);
    List<AuditEvent> filtered = typeParam == null || typeParam.isBlank()
        ? all
        : all.stream()
            .filter(e -> e.getClass().getSimpleName().equals(typeParam))
            .toList();

    // newest first
    List<Map<String, Object>> events = new ArrayList<>(filtered.size());
    for (int i = filtered.size() - 1; i >= 0; i--) {
      events.add(auditEventToJson(filtered.get(i)));
    }

    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(Map.of("events", events)));
  }

  private static Map<String, Object> auditEventToJson(AuditEvent event) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("type", event.getClass().getSimpleName());
    map.put("timestamp", event.timestamp().toString());
    switch (event) {
      case LoginSucceeded e -> {
        map.put("username", e.username());
        map.put("clientAddress", e.clientAddress());
        map.put("sessionId", e.sessionId());
      }
      case eu.jsentinel.jcustos.audit.LoginFailed e -> {
        map.put("username", e.username());
        map.put("clientAddress", e.clientAddress());
        map.put("reason", e.reason());
      }
      case eu.jsentinel.jcustos.audit.LogoutPerformed e -> {
        map.put("subjectId", e.subjectId());
        map.put("sessionId", e.sessionId());
        map.put("scope", e.scope().name());
      }
      case eu.jsentinel.jcustos.audit.LogoutIncomplete e -> {
        map.put("subjectId", e.subjectId());
        map.put("sessionId", e.sessionId());
        map.put("scope", e.scope().name());
        map.put("failedListeners", e.failedListeners());
      }
      case eu.jsentinel.jcustos.audit.AccessGranted e -> {
        map.put("subjectId", e.subjectId());
        map.put("route", e.route());
      }
      case eu.jsentinel.jcustos.audit.AccessDenied e -> {
        map.put("subjectId", e.subjectId());
        map.put("route", e.route());
        map.put("reason", e.reason());
      }
      case eu.jsentinel.jcustos.audit.ActionDenied e -> {
        map.put("subjectId", e.subjectId());
        map.put("action", e.action());
      }
      case eu.jsentinel.jcustos.audit.BruteForceLimitReached e -> {
        map.put("username", e.username());
        map.put("clientAddress", e.clientAddress());
        map.put("failedAttempts", e.failedAttempts());
        map.put("lockoutSeconds", e.lockoutDuration().toSeconds());
      }
      case eu.jsentinel.jcustos.audit.SessionCreated e -> {
        map.put("subjectId", e.subjectId());
        map.put("sessionId", e.sessionId());
      }
      case eu.jsentinel.jcustos.audit.SessionExpired e -> {
        map.put("subjectId", e.subjectId());
        map.put("sessionId", e.sessionId());
        map.put("reason", e.reason());
      }
      case eu.jsentinel.jcustos.audit.SessionInvalidated e -> {
        map.put("subjectId", e.subjectId());
        map.put("sessionId", e.sessionId());
        map.put("reason", e.reason());
      }
      case eu.jsentinel.jcustos.audit.RoleAssigned e -> {
        map.put("subjectId", e.subjectId());
        map.put("role", e.role());
        map.put("assignedBy", e.assignedBy());
      }
      case eu.jsentinel.jcustos.audit.RoleRevoked e -> {
        map.put("subjectId", e.subjectId());
        map.put("role", e.role());
        map.put("revokedBy", e.revokedBy());
      }
      case eu.jsentinel.jcustos.audit.BootstrapAdminCreated e -> {
        map.put("username", e.username());
        map.put("clientAddress", e.clientAddress());
      }
      case eu.jsentinel.jcustos.audit.BootstrapTokenRejected e -> {
        map.put("reason", e.reason());
        map.put("clientAddress", e.clientAddress());
      }
      case eu.jsentinel.jcustos.audit.BootstrapStateReset e -> {
        map.put("tenant", e.tenant());
        map.put("recordRemoved", e.recordRemoved());
      }
      case eu.jsentinel.jcustos.audit.BootstrapSetupRejected e -> {
        map.put("reason", e.reason());
        map.put("clientAddress", e.clientAddress());
      }
      case eu.jsentinel.jcustos.audit.BootstrapTokenDiscarded e -> map.put("reason", e.reason());
      case eu.jsentinel.jcustos.audit.UserCreated e -> {
        map.put("username", e.username());
        map.put("role", e.role());
        map.put("createdBy", e.createdBy());
      }
      case eu.jsentinel.jcustos.audit.UserDeleted e -> {
        map.put("username", e.username());
        map.put("deletedBy", e.deletedBy());
      }
      case eu.jsentinel.jcustos.audit.PolicyEvaluated e -> {
        map.put("subjectId", e.subjectId());
        map.put("policyName", e.policyName());
        map.put("decision", e.decision());
        map.put("reason", e.reason());
      }
      case eu.jsentinel.jcustos.audit.StepUpChallenged e -> {
        map.put("subjectId", e.subjectId());
        map.put("route", e.route());
        map.put("method", e.method());
        map.put("reason", e.reason());
      }
      case eu.jsentinel.jcustos.audit.SessionStale e -> {
        map.put("subjectId", e.subjectId());
        map.put("sessionId", e.sessionId());
        map.put("route", e.route());
        map.put("snapshotVersion", e.snapshotVersion());
        map.put("currentVersion", e.currentVersion());
      }
      case eu.jsentinel.jcustos.audit.PasswordResetRequested e -> {
        map.put("subjectId", e.subjectId());
        map.put("tokenHash", e.tokenHash());
      }
      case eu.jsentinel.jcustos.audit.PasswordResetCompleted e -> {
        map.put("subjectId", e.subjectId());
        map.put("tokenHash", e.tokenHash());
      }
      case eu.jsentinel.jcustos.audit.PasswordResetRejected e -> {
        map.put("subjectId", e.subjectId());
        map.put("selector", e.selector());
        map.put("reason", e.reason().name());
        map.put("refusals", e.refusals());
      }
      case eu.jsentinel.jcustos.audit.PasswordChanged e -> map.put("subjectId", e.subjectId());
      case eu.jsentinel.jcustos.audit.PasswordChangeRejected e -> {
        map.put("subjectId", e.subjectId());
        map.put("reason", e.reason().name());
        if (e.violation() != null) {
          map.put("violation", e.violation().name());
        }
      }
      case eu.jsentinel.jcustos.audit.CompromisedPasswordCheckFailed e -> {
        map.put("subjectId", e.subjectId());
        map.put("reason", e.reason().name());
        map.put("policy", e.policy().name());
        map.put("checker", e.checker());
        map.put("accepted", e.accepted());
      }
      case eu.jsentinel.jcustos.audit.EmailVerificationRequested e -> {
        map.put("subjectId", e.subjectId());
        map.put("email", e.email());
        map.put("tokenHash", e.tokenHash());
      }
      case eu.jsentinel.jcustos.audit.EmailVerified e -> {
        map.put("subjectId", e.subjectId());
        map.put("email", e.email());
        map.put("tokenHash", e.tokenHash());
      }
      case eu.jsentinel.jcustos.audit.EmailVerificationRejected e -> {
        map.put("subjectId", e.subjectId());
        map.put("tokenHash", e.tokenHash());
        map.put("reason", e.reason().name());
        map.put("refusals", e.refusals());
      }
      case eu.jsentinel.jcustos.audit.ApiKeyUsed e -> {
        map.put("subjectId", e.subjectId());
        map.put("keyName", e.keyName());
        map.put("keyHash", e.keyHash());
      }
      case eu.jsentinel.jcustos.audit.ApiKeyDenied e -> {
        map.put("subjectId", e.subjectId());
        map.put("keyHash", e.keyHash());
        map.put("reason", e.reason());
      }
      case eu.jsentinel.jcustos.audit.ApiKeyIssued e -> {
        map.put("subjectId", e.subjectId());
        map.put("keyName", e.keyName());
        map.put("keyHashPrefix", e.keyHashPrefix());
        map.put("scopes", e.scopes());
        map.put("expiresAt", e.expiresAt() == null ? null : e.expiresAt().toString());
        map.put("issuedBy", e.issuedBy());
      }
      case eu.jsentinel.jcustos.audit.ApiKeyRevoked e -> {
        map.put("subjectId", e.subjectId());
        map.put("keyName", e.keyName());
        map.put("keyHashPrefix", e.keyHashPrefix());
        map.put("reason", e.reason().name());
        map.put("revokedBy", e.revokedBy());
      }
      case eu.jsentinel.jcustos.audit.TokenRotated e -> {
        map.put("subjectId", e.subjectId());
        map.put("oldHash", e.oldHash());
        map.put("newHash", e.newHash());
      }
      case eu.jsentinel.jcustos.audit.RateLimitExceeded e -> {
        map.put("scope", e.scope());
        map.put("subjectId", e.subjectId());
        map.put("limit", e.limit());
        map.put("windowSeconds", e.window().toSeconds());
        map.put("eventsInWindow", e.eventsInWindow());
      }
      case eu.jsentinel.jcustos.audit.CredentialVerificationSucceeded e -> {
        map.put("username", e.username());
        map.put("clientAddress", e.clientAddress());
        map.put("algorithm", e.algorithm());
        map.put("providerId", e.providerId());
        map.put("policyVersion", e.policyVersion());
        map.put("pepperKeyIdPresent", e.pepperKeyIdPresent());
        map.put("rehashRequired", e.rehashRequired());
      }
      case eu.jsentinel.jcustos.audit.CredentialVerificationFailed e -> {
        map.put("username", e.username());
        map.put("clientAddress", e.clientAddress());
        map.put("internalAuditEventType", e.internalAuditEventType().name());
      }
      case eu.jsentinel.jcustos.audit.CredentialRehashed e -> {
        map.put("username", e.username());
        map.put("fromAlgorithm", e.fromAlgorithm());
        map.put("toAlgorithm", e.toAlgorithm());
        map.put("reason", e.reason().name());
        map.put("targetPolicyVersion", e.targetPolicyVersion());
      }
      case eu.jsentinel.jcustos.audit.CredentialStatusChanged e -> {
        map.put("username", e.username());
        map.put("fromStatus", e.fromStatus().name());
        map.put("toStatus", e.toStatus().name());
        map.put("reason", e.reason());
      }
      // SL037: the summary of an emergency mass status change
      case eu.jsentinel.jcustos.audit.CredentialMassStatusChanged e -> {
        map.put("incidentId", e.incidentId());
        map.put("reason", e.reason());
        map.put("authorisedBy", e.authorisedBy());
        map.put("effectiveFrom", e.effectiveFrom().toString());
        map.put("effectiveTo", e.effectiveTo().toString());
        map.put("toStatus", e.targetStatus().name());
        map.put("changed", e.changed());
        map.put("alreadyAtTarget", e.alreadyAtTarget());
        map.put("notFound", e.notFound());
        map.put("stale", e.stale());
        map.put("rotationRequired", e.rotationRequired());
        map.put("auditFailures", e.auditFailures());
        map.put("revocationFailures", e.revocationFailures());
      }
      // 00.86.00: security keys, TOTP, recovery codes, enrolment links, step-up, bridge;
      // the records list their own fields in a fixed order
      case eu.jsentinel.jcustos.audit.MultiFactorAuditEvent e -> {
        map.put("subjectId", e.subjectId());
        e.auditFields().forEach((key, value) -> {
          if (!"subject".equals(key)) {
            map.put(key, value);
          }
        });
      }
    }
    return map;
  }

  private static Map<String, Object> documentToJson(DemoDocument doc) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("id", doc.id());
    map.put("title", doc.title());
    return map;
  }

  private static Map<String, Object> descriptorToJson(SecuredOperationDescriptor descriptor) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("id", descriptor.id());
    map.put("label", descriptor.label());
    map.put("description", descriptor.description());
    map.put("method", descriptor.attributes().get(DemoOperationRegistry.ATTR_HTTP_METHOD));
    map.put("path", descriptor.attributes().get(DemoOperationRegistry.ATTR_HTTP_PATH));
    return map;
  }

  private static void writeError(RestResponse response, int status, String message) {
    response.status(status);
    response.body(message);
  }

  /**
   * Typed convenience overload — body defaults to the
   * {@link HttpStatus#reason() RFC reason phrase}, status to
   * {@link HttpStatus#code() the numeric code}. Preferred for new
   * code per the {@code HttpStatus} discipline.
   */
  private static void writeError(RestResponse response, HttpStatus status) {
    response.status(status);
    response.body(status.reason());
  }

  /**
   * SB73 (CWE-770): counts {@code request} against the per-address limit of a public route
   * and writes {@code 429} with {@code Retry-After} when the limit refuses it.
   *
   * @return {@code true} when the request was refused and the answer written
   */
  private boolean rateLimited(RestRequest request, RestResponse response, String scope) {
    if (publicEndpointRateLimit == null) {
      return false;
    }
    String clientAddress = RestClientAddress.resolve(request).orElse("unknown");
    return RestRateLimit.respond(publicEndpointRateLimit.tryAcquire(
        new RateLimitKey(TenantId.DEFAULT, scope + clientAddress)), response);
  }

  /**
   * SB73 (CWE-770): a subject id the public routes pass on - not blank, at most
   * {@link #MAX_SUBJECT_ID_LENGTH} characters, no control character.
   */
  static boolean wellFormedSubjectId(String subjectId) {
    return !subjectId.isBlank()
        && subjectId.length() <= MAX_SUBJECT_ID_LENGTH
        && subjectId.chars().noneMatch(Character::isISOControl);
  }

  /**
   * SB74 (CWE-770, CWE-117): a user name the handlers pass on - at most
   * {@link #MAX_FIELD_LENGTH} characters, no control character.
   */
  static boolean boundedName(String username) {
    return username.length() <= MAX_FIELD_LENGTH
        && username.chars().noneMatch(Character::isISOControl);
  }

  private static String requireBody(RestRequest request) {
    if (request instanceof BodyRestRequest body) return body.bodyAsUtf8();
    throw new IllegalArgumentException("body required");
  }

  private static RestRequest withAuth(RestRequest request, String token) {
    Map<String, String> headers = new LinkedHashMap<>(request.headers());
    headers.put("Authorization", "Bearer " + token);
    byte[] body = request instanceof BodyRestRequest existing ? existing.bodyBytes() : new byte[0];
    return new DemoHttpRequest(
        request.method(),
        request.path(),
        headers,
        request.queryParameters(),
        body);
  }
}
