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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.UnlockError;
import eu.jsentinel.jcustos.bruteforce.UnlockOutcome;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * A REST handler that lets an operator see and lift login lockouts (SB07, CWE-645) - the REST
 * counterpart of the Vaadin {@code LockoutManagementView}.
 *
 * <p>Whoever knows a user name can lock that account through the login throttle, from any
 * address, and keep it locked with a handful of requests; a successful login never lifts a
 * lockout in force. A {@code RestSecurity.bootstrap()} application mounts this handler at a
 * path of its choosing, for example {@code /admin/lockouts}, and an operator lifts the lockout
 * with one request - no code of its own, no restart.
 *
 * <p><strong>Protocol.</strong> All parameters are query parameters; each may appear once.
 * <ul>
 *   <li>{@code GET} - the lockouts in force as a JSON array, soonest end first; {@code limit}
 *       caps the list (default {@value #DEFAULT_LIMIT}, at most {@value #MAX_LIMIT}). With
 *       {@code user} (and optionally {@code tenant}) the array holds the lockout of that account
 *       only, or nothing.</li>
 *   <li>{@code POST} with {@code user} - lifts the lockout of that account from every address
 *       ({@link LoginAttemptAdministration#unlock}); with {@code address} - lifts the lockout of
 *       that address or address bucket ({@link LoginAttemptAdministration#unlockAddress}), for
 *       example the {@code 2001:db8:1:2::/64} a {@code GET} listed. Exactly one of the two;
 *       {@code tenant} is optional. The answer is the {@link UnlockOutcome} as a JSON object.</li>
 *   <li>Any other method - {@link HttpStatus#METHOD_NOT_ALLOWED} with {@code Allow: GET, POST}.</li>
 * </ul>
 *
 * <p><strong>Sign-in paths (since 00.86.00, WebAuthn-6).</strong> Every listed lockout carries
 * {@code "path"} - the {@link SignInPath#code()} of the path whose counter is locked - and every
 * unlock outcome {@code "paths"}, the codes of the paths it lifted. The optional query parameter
 * {@code path} ({@code password}, {@code security-key}, {@code totp}, {@code recovery-code},
 * {@code enrolment-link}) narrows a request to one path: a {@code GET} lists that path's lockouts
 * only ({@link LoginAttemptAdministration#lockouts(SignInPath, int)}, so the {@code limit} is
 * that path's and lockouts of other paths cannot crowd it out), a {@code POST} lifts that path
 * only. Without {@code path} a {@code GET} with {@code user}
 * lists the account's lockouts on every path ({@link LoginAttemptAdministration#lockoutsOf}),
 * and a {@code POST} lifts every path the administration counts. Mounted over the combined
 * administration of {@code SignInPathPolicies.administration()} the handler therefore serves
 * every path; over the administration of one password policy it answers as before, apart from
 * the additional fields, and a {@code path} other than {@code password} finds no lockout and is
 * refused for an unlock with {@code lockout/invalid-target}. An unknown {@code path} is
 * {@value #CODE_INVALID_REQUEST}.
 * A refused request is answered with a JSON object {@code {"code": ..., "message": ...}}: the
 * codes of {@link UnlockError} - {@code lockout/invalid-target} and
 * {@code lockout/foreign-tenant} as {@link HttpStatus#BAD_REQUEST} and
 * {@link HttpStatus#NOT_FOUND}, {@value #CODE_TENANT_MISMATCH} and {@value #CODE_TENANT_UNRESOLVED}
 * as {@link HttpStatus#FORBIDDEN}, {@code lockout/missing-actor} as
 * {@link HttpStatus#UNAUTHORIZED}, {@code lockout/store-failed} as
 * {@link HttpStatus#SERVICE_UNAVAILABLE} - and {@value #CODE_INVALID_REQUEST} as
 * {@link HttpStatus#BAD_REQUEST} for a malformed request. Every answer carries
 * {@code Cache-Control: no-store}.
 *
 * <p><strong>Authorisation.</strong> The class carries
 * {@code @RequiresPermission(LoginAttemptAdministration.PERMISSION)}, and the handler does not
 * check the caller itself: mount it through {@link #guardedBy(RestAuthorizationFilter)}, which
 * runs every request through the filter with this class as the secured element. Without
 * {@value LoginAttemptAdministration#PERMISSION} the filter answers
 * {@link HttpStatus#FORBIDDEN} (or {@link HttpStatus#UNAUTHORIZED} without a subject) and the
 * handler does not run. A {@code POST} changes state; behind a cookie-based session install the
 * {@link RestOriginGuard} as well (CSRF, CWE-352).
 *
 * <p><strong>Tenant scope (since 00.87.00, SC013, CWE-639, CWE-668).</strong> The permission
 * names no tenant, so the handler keeps the caller to a tenant itself:
 * <ul>
 *   <li>{@link #RestLockoutAdministrationHandler(LoginAttemptAdministration, RestSubjectResolver,
 *       RestTenantResolver)} - the tenant the {@link RestTenantResolver} names for the caller of
 *       the request. A {@code GET} lists the lockouts of that tenant only
 *       ({@link LoginAttemptAdministration#lockouts(TenantId, int)}), a request without
 *       {@code tenant} acts in it, and a {@code tenant} parameter that names another tenant is
 *       refused with {@link HttpStatus#FORBIDDEN} and {@value #CODE_TENANT_MISMATCH}. When the
 *       caller's tenant cannot be established, and when the resolver names
 *       {@link TenantId#DEFAULT} - the tenant of an unmapped user, which counts as unknown as in
 *       {@code JCustosPolicies.sameTenant} (SB69) - the request is refused with
 *       {@value #CODE_TENANT_UNRESOLVED} (fail closed). Without the second rule an unmapped
 *       administrator would reach the default tenant and, over a policy that keeps one counter
 *       for all tenants, the address lockouts of every tenant. An administration that does not
 *       {@link LoginAttemptAdministration#separatesTenants() separate the tenants} is therefore
 *       refused to every caller of this scope. Every refusal is audited as
 *       {@code AccessDenied} with {@value #REASON_TENANT_MISMATCH} or
 *       {@value #REASON_TENANT_UNRESOLVED}.</li>
 *   <li>{@link #RestLockoutAdministrationHandler(LoginAttemptAdministration, RestSubjectResolver)}
 *       - the explicit single-tenant scope, the counterpart of
 *       {@code JCustosPolicies.sameTenantAllowingDefault}: every caller acts in
 *       {@link TenantId#DEFAULT}, which this scope alone accepts. Right for a single-tenant
 *       installation, where nothing changes; never mount it in a multi-tenant one, where it
 *       reaches the default tenant and, over a tenant-blind policy, the counters of every
 *       tenant.</li>
 *   <li>{@link #allTenants(LoginAttemptAdministration, RestSubjectResolver)} - the explicit
 *       choice of an operator console that manages every tenant: a {@code GET} without
 *       {@code tenant} lists the lockouts of every tenant, and {@code tenant} picks any tenant.
 *       This was the behaviour of every handler until 00.86.00.</li>
 * </ul>
 * An address counter belongs to the tenant it is listed under; the shipped policies refuse to
 * lift it for another tenant ({@code lockout/foreign-tenant}).
 *
 * <p><strong>Attribution and audit.</strong> The unlock is attributed to the subject id the
 * subject resolver reports for the request; the policy audits it as {@code RoleRevoked} with
 * that id as {@code revokedBy} (decision {@code b780bf50}). Without a resolvable subject the
 * policy refuses the unlock.
 *
 * <pre>{@code
 *   RestSubjectResolver subjects = ...;
 *   RestTenantResolver tenants = RestTenantResolver.of(request -> users.of(request), subjectIds);
 *   RestHandler lockouts = new RestLockoutAdministrationHandler(
 *           LoginAttemptAdministration.of(JCustosServiceResolver.loginAttemptPolicy()).orElseThrow(),
 *           subjects, tenants)
 *       .guardedBy(new RestAuthorizationFilter(subjects));
 *   router.mount("/admin/lockouts", lockouts);
 * }</pre>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
@RequiresPermission(LoginAttemptAdministration.PERMISSION)
public final class RestLockoutAdministrationHandler implements RestHandler, HasLogger {

  /** Entries a {@code GET} lists without a {@code limit}: {@value}. */
  public static final int DEFAULT_LIMIT = 100;

  /** The most entries a {@code GET} lists; a larger {@code limit} is capped: {@value}. */
  public static final int MAX_LIMIT = 500;

  /** Query parameter: the user name to look up or unlock. */
  public static final String PARAM_USER = "user";
  /** Query parameter: the address or address bucket to unlock. */
  public static final String PARAM_ADDRESS = "address";
  /**
   * Query parameter: the tenant. Absent, it means the caller's tenant in a tenant scope; under
   * {@link #allTenants} it means {@link TenantId#DEFAULT} for a lookup or an unlock, and every
   * tenant for a {@code GET} that lists without {@code user}.
   */
  public static final String PARAM_TENANT = "tenant";
  /** Query parameter: the most entries a {@code GET} lists. */
  public static final String PARAM_LIMIT = "limit";
  /**
   * Query parameter: the sign-in path ({@link SignInPath#code()}) a request is narrowed to;
   * absent means every path.
   *
   * @since 00.86.00
   */
  public static final String PARAM_PATH = "path";

  /** Error code of a malformed request: {@value}. */
  public static final String CODE_INVALID_REQUEST = "lockout/invalid-request";
  /** Error code of a method other than {@code GET} and {@code POST}: {@value}. */
  public static final String CODE_METHOD_NOT_ALLOWED = "lockout/method-not-allowed";
  /**
   * Error code of a request for another tenant than the caller's (SC013): {@value}.
   *
   * @since 00.87.00
   */
  public static final String CODE_TENANT_MISMATCH = "lockout/tenant-mismatch";
  /**
   * Error code of a request whose caller's tenant cannot be established, or is
   * {@link TenantId#DEFAULT} in a {@link RestTenantResolver} scope (SC013, SB69): {@value}.
   *
   * @since 00.87.00
   */
  public static final String CODE_TENANT_UNRESOLVED = "lockout/tenant-unresolved";
  /**
   * Audit reason of a request refused with {@value #CODE_TENANT_MISMATCH}: {@value}.
   *
   * @since 00.87.00
   */
  public static final String REASON_TENANT_MISMATCH = "lockout-administration:tenant-mismatch";
  /**
   * Audit reason of a request refused with {@value #CODE_TENANT_UNRESOLVED}: {@value}.
   *
   * @since 00.87.00
   */
  public static final String REASON_TENANT_UNRESOLVED = "lockout-administration:tenant-unresolved";
  /** Resource name the refusals are audited under. */
  static final String AUDIT_ROUTE = "lockout-administration";

  /* JSON field names of an error answer. */
  static final String FIELD_CODE = "code";
  static final String FIELD_MESSAGE = "message";
  /** Message of a request whose tenant parameter is blank. */
  static final String MESSAGE_TENANT_BLANK = "the tenant is blank";

  static final String HEADER_CONTENT_TYPE = "Content-Type";
  static final String HEADER_CACHE_CONTROL = "Cache-Control";
  static final String HEADER_ALLOW = "Allow";
  static final String NO_STORE = "no-store";
  static final String METHOD_GET = "GET";
  static final String METHOD_POST = "POST";
  static final String ALLOWED_METHODS = METHOD_GET + ", " + METHOD_POST;

  /* JSON field names of a listed lockout and of an unlock outcome. */
  static final String FIELD_SCOPE = "scope";
  static final String FIELD_TENANT = "tenant";
  static final String FIELD_USER_NAME = "userName";
  static final String FIELD_ADDRESS = "address";
  static final String FIELD_FAILED_ATTEMPTS = "failedAttempts";
  static final String FIELD_LOCKED_UNTIL = "lockedUntil";
  static final String FIELD_LOCKOUT_LEVEL = "lockoutLevel";
  static final String FIELD_KEYS_RESET = "keysReset";
  static final String FIELD_PATH = "path";
  static final String FIELD_PATHS = "paths";

  private final LoginAttemptAdministration administration;
  private final RestSubjectResolver subjectResolver;
  /** {@code null} for {@link #allTenants}. */
  private final RestTenantResolver tenantResolver;
  /**
   * {@code true} only for the single-tenant scope of the two-argument constructor, which accepts
   * {@link TenantId#DEFAULT}; a {@link RestTenantResolver} scope refuses it (SC013, SB69).
   */
  private final boolean allowsDefaultTenant;

  /**
   * A handler limited to {@link TenantId#DEFAULT} (SC013): the explicit single-tenant scope, the
   * only one that accepts the default tenant. A multi-tenant application passes a
   * {@link RestTenantResolver}, an operator console over every tenant uses {@link #allTenants}.
   * Until 00.86.00 this constructor reached every tenant.
   *
   * @param administration  the administration of the resolved login-attempt policy; non-null
   * @param subjectResolver resolves the subject the unlock is attributed to; non-null
   */
  public RestLockoutAdministrationHandler(LoginAttemptAdministration administration,
                                          RestSubjectResolver subjectResolver) {
    this(administration, subjectResolver, RestTenantResolver.defaultTenant(), true);
  }

  /**
   * A handler limited to the tenant {@code tenantResolver} names for the caller of each request
   * (SC013, CWE-639). A caller the resolver names {@link TenantId#DEFAULT} for is refused with
   * {@value #CODE_TENANT_UNRESOLVED} (fail closed, SB69); a single-tenant installation uses
   * {@link #RestLockoutAdministrationHandler(LoginAttemptAdministration, RestSubjectResolver)}.
   *
   * @param administration  the administration of the resolved login-attempt policy; non-null
   * @param subjectResolver resolves the subject the unlock is attributed to; non-null
   * @param tenantResolver  names the caller's tenant; non-null
   * @since 00.87.00 (experimental, as the handler)
   */
  public RestLockoutAdministrationHandler(LoginAttemptAdministration administration,
                                          RestSubjectResolver subjectResolver,
                                          RestTenantResolver tenantResolver) {
    this(administration, subjectResolver,
        requireNonNull(tenantResolver, "tenantResolver must not be null"), false);
  }

  /**
   * {@code tenantResolver} {@code null} for {@link #allTenants}; {@code allowsDefaultTenant}
   * only for the single-tenant scope.
   */
  private RestLockoutAdministrationHandler(LoginAttemptAdministration administration,
                                           RestSubjectResolver subjectResolver,
                                           RestTenantResolver tenantResolver,
                                           boolean allowsDefaultTenant) {
    this.administration = requireNonNull(administration, "administration must not be null");
    this.subjectResolver = requireNonNull(subjectResolver, "subjectResolver must not be null");
    this.tenantResolver = tenantResolver;
    this.allowsDefaultTenant = allowsDefaultTenant;
  }

  /**
   * A handler over the lockouts of every tenant - only for an operator who manages every tenant
   * (SC013). A {@code GET} without {@code tenant} lists every tenant, and {@code tenant} picks
   * any tenant, as every handler did until 00.86.00.
   *
   * @param administration  the administration of the resolved login-attempt policy; non-null
   * @param subjectResolver resolves the subject the unlock is attributed to; non-null
   * @return the handler
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static RestLockoutAdministrationHandler allTenants(
      LoginAttemptAdministration administration, RestSubjectResolver subjectResolver) {
    return new RestLockoutAdministrationHandler(administration, subjectResolver, null, false);
  }

  /**
   * @return {@code true} for a handler built with {@link #allTenants}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean isAllTenants() {
    return tenantResolver == null;
  }

  /**
   * This handler behind {@code filter}: every request is authorised against the
   * {@code @RequiresPermission(LoginAttemptAdministration.PERMISSION)} of this class first, and
   * reaches the handler only when it is granted.
   *
   * @param filter the application's authorization filter; non-null
   * @return the handler to mount
   */
  public RestHandler guardedBy(RestAuthorizationFilter filter) {
    requireNonNull(filter, "filter must not be null");
    return (request, response) -> filter.authorizeAndHandle(
        request, response, this, RestLockoutAdministrationHandler.class);
  }

  @Override
  public void handle(RestRequest request, RestResponse response) {
    response.header(HEADER_CACHE_CONTROL, NO_STORE);
    String method = request.method() == null ? "" : request.method().toUpperCase(Locale.ROOT);
    Result<Map<String, String>, String> parameters = singleValued(request);
    if (parameters.isFailure() && (method.equals(METHOD_GET) || method.equals(METHOD_POST))) {
      problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST,
          parameters.fold(ok -> "", error -> error));
      return;
    }
    switch (method) {
      case METHOD_GET -> scoped(request, parameters.getOrThrow(), response)
          .ifPresent(scope -> list(scope, parameters.getOrThrow(), response));
      case METHOD_POST -> scoped(request, parameters.getOrThrow(), response)
          .ifPresent(scope -> unlock(request, scope, parameters.getOrThrow(), response));
      default -> {
        response.header(HEADER_ALLOW, ALLOWED_METHODS);
        problem(response, HttpStatus.METHOD_NOT_ALLOWED, CODE_METHOD_NOT_ALLOWED,
            "use GET to list lockouts and POST to lift one");
      }
    }
  }

  /**
   * The tenant a request acts in (SC013, CWE-639): the {@code tenant} parameter under
   * {@link #allTenants} (empty when absent), the caller's tenant otherwise. A refused request has
   * been answered and audited; the result is then empty.
   */
  private Optional<Optional<TenantId>> scoped(RestRequest request, Map<String, String> parameters,
                                              RestResponse response) {
    Optional<TenantId> requested;
    try {
      requested = tenantOf(parameters);
    } catch (IllegalArgumentException invalidTenant) {
      problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST, MESSAGE_TENANT_BLANK);
      return Optional.empty();
    }
    if (tenantResolver == null) {
      return Optional.of(requested);
    }
    Optional<TenantId> caller = callerTenant(request);
    if (caller.isEmpty()) {
      refuse(request, response, CODE_TENANT_UNRESOLVED, REASON_TENANT_UNRESOLVED,
          "the tenant of the caller cannot be established");
      return Optional.empty();
    }
    if (!allowsDefaultTenant && TenantId.DEFAULT.equals(caller.get())) {
      // SB69: the default tenant is the tenant of an unmapped user - unknown, not a tenant
      refuse(request, response, CODE_TENANT_UNRESOLVED, REASON_TENANT_UNRESOLVED,
          "the caller resolves to the default tenant, which a tenant scope treats as unknown");
      return Optional.empty();
    }
    if (requested.isPresent() && !requested.get().equals(caller.get())) {
      refuse(request, response, CODE_TENANT_MISMATCH, REASON_TENANT_MISMATCH,
          "the request names another tenant than the caller's");
      return Optional.empty();
    }
    if (!administration.separatesTenants() && !TenantId.DEFAULT.equals(caller.get())) {
      refuse(request, response, CODE_TENANT_MISMATCH, REASON_TENANT_MISMATCH,
          "the administration keeps one counter for all tenants; it serves the default tenant only");
      return Optional.empty();
    }
    return Optional.of(caller);
  }

  /** The caller's tenant; empty when the resolver answers nothing, {@code null} or throws. */
  private Optional<TenantId> callerTenant(RestRequest request) {
    try {
      Optional<TenantId> tenant = tenantResolver.resolveTenant(request);
      return tenant == null ? Optional.empty() : tenant;
    } catch (RuntimeException unresolvable) {
      logger().warn("lockout-administration: the tenant resolver failed: {}",
          unresolvable.getClass().getName());
      return Optional.empty();
    }
  }

  /** Answers {@link HttpStatus#FORBIDDEN} and audits the refusal under the caller. */
  private void refuse(RestRequest request, RestResponse response, String code, String reason,
                      String message) {
    String actor;
    try {
      actor = subjectResolver.resolveSubject(request).map(JCustosSubject::subjectId).orElse(null);
    } catch (RuntimeException unresolvable) {
      actor = null;
    }
    logger().warn("lockout-administration: request of {} refused: {}", actor, reason);
    try {
      JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
      sink.publish(new AccessDenied(Instant.now(Clock.systemUTC()), actor, AUDIT_ROUTE, reason));
    } catch (RuntimeException auditFailure) {
      logger().warn("lockout-administration: AccessDenied audit for a refused request failed: {}",
          auditFailure.getClass().getName());
    }
    problem(response, HttpStatus.FORBIDDEN, code, message);
  }

  private void list(Optional<TenantId> tenant, Map<String, String> parameters,
                    RestResponse response) {
    Result<Optional<SignInPath>, String> path = pathOf(parameters);
    if (path.isFailure()) {
      problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST,
          path.fold(ok -> "", error -> error));
      return;
    }
    Optional<SignInPath> onePath = path.getOrThrow();
    String user = parameters.get(PARAM_USER);
    List<LockoutInfo> lockouts;
    if (user != null) {
      lockouts = onePath
          .map(p -> administration.lockoutOf(p, tenant.orElse(null), user).stream().toList())
          .orElseGet(() -> administration.lockoutsOf(tenant.orElse(null), user));
    } else {
      Result<Integer, String> limit = limitOf(parameters.get(PARAM_LIMIT));
      if (limit.isFailure()) {
        problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST,
            limit.fold(ok -> "", error -> error));
        return;
      }
      // narrow to the path before the limit applies, so other paths cannot crowd it out
      int most = limit.getOrThrow();
      // SC013: narrow to the tenant before the limit applies, so other tenants cannot crowd it out
      lockouts = tenant
          .map(t -> onePath
              .map(p -> administration.lockouts(p, t, most))
              .orElseGet(() -> administration.lockouts(t, most)))
          .orElseGet(() -> onePath
              .map(p -> administration.lockouts(p, most))
              .orElseGet(() -> administration.lockouts(most)));
    }
    StringBuilder json = new StringBuilder("[");
    for (LockoutInfo info : lockouts) {
      if (json.length() > 1) {
        json.append(',');
      }
      json.append('{');
      field(json, FIELD_SCOPE, info.scope().name()).append(',');
      field(json, FIELD_TENANT, info.tenant().value()).append(',');
      field(json, FIELD_USER_NAME, info.userName()).append(',');
      field(json, FIELD_ADDRESS, info.address()).append(',');
      number(json, FIELD_FAILED_ATTEMPTS, info.failedAttempts()).append(',');
      field(json, FIELD_LOCKED_UNTIL, info.lockedUntil().toString()).append(',');
      number(json, FIELD_LOCKOUT_LEVEL, info.lockoutLevel()).append(',');
      field(json, FIELD_PATH, info.path().code());
      json.append('}');
    }
    json.append(']');
    json(response, HttpStatus.OK, json.toString());
  }

  private void unlock(RestRequest request, Optional<TenantId> scope,
                      Map<String, String> parameters, RestResponse response) {
    String user = parameters.get(PARAM_USER);
    String address = parameters.get(PARAM_ADDRESS);
    if ((user == null) == (address == null)) {
      problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST,
          "name exactly one of the query parameters user and address");
      return;
    }
    TenantId tenant = scope.orElse(null);
    Result<Optional<SignInPath>, String> path = pathOf(parameters);
    if (path.isFailure()) {
      problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST,
          path.fold(ok -> "", error -> error));
      return;
    }
    Optional<SignInPath> onePath = path.getOrThrow();
    String actor = subjectResolver.resolveSubject(request)
        .map(JCustosSubject::subjectId)
        .orElse(null);
    Result<UnlockOutcome, UnlockError> result;
    if (onePath.isPresent()) {
      result = user != null
          ? administration.unlock(onePath.get(), tenant, user, actor)
          : administration.unlockAddress(onePath.get(), tenant, address, actor);
    } else {
      result = user != null
          ? administration.unlock(tenant, user, actor)
          : administration.unlockAddress(tenant, address, actor);
    }
    if (result instanceof Result.Failure<UnlockOutcome, UnlockError> failure) {
      UnlockError error = failure.error();
      problem(response, statusOf(error), error.code(), error.message());
      return;
    }
    UnlockOutcome outcome = result.getOrThrow();
    StringBuilder json = new StringBuilder("{");
    field(json, FIELD_TENANT, outcome.tenant().value()).append(',');
    field(json, FIELD_USER_NAME, outcome.userName()).append(',');
    field(json, FIELD_ADDRESS, outcome.address()).append(',');
    number(json, FIELD_KEYS_RESET, outcome.keysReset()).append(',');
    json.append('"').append(FIELD_PATHS).append("\":[");
    boolean first = true;
    for (SignInPath lifted : outcome.paths()) {
      if (!first) {
        json.append(',');
      }
      first = false;
      json.append('"').append(lifted.code()).append('"');
    }
    json.append("]}");
    json(response, HttpStatus.OK, json.toString());
  }

  /** The status an {@link UnlockError} is answered with. */
  static HttpStatus statusOf(UnlockError error) {
    return switch (error) {
      case UnlockError.InvalidTarget ignored -> HttpStatus.BAD_REQUEST;
      case UnlockError.ForeignTenant ignored -> HttpStatus.NOT_FOUND;
      case UnlockError.MissingActor ignored -> HttpStatus.UNAUTHORIZED;
      case UnlockError.StoreFailed ignored -> HttpStatus.SERVICE_UNAVAILABLE;
    };
  }

  /**
   * The query parameters, each with its one value. A repeated parameter is refused rather than
   * letting one of its values win silently (JS-SEC-098, CWE-1041).
   */
  private static Result<Map<String, String>, String> singleValued(RestRequest request) {
    Map<String, List<String>> values = request.queryParameterValues();
    Map<String, String> single = new LinkedHashMap<>();
    for (Map.Entry<String, List<String>> entry : values.entrySet()) {
      if (entry.getValue().size() != 1) {
        return Result.failure("the query parameter " + entry.getKey() + " must appear once");
      }
      single.put(entry.getKey(), entry.getValue().getFirst());
    }
    return Result.success(single);
  }

  private static Optional<TenantId> tenantOf(Map<String, String> parameters) {
    String tenant = parameters.get(PARAM_TENANT);
    return tenant == null ? Optional.empty() : Optional.of(TenantId.of(tenant.trim()));
  }

  /** The {@value #PARAM_PATH} parameter: empty when absent, a failure when unknown. */
  private static Result<Optional<SignInPath>, String> pathOf(Map<String, String> parameters) {
    String text = parameters.get(PARAM_PATH);
    if (text == null) {
      return Result.success(Optional.empty());
    }
    return SignInPath.parse(text).fold(
        path -> Result.success(Optional.of(path)),
        Result::failure);
  }

  private static Result<Integer, String> limitOf(String text) {
    if (text == null) {
      return Result.success(DEFAULT_LIMIT);
    }
    try {
      int limit = Integer.parseInt(text.trim());
      if (limit < 1) {
        return Result.failure("the limit must be at least 1");
      }
      return Result.success(Math.min(limit, MAX_LIMIT));
    } catch (NumberFormatException notANumber) {
      return Result.failure("the limit must be a whole number");
    }
  }

  private static void problem(RestResponse response, HttpStatus status, String code,
                              String message) {
    StringBuilder json = new StringBuilder("{");
    field(json, FIELD_CODE, code).append(',');
    field(json, FIELD_MESSAGE, message);
    json.append('}');
    json(response, status, json.toString());
  }

  private static void json(RestResponse response, HttpStatus status, String body) {
    response.header(HEADER_CONTENT_TYPE, MediaType.APPLICATION_JSON.withCharsetUtf8());
    response.status(status);
    response.body(body);
  }

  private static StringBuilder field(StringBuilder json, String name, String value) {
    json.append('"').append(name).append("\":\"");
    escape(json, value);
    return json.append('"');
  }

  private static StringBuilder number(StringBuilder json, String name, int value) {
    return json.append('"').append(name).append("\":").append(value);
  }

  /**
   * JSON string escaping. User names in the list are chosen by whoever failed a login, so
   * besides quotes, backslashes and control characters the markup characters and the two
   * JavaScript line separators are escaped as well.
   */
  static void escape(StringBuilder json, String value) {
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"' -> json.append("\\\"");
        case '\\' -> json.append("\\\\");
        case '\n' -> json.append("\\n");
        case '\r' -> json.append("\\r");
        case '\t' -> json.append("\\t");
        default -> {
          if (c < 0x20 || c == '<' || c == '>' || c == '&' || c == '\'' || c == ' '
              || c == ' ') {
            json.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
          } else {
            json.append(c);
          }
        }
      }
    }
  }
}
