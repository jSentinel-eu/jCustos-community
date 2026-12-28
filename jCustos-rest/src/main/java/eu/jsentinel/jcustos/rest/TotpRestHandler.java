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
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpActivation;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdminAction;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministrationError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpCredentialSummary;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolment;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpResetOutcome;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerification;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.util.json.BoundedJson;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * The TOTP endpoints over REST (00.86.00, T5; TOTP concept A.4-A.6, Architecture-WebAuthn 5.2,
 * 5.4, 7.2): set-up and confirmation of an authenticator app from a signed-in session, removal,
 * the code as second factor after the password (with the interim token of
 * {@link RestSecondFactorTokens}), the step-up of a signed-in session with a code, and the
 * administrative reset of another account's TOTP.
 *
 * <p><strong>Endpoints.</strong> Paths are relative to the mount path
 * ({@value #DEFAULT_MOUNT_PATH} unless configured) or, for the administration, to the
 * administration path ({@value #DEFAULT_ADMINISTRATION_PATH} unless configured). A request that
 * carries a body declares it as JSON ({@code Content-Type: application/json}); every endpoint
 * answers JSON with {@code Cache-Control: no-store}:</p>
 * <table>
 *   <caption>Endpoints</caption>
 *   <tr><th>Method and path</th><th>Body</th><th>Answer</th><th>Needs</th></tr>
 *   <tr><td>{@code GET} (the mount path)</td><td>-</td>
 *       <td>{@code 200} whether TOTP is set up, and how</td><td>signed in</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ENROLMENT}</td><td>{@code {}}</td>
 *       <td>{@code 200} the {@code otpauth} URI, the key for manual entry and the enrolment
 *       token - once</td><td>signed in, fresh proof</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ENROLMENT_CONFIRM}</td>
 *       <td>{@code {"enrolmentToken", "code"}}</td><td>{@code 201} the activation</td>
 *       <td>signed in</td></tr>
 *   <tr><td>{@code DELETE} (the mount path)</td><td>-</td><td>{@code 200} the removal</td>
 *       <td>signed in, fresh second factor</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_VERIFY}</td><td>{@code {"interimToken", "code"}}</td>
 *       <td>{@code 200} token pair</td><td>the interim token of the password login</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_STEP_UP}</td><td>{@code {"code"}}</td>
 *       <td>{@code 200} satisfied</td><td>signed in</td></tr>
 *   <tr><td>{@code GET} (the administration path){@code ?user=}</td><td>-</td>
 *       <td>{@code 200} the account's TOTP</td><td>{@value TotpAdministration#PERMISSION}</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ADMIN_RESET}{@code ?user=}</td><td>{@code {"reason"}}</td>
 *       <td>{@code 200} the reset</td>
 *       <td>{@value TotpAdministration#PERMISSION}, fresh second factor</td></tr>
 * </table>
 * <p>Each endpoint is offered only when its services are configured; otherwise it answers
 * {@code 404} ({@value #CODE_NOT_FOUND}). The services are those of {@code jCustos-core} that the
 * Vaadin views use as well: {@link TotpEnrolmentService}, {@link TotpVerificationService} and
 * {@link TotpAdministration}. This handler parses and answers; every decision - policy, fresh
 * proof, attempt counter, replay, four-eyes rule, audit - is the service's.</p>
 *
 * <p><strong>Set-up.</strong> {@value #PATH_ENROLMENT} starts a pending enrolment for the subject
 * of the session with the fresh proof the service demands (any factor for an account without a
 * second factor, a second factor otherwise; the session's assurance under
 * {@link RestAuthenticationAssurance#sessionKey}). The answer carries the {@code otpauth} URI for
 * the QR code, the Base32 key for manual entry and the enrolment token - exactly once; the
 * handler keeps no copy. The name the app shows is the one of
 * {@link Builder#enrolment(TotpEnrolmentService, Function)}, never the internal subject id. The
 * client confirms with the token and the first code from the app ({@value #PATH_ENROLMENT_CONFIRM});
 * a wrong code keeps the enrolment pending and counts on the TOTP path.</p>
 *
 * <p><strong>Two-factor sign-in.</strong> The application's password login answers an account
 * whose second factor is TOTP with the interim token of {@link RestSecondFactorTokens}
 * ({@code 401}, {@code WWW-Authenticate: StepUp method="MFA"}, factor {@code totp}). The token
 * opens {@value #PATH_VERIFY} for that account only; the code is checked for that account on the
 * TOTP sign-in path with its own counter; a refused code counts against the interim token and is
 * audited as {@code SecondFactorFailedAfterPassword}, a throttle ({@code 429}) or an unavailable
 * service ({@code 503}) does not. Once the code is accepted the interim token is used up,
 * {@link TokenService} issues the token pair, the application's {@link SignInHook} opens the
 * session, and the session's assurance receives the {@code PASSWORD} proof (dated when the
 * password was verified) and the {@code TOTP} proof - exactly as for a security key in
 * {@code jCustos-webauthn-rest}, with the same fail-closed rules: a hook that refuses or fails,
 * and a proof that cannot be recorded, take the pair back (the refresh token is revoked) and
 * answer {@code 503}.</p>
 *
 * <p><strong>Step-up.</strong> {@value #PATH_STEP_UP} confirms a signed-in session with a code
 * against the requirement of {@link Builder#stepUpRequirement} (default
 * {@link StepUpRequirement#secondFactor(Duration)} of five minutes) through
 * {@link TotpVerificationService#stepUp}, which records the proof under
 * {@link RestAuthenticationAssurance#sessionKey} of the session. An account that is not offered
 * TOTP - none set up, or a rule (a hardware requirement) that does not accept it - is answered
 * {@code 403} {@value TotpVerificationError#NOT_ACCEPTED} before a code is checked. A refused or
 * throttled code that reaches the lockout of the TOTP path ends the session
 * ({@value #CODE_SESSION_ENDED}; Architecture 5.4, step 5).</p>
 *
 * <p><strong>Administration.</strong> Every request passes the application's
 * {@link RestAuthorizationFilter} against
 * {@code @RequiresPermission(}{@value TotpAdministration#PERMISSION}{@code )} first; the four-eyes
 * rule, the administrator's fresh second factor and the mandatory reason are those of
 * {@link TotpAdministration}. The account is the query parameter {@value #PARAM_USER} (its
 * subject id), once and in the handler's tenant.</p>
 *
 * <p><strong>Protection.</strong></p>
 * <ul>
 *   <li>CSRF (CWE-352): every request runs a {@link RestOriginGuard} first - the configured one,
 *       otherwise the one installed for the process, otherwise
 *       {@link RestOriginGuard#sameOrigin()}. The guard lets the safe methods pass.</li>
 *   <li>Sessions: a signed-in endpoint runs behind a {@link RestAuthenticationFilter} over the
 *       configured {@link RestSubjectResolver}; session revocation and lifetime apply as on every
 *       other protected route. A request whose resolver reports no session id is refused
 *       ({@value #CODE_NO_SESSION}).</li>
 *   <li>Uniform answers (CWE-203): every refused sign-in or step-up code is {@code 401}
 *       {@value TotpVerificationError#REJECTED}, whatever the reason (wrong, replayed, no
 *       credential, rule, account gate); the reason is in the audit trail of the service.</li>
 *   <li>Bounded input (CWE-770): bodies above {@value #MAX_BODY_BYTES} bytes are refused
 *       ({@code 413}), codes above {@value #MAX_CODE_LENGTH} characters ({@code 400}).</li>
 *   <li>No secret in a log: codes, tokens, keys and URIs never reach a log line.</li>
 * </ul>
 *
 * <p><strong>Error answers</strong> are {@code {"code": ..., "message": ...}}. Codes of this
 * handler: {@value #CODE_INVALID_REQUEST} ({@code 400}), {@value #CODE_NOT_FOUND} ({@code 404}),
 * {@value #CODE_METHOD_NOT_ALLOWED} ({@code 405}, with {@code Allow}),
 * {@value #CODE_REQUEST_TOO_LARGE} ({@code 413}), {@value #CODE_UNSUPPORTED_MEDIA_TYPE}
 * ({@code 415}), {@value #CODE_NO_SESSION} and {@value #CODE_SESSION_ENDED} ({@code 401}),
 * {@value RestSecondFactorTokens#CODE_REJECTED} ({@code 401}). The service refusals keep their
 * codes: {@link TotpEnrolmentError} ({@code 403} not allowed, {@code 401} fresh proof required
 * with {@code WWW-Authenticate: StepUp method="..."}, {@code 422} code rejected, {@code 410}
 * enrolment invalid, {@code 404} not enrolled, {@code 409} removal refused, {@code 429},
 * {@code 503}), {@link TotpVerificationError} ({@code 401} rejected, {@code 403} not accepted,
 * {@code 429}, {@code 503}) and {@link TotpAdministrationError} ({@code 403} self reset,
 * {@code 401} fresh proof required, {@code 404} not enrolled, {@code 503});
 * {@link #enrolmentStatus}, {@link #verificationStatus} and {@link #administrationStatus} give
 * the statuses.</p>
 *
 * <pre>{@code
 *   RestHandler totp = TotpRestHandler.builder()
 *       .subjectResolver(subjects)
 *       .enrolment(enrolmentService, subject -> accounts.emailOf(subject.subjectId()))
 *       .verification(verificationService)
 *       .signIn(tokenService)
 *       .onSignIn(signIn -> appSessions.open(signIn.pair()))   // Result<SessionId, String>
 *       .secondFactor(interimTokens)
 *       .assurance(assuranceStore)
 *       .administration(totpAdministration, new RestAuthorizationFilter(subjects))
 *       .build();
 *   router.mount("/auth/totp", totp);
 *   router.mount("/admin/second-factors/totp", totp);
 * }</pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpRestHandler implements RestHandler, HasLogger {

  /** Where the holder's endpoints are mounted unless configured otherwise. */
  public static final String DEFAULT_MOUNT_PATH = "/auth/totp";
  /** Where the administration is mounted unless configured otherwise. */
  public static final String DEFAULT_ADMINISTRATION_PATH = "/admin/second-factors/totp";

  /** Start of a set-up, relative to the mount path. */
  public static final String PATH_ENROLMENT = "/enrolment";
  /** Confirmation of a set-up with the first code, relative to the mount path. */
  public static final String PATH_ENROLMENT_CONFIRM = "/enrolment/confirm";
  /** The code as second factor after the password, relative to the mount path. */
  public static final String PATH_VERIFY = "/verify";
  /** The step-up of a signed-in session with a code, relative to the mount path. */
  public static final String PATH_STEP_UP = "/step-up";
  /** The administrative reset, relative to the administration path. */
  public static final String PATH_ADMIN_RESET = "/reset";

  /** Query parameter of the administration: the account concerned. */
  public static final String PARAM_USER = "user";

  /** The largest request body read: {@value} bytes. */
  public static final int MAX_BODY_BYTES = 8 * 1024;
  /** The longest code read, blanks included: {@value} characters. */
  public static final int MAX_CODE_LENGTH = 32;
  /** The longest subject id read from {@value #PARAM_USER}: {@value}. */
  public static final int MAX_USER_LENGTH = 256;
  /** The longest reason of an administrative reset: {@value} characters. */
  public static final int MAX_REASON_LENGTH = 500;

  /** The body is no JSON object, or a member is missing or of the wrong type. */
  public static final String CODE_INVALID_REQUEST = "totp/invalid-request";
  /** No such endpoint, or its services are not configured. */
  public static final String CODE_NOT_FOUND = "totp/not-found";
  /** A method the endpoint does not take. */
  public static final String CODE_METHOD_NOT_ALLOWED = "totp/method-not-allowed";
  /** A body that is not declared as JSON. */
  public static final String CODE_UNSUPPORTED_MEDIA_TYPE = "totp/unsupported-media-type";
  /** A body above {@link #MAX_BODY_BYTES}. */
  public static final String CODE_REQUEST_TOO_LARGE = "totp/request-too-large";
  /** A signed-in request whose resolver reports no session id. */
  public static final String CODE_NO_SESSION = "totp/no-session";
  /** A refused step-up reached the lockout of the TOTP path; the session is ended. */
  public static final String CODE_SESSION_ENDED = "totp/session-ended";

  /** JSON member: the code from the authenticator app. */
  public static final String FIELD_CODE = "code";
  /** JSON member: the token of a pending set-up. */
  public static final String FIELD_ENROLMENT_TOKEN = "enrolmentToken";
  /** JSON member: the {@code otpauth} URI for the QR code. */
  public static final String FIELD_OTPAUTH_URI = "otpauthUri";
  /** JSON member: the Base32 key for manual entry. */
  public static final String FIELD_MANUAL_KEY = "manualKey";
  /** JSON member: the reason of an administrative reset. */
  public static final String FIELD_REASON = "reason";
  /** JSON member: the step-up method of a requirement. */
  public static final String FIELD_METHOD = "method";
  /** JSON member: when a set-up or a token expires. */
  public static final String FIELD_EXPIRES_AT = "expiresAt";
  /** JSON member of an error answer: the human-readable message. */
  public static final String FIELD_MESSAGE = "message";
  /** JSON member of an error answer: the stable, machine-readable code. */
  public static final String FIELD_ERROR_CODE = "code";

  /** Message of every throttled or unavailable answer; one text, so the answers do not differ. */
  static final String MESSAGE_TRY_AGAIN_LATER = "try again later";
  /** Message of an unknown TOTP endpoint. */
  static final String MESSAGE_NO_SUCH_ENDPOINT = "no such TOTP endpoint";

  static final String HEADER_CONTENT_TYPE = "Content-Type";
  static final String HEADER_CACHE_CONTROL = "Cache-Control";
  static final String HEADER_ALLOW = "Allow";
  static final String NO_STORE = "no-store";
  static final String METHOD_GET = "GET";
  static final String METHOD_POST = "POST";
  static final String METHOD_DELETE = "DELETE";
  static final String MFA = StepUpRequirement.METHOD_MFA;
  static final String REAUTH = PolicyDecision.StepUpMethod.REAUTH.name();
  /** The status endpoint and the removal sit at the mount path itself. */
  static final String PATH_ROOT = "";

  private final TenantId tenant;
  private final String mountPath;
  private final String administrationPath;
  private final RestOriginGuard guard;
  private final RestSubjectResolver subjects;
  private final TotpEnrolmentService enrolment;
  private final Function<JCustosSubject, String> accountNames;
  private final TotpVerificationService verification;
  private final TokenService tokens;
  private final SignInHook signInHook;
  private final RestSecondFactorTokens interim;
  private final AuthenticationAssuranceStore assurances;
  private final StepUpService stepUp;
  private final StepUpRequirement stepUpRequirement;
  private final TotpAdministration administration;
  private final RestAuthorizationFilter administrationFilter;
  /** SC080: the time of a revocation - the anchor of the retention of its REVOKED mark. */
  private final Clock clock;

  private TotpRestHandler(Builder builder) {
    this.tenant = builder.tenant;
    this.mountPath = builder.mountPath;
    this.administrationPath = builder.administrationPath;
    this.guard = builder.guard;
    this.subjects = builder.subjects;
    this.enrolment = builder.enrolment;
    this.accountNames = builder.accountNames;
    this.verification = builder.verification;
    this.tokens = builder.tokens;
    this.signInHook = builder.signInHook;
    this.interim = builder.interim;
    this.assurances = builder.assurances;
    this.stepUp = builder.stepUp;
    this.stepUpRequirement = builder.stepUpRequirement;
    this.administration = builder.administration;
    this.administrationFilter = builder.administrationFilter;
    this.clock = builder.clock;
  }

  /**
   * Starts a configuration.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /** @return the path the holder's endpoints are relative to */
  public String mountPath() {
    return mountPath;
  }

  /** @return the path the administration endpoints are relative to */
  public String administrationPath() {
    return administrationPath;
  }

  @Override
  public void handle(RestRequest request, RestResponse response) {
    Objects.requireNonNull(request, "request must not be null");
    Objects.requireNonNull(response, "response must not be null");
    // R5 (JS-SEC-066): every audit event of the request carries its correlation id
    RestAuditCorrelation.run(request, () -> dispatch(request, response));
  }

  // ---------------------------------------------------------------------------------------
  // dispatch

  private void dispatch(RestRequest request, RestResponse response) {
    response.header(HEADER_CACHE_CONTROL, NO_STORE);
    List<Route> candidates = candidatesOf(request.path());
    if (candidates.isEmpty()) {
      problem(response, HttpStatus.NOT_FOUND, CODE_NOT_FOUND, MESSAGE_NO_SUCH_ENDPOINT);
      return;
    }
    String method = String.valueOf(request.method()).toUpperCase(Locale.ROOT);
    Optional<Route> chosen = candidates.stream()
        .filter(candidate -> candidate.method.equals(method))
        .findFirst();
    if (chosen.isEmpty()) {
      String allowed = String.join(", ", candidates.stream()
          .map(candidate -> candidate.method).distinct().sorted().toList());
      response.header(HEADER_ALLOW, allowed);
      problem(response, HttpStatus.METHOD_NOT_ALLOWED, CODE_METHOD_NOT_ALLOWED,
          "this TOTP endpoint takes " + allowed);
      return;
    }
    // CSRF (CWE-352): every state-changing endpoint; the guard lets the safe methods pass
    if (!guardOf().allow(request, response)) {
      return;
    }
    Route route = chosen.get();
    Optional<Map<String, Object>> body = route.takesBody()
        ? bodyOf(request, response)
        : Optional.of(Map.of());
    if (body.isEmpty()) {
      return;
    }
    route(request, response, route, body.get());
  }

  private RestOriginGuard guardOf() {
    if (guard != null) {
      return guard;
    }
    return RestOriginGuard.installed().orElseGet(RestOriginGuard::sameOrigin);
  }

  private void route(RestRequest request, RestResponse response, Route route,
                     Map<String, Object> body) {
    switch (route) {
      case STATUS -> signedIn(request, response,
          (subject, session) -> status(response, subject));
      case ENROLMENT -> signedIn(request, response,
          (subject, session) -> startEnrolment(response, subject, session));
      case ENROLMENT_CONFIRM -> signedIn(request, response,
          (subject, session) -> confirmEnrolment(request, response, body, subject, session));
      case REMOVE -> signedIn(request, response,
          (subject, session) -> remove(response, subject, session));
      case VERIFY -> verify(request, response, body);
      case STEP_UP -> signedIn(request, response,
          (subject, session) -> stepUp(request, response, body, subject, session));
      case ADMIN_STATUS -> administered(request, response,
          (subject, session) -> adminStatus(request, response));
      case ADMIN_RESET -> administered(request, response,
          (subject, session) -> adminReset(request, response, body, subject, session));
      default -> problem(response, HttpStatus.NOT_FOUND, CODE_NOT_FOUND, MESSAGE_NO_SUCH_ENDPOINT);
    }
  }

  /** The offered routes whose path matches, whatever their method. */
  private List<Route> candidatesOf(String path) {
    List<Route> matches = new ArrayList<>();
    if (path == null) {
      return matches;
    }
    for (Route route : Route.values()) {
      String base = route.administrative ? administrationPath : mountPath;
      if (offered(route) && path.equals(base + route.path)) {
        matches.add(route);
      }
    }
    return matches;
  }

  private boolean offered(Route route) {
    return switch (route) {
      case STATUS, ENROLMENT, ENROLMENT_CONFIRM, REMOVE -> subjects != null && enrolment != null;
      case VERIFY -> verification != null && tokens != null && interim != null;
      case STEP_UP -> subjects != null && verification != null;
      case ADMIN_STATUS, ADMIN_RESET ->
          subjects != null && administration != null && administrationFilter != null;
    };
  }

  /** Reads the JSON object of a request that takes a body; empty when it was answered. */
  private static Optional<Map<String, Object>> bodyOf(RestRequest request,
                                                      RestResponse response) {
    if (!declaresJson(request)) {
      problem(response, HttpStatus.UNSUPPORTED_MEDIA_TYPE, CODE_UNSUPPORTED_MEDIA_TYPE,
          "send the body as " + MediaType.APPLICATION_JSON.mime());
      return Optional.empty();
    }
    byte[] bytes = request instanceof BodyRestRequest withBody ? withBody.bodyBytes() : new byte[0];
    try {
      if (bytes.length > MAX_BODY_BYTES) {
        problem(response, HttpStatus.CONTENT_TOO_LARGE, CODE_REQUEST_TOO_LARGE,
            "the body exceeds " + MAX_BODY_BYTES + " bytes");
        return Optional.empty();
      }
      String text = new String(bytes, StandardCharsets.UTF_8);
      Result<Map<String, Object>, String> parsed = text.isBlank()
          ? Result.success(Map.of())
          : BoundedJson.parseObject(text);
      if (parsed.isFailure()) {
        invalid(response, "the body is not a JSON object");
        return Optional.empty();
      }
      return Optional.of(parsed.getOrThrow());
    } finally {
      // the body may carry a code or a token
      Arrays.fill(bytes, (byte) 0);
    }
  }

  private static boolean declaresJson(RestRequest request) {
    Optional<String> contentType = RestHeaders.first(request, HEADER_CONTENT_TYPE);
    if (contentType.isEmpty()) {
      return false;
    }
    String mime = contentType.get();
    int parameters = mime.indexOf(';');
    if (parameters >= 0) {
      mime = mime.substring(0, parameters);
    }
    return mime.trim().toLowerCase(Locale.ROOT).equals(MediaType.APPLICATION_JSON.mime());
  }

  // ---------------------------------------------------------------------------------------
  // signed-in endpoints

  @FunctionalInterface
  private interface SignedInWork {
    void run(JCustosSubject subject, SessionId session);
  }

  /** Runs {@code work} behind the authentication filter, with the subject and its session. */
  private void signedIn(RestRequest request, RestResponse response, SignedInWork work) {
    new RestAuthenticationFilter(subjects).requireAuthenticated(request, response,
        (filtered, out) -> {
          Optional<JCustosSubject> subject;
          Optional<SessionId> session;
          try {
            subject = subjects.resolveSubject(filtered);
            session = subject.isPresent() ? subjects.resolveSessionId(filtered) : Optional.empty();
          } catch (RuntimeException resolverFailure) {
            logger().warn("{}: the subject resolver failed ({})", TotpVerificationError.UNAVAILABLE,
                resolverFailure.getClass().getName());
            problem(out, HttpStatus.SERVICE_UNAVAILABLE, TotpVerificationError.UNAVAILABLE,
                MESSAGE_TRY_AGAIN_LATER);
            return;
          }
          if (subject == null || subject.isEmpty()) {
            // the filter found a subject a moment ago; answer as it would
            RestDecisionContext.mapperOrDefault()
                .apply(AuthorizationDecision.unauthenticated("no-subject"), out);
            return;
          }
          if (session == null || session.isEmpty()) {
            problemWithChallenge(out, HttpStatus.UNAUTHORIZED, CODE_NO_SESSION,
                "the request belongs to no session", HttpStatusDecisionMapper.BEARER_CHALLENGE);
            return;
          }
          work.run(subject.get(), session.get());
        });
  }

  /**
   * Runs {@code work} for an administrator: the application's authorisation filter decides
   * {@code @RequiresPermission(TotpAdministration.PERMISSION)} first, then the request needs a
   * subject and a session like every signed-in endpoint.
   */
  private void administered(RestRequest request, RestResponse response, SignedInWork work) {
    administrationFilter.authorizeAndHandle(request, response,
        (filtered, out) -> signedIn(filtered, out, work), AdministrationAccess.class);
  }

  /**
   * The secured element of the administration endpoints: the filter reads the permission from
   * it, as it reads it from a handler class.
   */
  @RequiresPermission(TotpAdministration.PERMISSION)
  static final class AdministrationAccess {
    private AdministrationAccess() {
      throw new AssertionError("no instances");
    }
  }

  private void status(RestResponse response, JCustosSubject subject) {
    Optional<Optional<TotpCredentialSummary>> summary = guarded(TotpEnrolmentError.UNAVAILABLE,
        () -> enrolment.credentialOf(tenant, SubjectId.of(subject.subjectId())));
    if (summary.isEmpty()) {
      problem(response, HttpStatus.SERVICE_UNAVAILABLE, TotpEnrolmentError.UNAVAILABLE,
          MESSAGE_TRY_AGAIN_LATER);
      return;
    }
    StringBuilder json = new StringBuilder("{");
    summary(json, summary.get());
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  private void startEnrolment(RestResponse response, JCustosSubject subject, SessionId session) {
    Optional<String> accountName = accountNameOf(subject);
    if (accountName.isEmpty()) {
      problem(response, HttpStatus.SERVICE_UNAVAILABLE, TotpEnrolmentError.UNAVAILABLE,
          MESSAGE_TRY_AGAIN_LATER);
      return;
    }
    Optional<Result<TotpEnrolment, TotpEnrolmentError>> started =
        guarded(TotpEnrolmentError.UNAVAILABLE, () -> enrolment.start(tenant,
            SubjectId.of(subject.subjectId()), RestAuthenticationAssurance.sessionKey(session),
            accountName.get()));
    if (started.isEmpty()) {
      enrolmentProblem(response, new TotpEnrolmentError.Unavailable());
      return;
    }
    if (started.get() instanceof Result.Failure<TotpEnrolment, TotpEnrolmentError> refused) {
      enrolmentProblem(response, refused.error());
      return;
    }
    TotpEnrolment issued = started.get().getOrThrow();
    try {
      StringBuilder json = new StringBuilder("{");
      secretMember(json, FIELD_ENROLMENT_TOKEN, issued.enrolmentToken()).append(',');
      secretMember(json, FIELD_OTPAUTH_URI, issued.otpauthUri()).append(',');
      secretMember(json, FIELD_MANUAL_KEY, issued.manualKey()).append(',');
      member(json, "issuer", issued.issuer()).append(',');
      member(json, "accountName", issued.accountName()).append(',');
      member(json, "algorithm", issued.parameters().algorithm().otpauthName()).append(',');
      json.append("\"digits\":").append(issued.parameters().digits()).append(',');
      json.append("\"period\":").append(issued.parameters().periodSeconds()).append(',');
      member(json, FIELD_EXPIRES_AT, issued.expiresAt().toString());
      json.append('}');
      json(response, HttpStatus.OK, json.toString());
    } finally {
      // shown once (TOTP concept A.4): the handler keeps no copy
      issued.destroy();
    }
  }

  /** The account name the app shows; empty (logged, never the name) when none is usable. */
  private Optional<String> accountNameOf(JCustosSubject subject) {
    String name;
    try {
      name = accountNames.apply(subject);
    } catch (RuntimeException hookFailure) {
      logger().warn("totp/account-name-invalid: the account name could not be resolved ({})",
          hookFailure.getClass().getName());
      return Optional.empty();
    }
    if (name == null || name.isBlank() || name.indexOf(':') >= 0
        || name.chars().anyMatch(Character::isISOControl)) {
      logger().warn("totp/account-name-invalid: the account name is blank or contains a colon "
          + "or a control character");
      return Optional.empty();
    }
    return Optional.of(name);
  }

  private void confirmEnrolment(RestRequest request, RestResponse response,
                                Map<String, Object> body, JCustosSubject subject,
                                SessionId session) {
    if (!(body.get(FIELD_ENROLMENT_TOKEN) instanceof String token) || token.isBlank()) {
      invalid(response, FIELD_ENROLMENT_TOKEN + " is required");
      return;
    }
    Optional<String> code = codeOf(response, body);
    if (code.isEmpty()) {
      return;
    }
    SubjectId account = SubjectId.of(subject.subjectId());
    LoginAttemptContext attempt = LoginAttemptContext.now(tenant, account.value(),
        RestClientAddress.resolve(request).orElse(null),
        RestAuthenticationAssurance.sessionKey(session).value());
    SecretValue presentedToken = SecretValue.ofString(token);
    SecretValue presentedCode = SecretValue.ofString(code.get());
    Optional<Result<TotpActivation, TotpEnrolmentError>> confirmed;
    try {
      confirmed = guarded(TotpEnrolmentError.UNAVAILABLE, () -> enrolment.confirm(tenant, account,
          attempt, presentedToken, presentedCode));
    } finally {
      presentedToken.destroy();
      presentedCode.destroy();
    }
    if (confirmed.isEmpty()) {
      enrolmentProblem(response, new TotpEnrolmentError.Unavailable());
      return;
    }
    if (confirmed.get() instanceof Result.Failure<TotpActivation, TotpEnrolmentError> refused) {
      enrolmentProblem(response, refused.error());
      return;
    }
    TotpActivation activation = confirmed.get().getOrThrow();
    StringBuilder json = new StringBuilder("{\"enrolled\":true,");
    json.append("\"replacedExisting\":").append(activation.replacedExisting()).append(',');
    member(json, "activatedAt", activation.activatedAt().toString());
    json.append('}');
    json(response, HttpStatus.CREATED, json.toString());
  }

  private void remove(RestResponse response, JCustosSubject subject, SessionId session) {
    Optional<Result<Boolean, TotpEnrolmentError>> removed =
        guarded(TotpEnrolmentError.UNAVAILABLE, () -> enrolment.remove(tenant,
            SubjectId.of(subject.subjectId()), RestAuthenticationAssurance.sessionKey(session)));
    if (removed.isEmpty()) {
      enrolmentProblem(response, new TotpEnrolmentError.Unavailable());
      return;
    }
    if (removed.get() instanceof Result.Failure<Boolean, TotpEnrolmentError> refused) {
      enrolmentProblem(response, refused.error());
      return;
    }
    json(response, HttpStatus.OK, "{\"removed\":" + removed.get().getOrThrow() + "}");
  }

  private void stepUp(RestRequest request, RestResponse response, Map<String, Object> body,
                      JCustosSubject subject, SessionId session) {
    Optional<String> code = codeOf(response, body);
    if (code.isEmpty()) {
      return;
    }
    SubjectId account = SubjectId.of(subject.subjectId());
    if (!offered(account)) {
      // a requirement TOTP cannot meet for this account: nothing checked, nothing counted
      verificationProblem(response, new TotpVerificationError.NotAccepted(stepUpRequirement),
          null);
      return;
    }
    SessionId key = RestAuthenticationAssurance.sessionKey(session);
    LoginAttemptContext attempt = LoginAttemptContext.now(tenant, account.value(),
        RestClientAddress.resolve(request).orElse(null), key.value());
    SecretValue presented = SecretValue.ofString(code.get());
    Optional<Result<TotpVerification, TotpVerificationError>> verified;
    try {
      verified = guarded(TotpVerificationError.UNAVAILABLE, () -> verification.stepUp(key, tenant,
          account, attempt, presented, stepUpRequirement,
          LogFieldScrubber.scrub(String.valueOf(request.path()))));
    } finally {
      presented.destroy();
    }
    if (verified.isEmpty()) {
      verificationProblem(response, new TotpVerificationError.Unavailable(), stepUpChallenge());
      return;
    }
    if (verified.get() instanceof Result.Failure<TotpVerification, TotpVerificationError> no) {
      TotpVerificationError error = no.error();
      boolean counted = error instanceof TotpVerificationError.Rejected
          || error instanceof TotpVerificationError.Throttled;
      // Architecture 5.4 step 5: a step-up that reaches the lockout of the TOTP path ends the
      // session; a check the gate deferred under load does not
      if (counted && lockedOut(attempt)) {
        endSession(session, account);
        problemWithChallenge(response, HttpStatus.UNAUTHORIZED, CODE_SESSION_ENDED,
            "the session was ended", HttpStatusDecisionMapper.BEARER_CHALLENGE);
        return;
      }
      verificationProblem(response, error, stepUpChallenge());
      return;
    }
    StringBuilder json = new StringBuilder("{\"satisfied\":true,");
    member(json, FIELD_METHOD, stepUpRequirement.stepUpMethod()).append(',');
    member(json, "proof", verified.get().getOrThrow().proof().method().name());
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  /** Whether TOTP is offered to the account; a failing service answers {@code false}. */
  private boolean offered(SubjectId account) {
    try {
      return verification.offers(tenant, account);
    } catch (RuntimeException serviceFailure) {
      logger().warn("{}: the TOTP offer could not be decided ({})",
          TotpVerificationError.UNAVAILABLE, serviceFailure.getClass().getName());
      return false;
    }
  }

  /** Whether the TOTP path is locked for the counter key; unknown reads as open. */
  private boolean lockedOut(LoginAttemptContext attempt) {
    try {
      return verification.lockout(tenant, attempt).fold(Optional::isPresent, unknown -> false);
    } catch (RuntimeException counterFailure) {
      logger().warn("{}: the lockout of the TOTP path could not be read ({})",
          TotpVerificationError.UNAVAILABLE, counterFailure.getClass().getName());
      return false;
    }
  }

  /** Ends the session of a failed step-up: assurance removed, session record revoked. */
  private void endSession(SessionId session, SubjectId account) {
    if (assurances != null) {
      try {
        assurances.remove(RestAuthenticationAssurance.sessionKey(session));
      } catch (RuntimeException storeFailure) {
        logger().warn("totp/session-end: the assurance could not be removed ({})",
            storeFailure.getClass().getName());
      }
    }
    Optional<SessionStore> store = RestSessionRevocation.findSessionStore();
    if (store.isEmpty()) {
      logger().warn("totp/session-end: no SessionStore is registered with "
          + "RestSessionRevocation; the session of {} keeps its token until it expires",
          LogFieldScrubber.scrub(account.value()));
      return;
    }
    try {
      // SL059 (CWE-613): revokedAt anchors the retention of the REVOKED mark at the revocation;
      // withStatus kept the login instant, and a short retention purged the mark at once.
      store.get().findById(session).ifPresent(
          record -> store.get().save(record.revokedAt(Instant.now(clock))));
    } catch (RuntimeException storeFailure) {
      logger().warn("totp/session-end: the session could not be revoked ({})",
          storeFailure.getClass().getName());
    }
  }

  // ---------------------------------------------------------------------------------------
  // sign-in with the interim token

  /**
   * The code as second factor after the password (Architecture 5.2, TOTP concept A.5): the
   * interim token names the account, the code is checked for that account only on the TOTP path
   * with its own counter, and a refused code counts against the interim token. The token is used
   * up only once the code is accepted; should it be gone by then, the accepted step stays used
   * and the holder signs in again (fail closed).
   */
  private void verify(RestRequest request, RestResponse response, Map<String, Object> body) {
    if (!(body.get(RestSecondFactorTokens.FIELD_INTERIM_TOKEN) instanceof String token)
        || token.isBlank()) {
      invalid(response, RestSecondFactorTokens.FIELD_INTERIM_TOKEN + " is required");
      return;
    }
    Optional<String> code = codeOf(response, body);
    if (code.isEmpty()) {
      return;
    }
    Result<RestSecondFactorTokens.Pending, String> peeked = interim.peek(token);
    if (peeked instanceof Result.Failure<RestSecondFactorTokens.Pending, String> refused) {
      interimProblem(response, refused.error());
      return;
    }
    RestSecondFactorTokens.Pending pending = peeked.getOrThrow();
    SubjectId account = pending.subject();
    String clientAddress = RestClientAddress.resolve(request).orElse(null);
    // SC008 (CWE-307, CWE-639): the counters are keyed on the handler's tenant
    LoginAttemptContext attempt = LoginAttemptContext.now(tenant, account.value(), clientAddress,
        pending.reference());
    SecretValue presented = SecretValue.ofString(code.get());
    Optional<Result<TotpVerification, TotpVerificationError>> verified;
    try {
      verified = guarded(TotpVerificationError.UNAVAILABLE,
          () -> verification.verifySecondFactor(tenant, account, attempt, presented));
    } finally {
      presented.destroy();
    }
    if (verified.isEmpty()) {
      verificationProblem(response, new TotpVerificationError.Unavailable(),
          secondFactorChallenge());
      return;
    }
    if (verified.get() instanceof Result.Failure<TotpVerification, TotpVerificationError> no) {
      if (countsAgainstInterimToken(no.error())) {
        // Architecture 5.2: the password was right and the code is not - counted and audited
        interim.recordFailure(pending, ProofMethod.TOTP, no.error().code(), clientAddress);
      }
      verificationProblem(response, no.error(), secondFactorChallenge());
      return;
    }
    TotpVerification done = verified.get().getOrThrow();
    if (!done.subject().equals(account) || !done.tenant().equals(tenant)) {
      // never expected: the service checks the code of the account it was given
      logger().error("totp/account-mismatch: a code was verified for another account than the "
          + "interim token's");
      verificationProblem(response, new TotpVerificationError.Rejected(), secondFactorChallenge());
      return;
    }
    Result<RestSecondFactorTokens.Pending, String> taken = interim.redeem(token);
    if (taken instanceof Result.Failure<RestSecondFactorTokens.Pending, String> refused) {
      interimProblem(response, refused.error());
      return;
    }
    signIn(response, account, pending.passwordVerifiedAt(), List.of(
        AuthenticationProof.password(pending.passwordVerifiedAt()), done.proof()));
  }

  /**
   * Whether a refused code is counted against the interim token and audited as
   * {@code SecondFactorFailedAfterPassword}: only a code the service checked and refused. A
   * throttle and an unavailable service judged no code; counting them would use up the token's
   * failure budget, and report the password as known to someone else, for a refusal the code had
   * no part in. The bound across attempts is then the login-attempt policy of the TOTP path.
   *
   * @param error the refusal; non-null
   * @return {@code true} when it counts
   */
  static boolean countsAgainstInterimToken(TotpVerificationError error) {
    return error instanceof TotpVerificationError.Rejected;
  }

  /**
   * Issues the token pair, opens the application's session and records its proofs; fails closed.
   * SC016 (CWE-613, CWE-367): the pair is issued for the instant of the password step, so a
   * revocation of the subject's refresh tokens after that step - a password change or reset
   * while the code was outstanding - refuses it.
   */
  private void signIn(RestResponse response, SubjectId subject, Instant passwordVerifiedAt,
                      List<AuthenticationProof> proofs) {
    TokenService.TokenPair pair;
    try {
      pair = tokens.issue(subject, passwordVerifiedAt);
    } catch (IllegalStateException refused) {
      String reason = String.valueOf(refused.getMessage());
      if (reason.startsWith(TokenService.SIGN_IN_GATE_UNAVAILABLE_CODE)) {
        logger().warn("{}: {}", TotpVerificationError.UNAVAILABLE,
            TokenService.SIGN_IN_GATE_UNAVAILABLE_CODE);
        unavailable(response);
        return;
      }
      // the account gate refused, or a revocation overtook the sign-in: a failed sign-in
      logger().info("{}: the token pair was refused ({})", TotpVerificationError.REJECTED,
          reason.startsWith(TokenService.ACCOUNT_INACTIVE_CODE)
              ? TokenService.ACCOUNT_INACTIVE_CODE : TokenService.SUPERSEDED_CODE);
      problemWithChallenge(response, HttpStatus.UNAUTHORIZED, TotpVerificationError.REJECTED,
          "the sign-in was refused", HttpStatusDecisionMapper.BEARER_CHALLENGE);
      return;
    } catch (RuntimeException storeFailure) {
      // the refresh-token store did not answer: fail closed, nothing was handed out
      logger().warn("{}: the token pair could not be issued ({})",
          TotpVerificationError.UNAVAILABLE, storeFailure.getClass().getName());
      unavailable(response);
      return;
    }
    SignIn signIn = new SignIn(tenant, pair,
        proofs.stream().map(AuthenticationProof::method).toList(), passwordVerifiedAt);
    Optional<SessionId> session = opened(signIn);
    if (session.isEmpty()) {
      // fail closed: a pair the application's resolver does not know is of no use, and a pair
      // without a session record escapes revocation and lifetime; it is taken back
      takeBack(pair);
      unavailable(response);
      return;
    }
    if (stepUp != null && !recorded(session.get(), subject, proofs)) {
      // fail closed: a session without its proofs would hold every requiring role withheld and
      // no fresh proof; the pair is taken back instead of handed out
      takeBack(pair);
      abandoned(signIn, session.get());
      unavailable(response);
      return;
    }
    StringBuilder json = new StringBuilder("{");
    member(json, "subjectId", pair.subjectId().value()).append(',');
    member(json, "accessToken", pair.accessToken()).append(',');
    member(json, "accessExpiresAt", pair.accessExpiresAt().toString()).append(',');
    member(json, "refreshToken", pair.refreshToken()).append(',');
    member(json, "refreshExpiresAt", pair.refreshExpiresAt().toString());
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  /** Runs the sign-in hook; the session id it answers, or empty when it refused or failed. */
  private Optional<SessionId> opened(SignIn signIn) {
    Result<SessionId, String> opened;
    try {
      opened = signInHook.opened(signIn);
    } catch (RuntimeException hookFailure) {
      logger().warn("{}: the sign-in hook failed ({})", TotpVerificationError.UNAVAILABLE,
          hookFailure.getClass().getName());
      return Optional.empty();
    }
    if (opened == null) {
      logger().warn("{}: the sign-in hook answered null", TotpVerificationError.UNAVAILABLE);
      return Optional.empty();
    }
    return opened.fold(session -> {
      if (session == null) {
        logger().warn("{}: the sign-in hook answered no session id",
            TotpVerificationError.UNAVAILABLE);
        return Optional.<SessionId>empty();
      }
      return Optional.of(session);
    }, refusal -> {
      logger().warn("{}: the sign-in hook refused the session ({})",
          TotpVerificationError.UNAVAILABLE, LogFieldScrubber.scrub(String.valueOf(refusal)));
      return Optional.<SessionId>empty();
    });
  }

  /** Tells the hook that the session it opened will not be used; its failure changes nothing. */
  private void abandoned(SignIn signIn, SessionId session) {
    try {
      signInHook.abandoned(signIn, session);
    } catch (RuntimeException hookFailure) {
      logger().warn("totp/sign-in-abandoned: the sign-in hook could not discard the session ({})",
          hookFailure.getClass().getName());
    }
  }

  /** Revokes the refresh token of a pair that is not handed out; a store failure is logged. */
  private void takeBack(TokenService.TokenPair pair) {
    try {
      tokens.revoke(pair.refreshToken());
    } catch (RuntimeException storeFailure) {
      // the pair never left the server; its refresh token expires unused
      logger().warn("totp/sign-in-abandoned: the refresh token could not be revoked ({})",
          storeFailure.getClass().getName());
    }
  }

  private boolean recorded(SessionId session, SubjectId subject,
                           List<AuthenticationProof> proofs) {
    try {
      SessionId key = RestAuthenticationAssurance.sessionKey(session);
      for (AuthenticationProof proof : proofs) {
        Result<AuthenticationAssurance, AssuranceStoreRefusal> stored =
            stepUp.recordProof(key, tenant, subject, proof);
        if (stored instanceof Result.Failure<AuthenticationAssurance, AssuranceStoreRefusal> no) {
          logger().warn("{}: the sign-in proof was refused ({})",
              TotpVerificationError.UNAVAILABLE, no.error().code());
          return false;
        }
      }
      return true;
    } catch (RuntimeException storeFailure) {
      logger().warn("{}: the sign-in proofs could not be recorded ({})",
          TotpVerificationError.UNAVAILABLE, storeFailure.getClass().getName());
      return false;
    }
  }

  // ---------------------------------------------------------------------------------------
  // administration

  private void adminStatus(RestRequest request, RestResponse response) {
    Optional<SubjectId> account = accountOf(request, response);
    if (account.isEmpty()) {
      return;
    }
    Optional<Optional<TotpCredentialSummary>> summary = guarded(
        TotpAdministrationError.UNAVAILABLE,
        () -> administration.credentialOf(tenant, account.get()));
    if (summary.isEmpty()) {
      administrationProblem(response, new TotpAdministrationError.Unavailable());
      return;
    }
    StringBuilder json = new StringBuilder("{");
    member(json, "subjectId", account.get().value()).append(',');
    summary(json, summary.get());
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  private void adminReset(RestRequest request, RestResponse response, Map<String, Object> body,
                          JCustosSubject administrator, SessionId session) {
    Optional<SubjectId> account = accountOf(request, response);
    if (account.isEmpty()) {
      return;
    }
    if (!(body.get(FIELD_REASON) instanceof String reason) || reason.isBlank()
        || reason.length() > MAX_REASON_LENGTH
        || reason.chars().anyMatch(Character::isISOControl)) {
      invalid(response, FIELD_REASON + " is required, 1 to " + MAX_REASON_LENGTH
          + " characters and no control characters");
      return;
    }
    // the step-up endpoints record the fresh proof under the session key of the session
    TotpAdminAction action = new TotpAdminAction(tenant, SubjectId.of(administrator.subjectId()),
        reason, RestAuthenticationAssurance.sessionKey(session));
    Optional<Result<TotpResetOutcome, TotpAdministrationError>> reset = guarded(
        TotpAdministrationError.UNAVAILABLE,
        () -> administration.reset(tenant, account.get(), action));
    if (reset.isEmpty()) {
      administrationProblem(response, new TotpAdministrationError.Unavailable());
      return;
    }
    if (reset.get() instanceof Result.Failure<TotpResetOutcome, TotpAdministrationError> no) {
      administrationProblem(response, no.error());
      return;
    }
    TotpResetOutcome outcome = reset.get().getOrThrow();
    StringBuilder json = new StringBuilder("{");
    member(json, "subjectId", outcome.subject().value()).append(',');
    json.append("\"credentialRemoved\":").append(outcome.credentialRemoved()).append(',');
    json.append("\"enrolmentsRetired\":").append(outcome.enrolmentsRetired()).append(',');
    member(json, "at", outcome.at().toString());
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  /** The account of {@value #PARAM_USER}; answers {@code 400} otherwise. */
  private static Optional<SubjectId> accountOf(RestRequest request, RestResponse response) {
    Map<String, List<String>> parameters = request.queryParameterValues();
    List<String> values = parameters == null ? null : parameters.get(PARAM_USER);
    if (values == null || values.size() != 1) {
      invalid(response, "the query parameter " + PARAM_USER + " is required once");
      return Optional.empty();
    }
    String user = values.getFirst();
    if (user == null || user.isBlank() || user.length() > MAX_USER_LENGTH
        || user.chars().anyMatch(Character::isISOControl)) {
      invalid(response, PARAM_USER + " must have 1 to " + MAX_USER_LENGTH
          + " characters and no control characters");
      return Optional.empty();
    }
    return Optional.of(SubjectId.of(user));
  }

  // ---------------------------------------------------------------------------------------
  // request members

  /** The code of a request; answers {@code 400} when it is missing, blank or too long. */
  private static Optional<String> codeOf(RestResponse response, Map<String, Object> body) {
    if (!(body.get(FIELD_CODE) instanceof String code) || code.isBlank()
        || code.length() > MAX_CODE_LENGTH) {
      invalid(response, FIELD_CODE + " is required, at most " + MAX_CODE_LENGTH + " characters");
      return Optional.empty();
    }
    return Optional.of(code);
  }

  /** Runs a service call; empty when it threw (logged by class name only). */
  private <T> Optional<T> guarded(String code, Supplier<T> call) {
    try {
      return Optional.ofNullable(call.get());
    } catch (RuntimeException serviceFailure) {
      logger().warn("{}: a TOTP service call failed ({})", code,
          serviceFailure.getClass().getName());
      return Optional.empty();
    }
  }

  // ---------------------------------------------------------------------------------------
  // answers

  /**
   * The status of a refused enrolment, confirmation or removal.
   *
   * @param error the refusal; non-null
   * @return the status
   */
  public static HttpStatus enrolmentStatus(TotpEnrolmentError error) {
    Objects.requireNonNull(error, "error must not be null");
    return switch (error) {
      case TotpEnrolmentError.NotAllowedForAccount ignored -> HttpStatus.FORBIDDEN;
      case TotpEnrolmentError.FreshProofRequired ignored -> HttpStatus.UNAUTHORIZED;
      case TotpEnrolmentError.CodeRejected ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case TotpEnrolmentError.EnrolmentInvalid ignored -> HttpStatus.GONE;
      case TotpEnrolmentError.NotEnrolled ignored -> HttpStatus.NOT_FOUND;
      case TotpEnrolmentError.RemovalRefused ignored -> HttpStatus.CONFLICT;
      case TotpEnrolmentError.Throttled ignored -> HttpStatus.TOO_MANY_REQUESTS;
      case TotpEnrolmentError.Unavailable ignored -> HttpStatus.SERVICE_UNAVAILABLE;
    };
  }

  /**
   * The status of a refused sign-in or step-up code.
   *
   * @param error the refusal; non-null
   * @return the status
   */
  public static HttpStatus verificationStatus(TotpVerificationError error) {
    Objects.requireNonNull(error, "error must not be null");
    return switch (error) {
      case TotpVerificationError.Rejected ignored -> HttpStatus.UNAUTHORIZED;
      case TotpVerificationError.NotAccepted ignored -> HttpStatus.FORBIDDEN;
      case TotpVerificationError.Throttled ignored -> HttpStatus.TOO_MANY_REQUESTS;
      case TotpVerificationError.Unavailable ignored -> HttpStatus.SERVICE_UNAVAILABLE;
    };
  }

  /**
   * The status of a refused administrative reset.
   *
   * @param error the refusal; non-null
   * @return the status
   */
  public static HttpStatus administrationStatus(TotpAdministrationError error) {
    Objects.requireNonNull(error, "error must not be null");
    return switch (error) {
      case TotpAdministrationError.SelfResetRefused ignored -> HttpStatus.FORBIDDEN;
      case TotpAdministrationError.FreshProofRequired ignored -> HttpStatus.UNAUTHORIZED;
      case TotpAdministrationError.NotEnrolled ignored -> HttpStatus.NOT_FOUND;
      case TotpAdministrationError.Unavailable ignored -> HttpStatus.SERVICE_UNAVAILABLE;
    };
  }

  private static void enrolmentProblem(RestResponse response, TotpEnrolmentError error) {
    HttpStatus status = enrolmentStatus(error);
    switch (error) {
      case TotpEnrolmentError.FreshProofRequired fresh -> {
        // a requirement the password meets (first set-up) is met by signing in again; every
        // other one by the step-up with a second factor
        String method = fresh.requirement().accepted().contains(ProofMethod.PASSWORD)
            ? REAUTH
            : fresh.requirement().stepUpMethod();
        response.header(RestHeaders.WWW_AUTHENTICATE, stepUpChallenge(method));
        StringBuilder json = new StringBuilder("{");
        member(json, FIELD_ERROR_CODE, error.code()).append(',');
        member(json, FIELD_MESSAGE, "confirm the session first").append(',');
        member(json, FIELD_METHOD, method);
        json.append('}');
        json(response, status, json.toString());
      }
      case TotpEnrolmentError.Throttled throttled ->
          throttled(response, throttled.code(), throttled.retryAfter());
      case TotpEnrolmentError.NotAllowedForAccount ignored -> problem(response, status,
          error.code(), "the account's rule does not accept TOTP");
      case TotpEnrolmentError.CodeRejected ignored -> problem(response, status, error.code(),
          "the code was not accepted; the set-up stays open");
      case TotpEnrolmentError.EnrolmentInvalid ignored -> problem(response, status, error.code(),
          "the set-up is no longer open; start again");
      case TotpEnrolmentError.NotEnrolled ignored -> problem(response, status, error.code(),
          "TOTP is not set up");
      case TotpEnrolmentError.RemovalRefused ignored -> problem(response, status, error.code(),
          "the account's rule needs TOTP; an administrator resets it");
      case TotpEnrolmentError.Unavailable ignored -> problem(response, status, error.code(),
          MESSAGE_TRY_AGAIN_LATER);
    }
  }

  /** Sign-in and step-up: one answer for every refused code (CWE-203). */
  private void verificationProblem(RestResponse response, TotpVerificationError error,
                                   String challenge) {
    HttpStatus status = verificationStatus(error);
    switch (error) {
      case TotpVerificationError.Rejected ignored -> {
        logger().info("{}", TotpVerificationError.REJECTED);
        problemWithChallenge(response, status, error.code(), "the code was not accepted",
            challenge);
      }
      case TotpVerificationError.Throttled throttled ->
          throttled(response, throttled.code(), throttled.retryAfter());
      case TotpVerificationError.NotAccepted notAccepted -> {
        StringBuilder json = new StringBuilder("{");
        member(json, FIELD_ERROR_CODE, error.code()).append(',');
        member(json, FIELD_MESSAGE, "a TOTP code cannot confirm this session").append(',');
        member(json, FIELD_METHOD, notAccepted.requirement().stepUpMethod());
        json.append('}');
        json(response, status, json.toString());
      }
      case TotpVerificationError.Unavailable ignored -> problem(response, status, error.code(),
          MESSAGE_TRY_AGAIN_LATER);
    }
  }

  private static void administrationProblem(RestResponse response,
                                            TotpAdministrationError error) {
    HttpStatus status = administrationStatus(error);
    switch (error) {
      case TotpAdministrationError.SelfResetRefused ignored -> problem(response, status,
          error.code(), "the own TOTP is reset by another administrator");
      case TotpAdministrationError.FreshProofRequired fresh -> problemWithChallenge(response,
          status, error.code(), "confirm the session with a second factor",
          stepUpChallenge(fresh.requirement().stepUpMethod()));
      case TotpAdministrationError.NotEnrolled ignored -> problem(response, status, error.code(),
          "the account has no TOTP");
      case TotpAdministrationError.Unavailable ignored -> problem(response, status, error.code(),
          MESSAGE_TRY_AGAIN_LATER);
    }
  }

  private static void interimProblem(RestResponse response, String code) {
    if (RestSecondFactorTokens.CODE_UNAVAILABLE.equals(code)) {
      unavailable(response);
      return;
    }
    problemWithChallenge(response, HttpStatus.UNAUTHORIZED, RestSecondFactorTokens.CODE_REJECTED,
        "sign in with the password again", HttpStatusDecisionMapper.BEARER_CHALLENGE);
  }

  private String stepUpChallenge() {
    return stepUpChallenge(stepUpRequirement.stepUpMethod());
  }

  private static String secondFactorChallenge() {
    return stepUpChallenge(MFA);
  }

  /** {@code WWW-Authenticate: StepUp method="..."} for a step-up {@code method}. */
  static String stepUpChallenge(String method) {
    return HttpStatusDecisionMapper.STEP_UP_SCHEME + " method=\"" + method + "\"";
  }

  /** The members of a credential summary: {@code enrolled} and, when set up, how. */
  private static void summary(StringBuilder json, Optional<TotpCredentialSummary> summary) {
    json.append("\"enrolled\":").append(summary.isPresent());
    if (summary.isEmpty()) {
      return;
    }
    TotpCredentialSummary shown = summary.get();
    json.append(',');
    member(json, "algorithm", shown.algorithm().otpauthName()).append(',');
    json.append("\"digits\":").append(shown.digits()).append(',');
    member(json, "createdAt", shown.createdAt().toString());
    if (shown.lastUsedAt().isPresent()) {
      json.append(',');
      member(json, "lastUsedAt", shown.lastUsedAt().get().toString());
    }
  }

  /** {@code 429} with {@code Retry-After}. */
  private static void throttled(RestResponse response, String code, Duration retryAfter) {
    response.header(RestThrottleResponses.RETRY_AFTER,
        RestThrottleResponses.retryAfterValue(retryAfter));
    problem(response, HttpStatus.TOO_MANY_REQUESTS, code, MESSAGE_TRY_AGAIN_LATER);
  }

  private static void unavailable(RestResponse response) {
    problem(response, HttpStatus.SERVICE_UNAVAILABLE, TotpVerificationError.UNAVAILABLE,
        MESSAGE_TRY_AGAIN_LATER);
  }

  private static void invalid(RestResponse response, String message) {
    problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST, message);
  }

  private static void problemWithChallenge(RestResponse response, HttpStatus status, String code,
                                           String message, String challenge) {
    response.header(RestHeaders.WWW_AUTHENTICATE, challenge);
    problem(response, status, code, message);
  }

  private static void problem(RestResponse response, HttpStatus status, String code,
                              String message) {
    StringBuilder json = new StringBuilder("{");
    member(json, FIELD_ERROR_CODE, code).append(',');
    member(json, FIELD_MESSAGE, message);
    json.append('}');
    json(response, status, json.toString());
  }

  private static void json(RestResponse response, HttpStatus status, String body) {
    response.header(HEADER_CONTENT_TYPE, MediaType.APPLICATION_JSON.withCharsetUtf8());
    response.status(status);
    response.body(body);
  }

  private static StringBuilder member(StringBuilder json, String name, String value) {
    json.append('"').append(name).append("\":\"");
    RestLockoutAdministrationHandler.escape(json, value);
    return json.append('"');
  }

  /** A secret member; the characters the secret handed out are overwritten afterwards. */
  private static StringBuilder secretMember(StringBuilder json, String name, SecretValue value) {
    char[] chars = value.asChars();
    try {
      return member(json, name, new String(chars));
    } finally {
      Arrays.fill(chars, '\0');
    }
  }

  /** The endpoints: method, path relative to their base, and whether the base is administrative. */
  private enum Route {
    STATUS(METHOD_GET, PATH_ROOT, false),
    ENROLMENT(METHOD_POST, PATH_ENROLMENT, false),
    ENROLMENT_CONFIRM(METHOD_POST, PATH_ENROLMENT_CONFIRM, false),
    REMOVE(METHOD_DELETE, PATH_ROOT, false),
    VERIFY(METHOD_POST, PATH_VERIFY, false),
    STEP_UP(METHOD_POST, PATH_STEP_UP, false),
    ADMIN_STATUS(METHOD_GET, PATH_ROOT, true),
    ADMIN_RESET(METHOD_POST, PATH_ADMIN_RESET, true);

    private final String method;
    private final String path;
    private final boolean administrative;

    Route(String method, String path, boolean administrative) {
      this.method = method;
      this.path = path;
      this.administrative = administrative;
    }

    /** Whether the route reads a JSON body: every {@code POST}. */
    boolean takesBody() {
      return METHOD_POST.equals(method);
    }
  }

  /**
   * A sign-in with a TOTP code through {@value #PATH_VERIFY}, as the {@link SignInHook} sees it.
   *
   * @param tenant  the tenant of the handler and of the pair; non-null
   * @param pair    the token pair that will be answered; its {@code toString()} masks both
   *                tokens; non-null
   * @param methods the proof methods of the sign-in, in the order they were proved
   *                ({@code PASSWORD} then {@code TOTP}); non-null, not empty
   * @param authenticatedAt when the sign-in's first step was proved - the password check of the
   *                interim token ({@code RestSecondFactorTokens.Pending#passwordVerifiedAt()});
   *                the pair was issued for this instant, and a hook may compare it with the
   *                account's last credential change (since 00.87.00, SC016); non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record SignIn(TenantId tenant, TokenService.TokenPair pair, List<ProofMethod> methods,
                       Instant authenticatedAt) {

    /** Validates the components and copies the methods. */
    public SignIn {
      Objects.requireNonNull(tenant, "tenant must not be null");
      Objects.requireNonNull(pair, "pair must not be null");
      methods = List.copyOf(Objects.requireNonNull(methods, "methods must not be null"));
      if (methods.isEmpty()) {
        throw new IllegalArgumentException("a sign-in has at least one proof method");
      }
      Objects.requireNonNull(authenticatedAt, "authenticatedAt must not be null");
    }

    /**
     * The form of 00.86.00, without the instant of the first step: {@link #authenticatedAt()}
     * is the instant of construction, which for a sign-in built right after its pair is the
     * pair's issuance. The handler always uses the canonical constructor.
     *
     * @param tenant  the tenant of the handler and of the pair; non-null
     * @param pair    the token pair; non-null
     * @param methods the proof methods; non-null, not empty
     */
    public SignIn(TenantId tenant, TokenService.TokenPair pair, List<ProofMethod> methods) {
      this(tenant, pair, methods, Instant.now());
    }

    /** @return the subject the pair authenticates */
    public SubjectId subject() {
      return pair.subjectId();
    }
  }

  /**
   * The application's part of every sign-in through {@value #PATH_VERIFY}: {@link TokenService}
   * keeps no record of the access tokens it issues, so the application records the pair - and
   * opens its session - before the client receives it. The contract is that of the sign-in hook
   * of {@code jCustos-webauthn-rest}; one application class may implement both.
   *
   * <p>Fail closed: a hook that answers a failure, throws, or answers no session id makes the
   * handler revoke the pair's refresh token and answer {@code 503}; the pair is never
   * written.</p>
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  @FunctionalInterface
  public interface SignInHook {

    /**
     * Opens the application's session for a new token pair; called after the pair is issued and
     * before its proofs are recorded and it is written.
     *
     * @param signIn the sign-in; non-null
     * @return the session id the application's resolver will report for requests that carry the
     *         pair's access token; or a failure with a stable code (no secret: it is logged),
     *         which refuses the sign-in
     */
    Result<SessionId, String> opened(SignIn signIn);

    /**
     * The session {@link #opened} answered will not be used: the proofs of the sign-in could not
     * be recorded, the pair's refresh token is revoked and the pair is not written. The default
     * does nothing; a failure here is logged and changes nothing.
     *
     * @param signIn  the sign-in; non-null
     * @param session the session id {@link #opened} answered; non-null
     */
    default void abandoned(SignIn signIn, SessionId session) {
      // nothing recorded beyond what the hook itself keeps
    }
  }

  /**
   * Configures a {@link TotpRestHandler}. Not thread-safe.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private TenantId tenant = TenantId.DEFAULT;
    private String mountPath = DEFAULT_MOUNT_PATH;
    private String administrationPath = DEFAULT_ADMINISTRATION_PATH;
    private RestOriginGuard guard;
    private RestSubjectResolver subjects;
    private TotpEnrolmentService enrolment;
    private Function<JCustosSubject, String> accountNames;
    private TotpVerificationService verification;
    private TokenService tokens;
    private SignInHook signInHook;
    private RestSecondFactorTokens interim;
    private AuthenticationAssuranceStore assurances;
    private StepUpService stepUp;
    private StepUpRequirement stepUpRequirement =
        StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE);
    private TotpAdministration administration;
    private RestAuthorizationFilter administrationFilter;
    private Clock clock = Clock.systemUTC();

    private Builder() {
    }

    /**
     * @param tenant the tenant of the services and of the sign-ins; non-null; default
     *               {@link TenantId#DEFAULT}
     * @return this builder
     */
    public Builder tenant(TenantId tenant) {
      this.tenant = Objects.requireNonNull(tenant, "tenant must not be null");
      return this;
    }

    /**
     * @param mountPath the path the holder's endpoints are relative to, starting with {@code /},
     *                  neither {@code /} itself nor ending with {@code /}; non-null; default
     *                  {@value #DEFAULT_MOUNT_PATH}
     * @return this builder
     */
    public Builder mountPath(String mountPath) {
      this.mountPath = checkedPath(mountPath, "mountPath");
      return this;
    }

    /**
     * @param administrationPath the path the administration endpoints are relative to, starting
     *                           with {@code /}, neither {@code /} itself nor ending with
     *                           {@code /}; non-null; default {@value #DEFAULT_ADMINISTRATION_PATH}
     * @return this builder
     */
    public Builder administrationPath(String administrationPath) {
      this.administrationPath = checkedPath(administrationPath, "administrationPath");
      return this;
    }

    private static String checkedPath(String path, String name) {
      Objects.requireNonNull(path, name + " must not be null");
      if (!path.startsWith("/") || path.length() < 2 || path.endsWith("/")) {
        throw new IllegalArgumentException(name + " starts with /, is not / and does not end "
            + "with /");
      }
      return path;
    }

    /**
     * @param guard the CSRF guard every request runs first; non-null; default the guard
     *              installed for the process ({@link RestOriginGuard#installed()}), otherwise
     *              {@link RestOriginGuard#sameOrigin()}
     * @return this builder
     */
    public Builder originGuard(RestOriginGuard guard) {
      this.guard = Objects.requireNonNull(guard, "guard must not be null");
      return this;
    }

    /**
     * @param subjects resolves the subject and the session id of a signed-in request; enables
     *                 the set-up, the removal, the step-up and the administration; non-null
     * @return this builder
     */
    public Builder subjectResolver(RestSubjectResolver subjects) {
      this.subjects = Objects.requireNonNull(subjects, "subjects must not be null");
      return this;
    }

    /**
     * Enables the holder's set-up: the status, {@value #PATH_ENROLMENT},
     * {@value #PATH_ENROLMENT_CONFIRM} and the removal. The service checks the fresh proof over
     * its step-up service, which must read the assurance store the sign-ins and step-ups record
     * into ({@link #assurance}); it finds the proof under
     * {@link RestAuthenticationAssurance#sessionKey}.
     *
     * @param enrolment    the service of the handler's tenant; non-null
     * @param accountNames the name the authenticator app shows for the account - a user name or
     *                     an e-mail address, never the internal subject id (TOTP concept A.4);
     *                     a name that is blank or contains a colon or a control character, and
     *                     a function that throws, start nothing ({@code 503}); non-null
     * @return this builder
     */
    public Builder enrolment(TotpEnrolmentService enrolment,
                             Function<JCustosSubject, String> accountNames) {
      this.enrolment = Objects.requireNonNull(enrolment, "enrolment must not be null");
      this.accountNames = Objects.requireNonNull(accountNames, "accountNames must not be null");
      return this;
    }

    /**
     * Enables the code as second factor ({@value #PATH_VERIFY}, with {@link #signIn} and
     * {@link #secondFactor}) and the step-up ({@value #PATH_STEP_UP}, with
     * {@link #subjectResolver}). The service records the step-up proof over its own step-up
     * service, which must write the assurance store of {@link #assurance}.
     *
     * @param verification the service of the handler's tenant; non-null
     * @return this builder
     */
    public Builder verification(TotpVerificationService verification) {
      this.verification = Objects.requireNonNull(verification, "verification must not be null");
      return this;
    }

    /**
     * @param tokens issues the token pair of a sign-in with a code; enables {@value #PATH_VERIFY}
     *               together with {@link #onSignIn(SignInHook)}; its tenant must be the
     *               handler's; non-null
     * @return this builder
     */
    public Builder signIn(TokenService tokens) {
      this.tokens = Objects.requireNonNull(tokens, "tokens must not be null");
      return this;
    }

    /**
     * @param hook opens the application's session for the token pair of every sign-in, before
     *             the pair is written; required with {@link #signIn(TokenService)}; non-null
     * @return this builder
     */
    public Builder onSignIn(SignInHook hook) {
      this.signInHook = Objects.requireNonNull(hook, "hook must not be null");
      return this;
    }

    /**
     * @param interim the interim tokens of the password login; of the handler's tenant; non-null
     * @return this builder
     */
    public Builder secondFactor(RestSecondFactorTokens interim) {
      this.interim = Objects.requireNonNull(interim, "interim must not be null");
      return this;
    }

    /**
     * Sets the store of the session assurances. Every sign-in adds a session to this bounded
     * store. Remove the assurance where the session ends -
     * {@link RestAuthenticationAssurance#endSessionOf} in the logout endpoint,
     * {@link RestAuthenticationAssurance#logoutListener()} on the {@code LogoutService}, the REST
     * filters for revoked and expired sessions once the lookup is installed - and bound the store
     * by the application's session lifetime, which a full store uses to drop abandoned sessions
     * (RF02). Otherwise the store fills, and every further sign-in is refused with {@code 503}.
     *
     * @param assurances the store of the session assurances: the proofs of every sign-in are
     *                   recorded there (over a {@link StoreBackedStepUpService} unless
     *                   {@link #stepUpService} names another), and a step-up that reaches the
     *                   lockout removes the session's assurance; non-null
     * @return this builder
     */
    public Builder assurance(AuthenticationAssuranceStore assurances) {
      this.assurances = Objects.requireNonNull(assurances, "assurances must not be null");
      return this;
    }

    /**
     * @param stepUp the step-up service that records the proofs of a sign-in; non-null; default
     *               a {@link StoreBackedStepUpService} over {@link #assurance}
     * @return this builder
     */
    public Builder stepUpService(StepUpService stepUp) {
      this.stepUp = Objects.requireNonNull(stepUp, "stepUp must not be null");
      return this;
    }

    /**
     * @param requirement what {@value #PATH_STEP_UP} confirms; a TOTP code must be able to meet
     *                    it ({@link TotpVerificationService#acceptsTotp}); non-null; default
     *                    {@code StepUpRequirement.secondFactor(DEFAULT_MAX_AGE)}
     * @return this builder
     * @throws IllegalArgumentException when a TOTP code cannot meet the requirement
     */
    public Builder stepUpRequirement(StepUpRequirement requirement) {
      Objects.requireNonNull(requirement, "requirement must not be null");
      if (!TotpVerificationService.acceptsTotp(requirement)) {
        throw new IllegalArgumentException("a step-up with a TOTP code needs a requirement that "
            + "accepts TOTP and asks for no level above MULTI_FACTOR");
      }
      this.stepUpRequirement = requirement;
      return this;
    }

    /**
     * Enables the administration ({@value #DEFAULT_ADMINISTRATION_PATH} unless configured). Every
     * request passes {@code filter} against
     * {@code @RequiresPermission(}{@value TotpAdministration#PERMISSION}{@code )} before
     * anything else; there is deliberately no way to offer the administration without a filter.
     * The administration checks the administrator's fresh proof over its step-up service, which
     * must read the assurance store of {@link #assurance}. An administration without a change
     * listener ({@link TotpAdministration#revokesSessions()}) refuses every reset with
     * {@code 503}; {@link #build()} logs {@code totp/admin-reset-unavailable} (WARN) for it
     * (SC009).
     *
     * @param administration the administration of the handler's tenant; non-null
     * @param filter         the application's authorisation filter, over the same subject
     *                       resolver as {@link #subjectResolver}; non-null
     * @return this builder
     */
    public Builder administration(TotpAdministration administration,
                                  RestAuthorizationFilter filter) {
      this.administration = Objects.requireNonNull(administration,
          "administration must not be null");
      this.administrationFilter = Objects.requireNonNull(filter, "filter must not be null");
      return this;
    }

    /**
     * SC080 (CWE-613): the clock of the session end after a failed step-up - the instant the
     * {@code REVOKED} record is anchored at ({@link eu.jsentinel.jcustos.session.SessionRecord#revokedAt}),
     * from which a {@code SweepingSessionStore} counts its retention. Pass the clock of the
     * session store and policy so that a revocation and its retention are measured on one time
     * line.
     *
     * @param clock the clock; non-null; default {@link Clock#systemUTC()}
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock must not be null");
      return this;
    }

    /**
     * @return the handler
     * @throws IllegalArgumentException when the interim tokens belong to another tenant, or the
     *                                  mount and the administration path are the same
     * @throws IllegalStateException    when {@link #signIn(TokenService)} is configured without
     *                                  {@link #onSignIn(SignInHook)}: the issued access token
     *                                  would be known to no resolver and no session store
     */
    public TotpRestHandler build() {
      if (tokens != null && signInHook == null) {
        throw new IllegalStateException("signIn(tokens) needs onSignIn(hook): TokenService keeps "
            + "no record of its access tokens, so the application must open the session of "
            + "every pair");
      }
      if (interim != null && !interim.tenant().equals(tenant)) {
        throw new IllegalArgumentException("the interim tokens belong to tenant "
            + interim.tenant().value() + ", the handler to " + tenant.value());
      }
      if (mountPath.equals(administrationPath)) {
        throw new IllegalArgumentException("the mount path and the administration path must "
            + "differ");
      }
      if (stepUp == null && assurances != null) {
        stepUp = new StoreBackedStepUpService(assurances);
      }
      TotpRestHandler handler = new TotpRestHandler(this);
      if (administration != null && !administration.revokesSessions()) {
        // SC009: reported at start-up, not first during an incident
        handler.logger().warn("totp/admin-reset-unavailable: the TOTP administration has no "
            + "change listener; every reset will be refused as unavailable - configure "
            + "withChangeListener(...) with a RevokingCredentialChangeListener built with "
            + "failClosed()");
      }
      return handler;
    }
  }
}
