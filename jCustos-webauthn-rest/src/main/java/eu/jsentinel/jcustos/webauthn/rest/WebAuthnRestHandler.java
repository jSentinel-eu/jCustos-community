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
package eu.jsentinel.jcustos.webauthn.rest;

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
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.rest.BodyRestRequest;
import eu.jsentinel.jcustos.rest.HttpStatusDecisionMapper;
import eu.jsentinel.jcustos.rest.RestAuditCorrelation;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestAuthenticationFilter;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestHeaders;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSecondFactorTokens;
import eu.jsentinel.jcustos.rest.RestSessionRevocation;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.rest.RestThrottleResponses;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.util.json.BoundedJson;
import eu.jsentinel.jcustos.webauthn.FreshProofCheck;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The WebAuthn ceremony endpoints over REST (00.86.00, S10a; Architecture-WebAuthn 5.1-5.4,
 * 6.7, 6.10, 7.2): registration of a key from a signed-in session, sign-in with a key - as second
 * factor after the password or without a password - and the step-up of a signed-in session.
 *
 * <p><strong>Endpoints.</strong> Paths are relative to the mount path
 * ({@value #DEFAULT_MOUNT_PATH} unless configured); every endpoint takes {@code POST} with a JSON
 * object ({@code Content-Type: application/json}) and answers JSON with
 * {@code Cache-Control: no-store}:</p>
 * <table>
 *   <caption>Endpoints</caption>
 *   <tr><th>Path</th><th>Body</th><th>Answer</th><th>Needs</th></tr>
 *   <tr><td>{@value #PATH_REGISTRATION_OPTIONS}</td><td>{@code {"displayName"?}}</td>
 *       <td>{@code 200} options</td><td>signed in, fresh proof</td></tr>
 *   <tr><td>{@value #PATH_REGISTRATION}</td><td>{@code {"ceremonyId", "credential"}}</td>
 *       <td>{@code 201} the key</td><td>signed in</td></tr>
 *   <tr><td>{@value #PATH_AUTHENTICATION_OPTIONS}</td><td>{@code {}} (passwordless) or
 *       {@code {"interimToken"}} (second factor)</td><td>{@code 200} options</td>
 *       <td>-</td></tr>
 *   <tr><td>{@value #PATH_AUTHENTICATION}</td>
 *       <td>{@code {"ceremonyId", "credential", "interimToken"?}}</td>
 *       <td>{@code 200} token pair</td><td>-</td></tr>
 *   <tr><td>{@value #PATH_STEP_UP_OPTIONS}</td><td>{@code {}}</td>
 *       <td>{@code 200} options</td><td>signed in</td></tr>
 *   <tr><td>{@value #PATH_STEP_UP}</td><td>{@code {"ceremonyId", "credential"}}</td>
 *       <td>{@code 200} satisfied</td><td>signed in</td></tr>
 * </table>
 * <p>Options are {@code {"ceremonyId", "publicKey", "expiresAt"}}: {@code publicKey} is the
 * WebAuthn JSON form for {@code PublicKeyCredential.parseCreationOptionsFromJSON} or
 * {@code parseRequestOptionsFromJSON}, {@code ceremonyId} an opaque handle the client sends back
 * unchanged with the {@code PublicKeyCredential} as {@code credential} (its {@code toJSON()}). The
 * credential JSON is handed to the {@link WebAuthnCeremonyService} as text; this module parses
 * the request with {@link BoundedJson} only and never verifies a credential itself.</p>
 *
 * <p><strong>Two-factor sign-in.</strong> The application's password login answers an account
 * that needs a second factor with the interim token of {@link RestSecondFactorTokens}
 * ({@code 401}, {@code WWW-Authenticate: StepUp method="MFA"}). The token opens
 * {@value #PATH_AUTHENTICATION_OPTIONS} and {@value #PATH_AUTHENTICATION} for that account only,
 * the ceremony is bound to it, every failed key counts against it, and it is used up when the
 * key is proved. Only then does {@link TokenService} issue the token pair, and the session's
 * assurance receives the {@code PASSWORD} proof (dated when the password was verified) and the
 * key proof. A passwordless sign-in records the key proof alone.</p>
 *
 * <p><strong>Sessions.</strong> A signed-in endpoint runs behind a {@link RestAuthenticationFilter}
 * over the configured {@link RestSubjectResolver}: session revocation and lifetime apply as on
 * every other protected route. Its ceremonies are bound to the session id the resolver reports;
 * the assurance of that session is stored under {@link RestAuthenticationAssurance#sessionKey}.
 * A registration needs a fresh proof in that session - configure the ceremony service with
 * {@link #freshProofCheck(AuthenticationAssuranceStore)}.</p>
 *
 * <p><strong>The application's session of a sign-in.</strong> {@link TokenService} keeps no
 * record of the access tokens it issues, so the application's resolver cannot recognise one by
 * itself. Every sign-in therefore runs the {@link SignInHook} of
 * {@link Builder#onSignIn(SignInHook)} - required with {@link Builder#signIn(TokenService)} -
 * after the pair is issued and before it is written: the application records the pair (the
 * access token for its resolver, a {@code SessionRecord} for revocation and lifetime) and
 * answers the session id its resolver will report for requests that carry the access token.
 * The proofs of the sign-in are stored under {@link RestAuthenticationAssurance#sessionKey} of
 * that id. A hook that refuses or fails, and a proof that cannot be recorded, take the pair back
 * (the refresh token is revoked, {@link SignInHook#abandoned} is told) and answer {@code 503};
 * the client never sees a pair whose session is not in place (fail closed). A session id that
 * stays the same when the refresh endpoint rotates the pair keeps the proofs across the
 * rotation; an application whose session id changes with the access token moves them with
 * {@link RestAuthenticationAssurance#rekey} in its refresh endpoint - otherwise they are lost
 * with the first rotation, and the session holds every key-requiring role withheld until the
 * next sign-in.</p>
 *
 * <p><strong>Protection.</strong></p>
 * <ul>
 *   <li>CSRF (CWE-352, Architecture 6.10): every endpoint changes state and runs the
 *       {@link RestOriginGuard} first. The default guard compares an {@code Origin} header with
 *       the configured WebAuthn origin only (its allowlist replaces the comparison with
 *       {@code Host}); like every {@link RestOriginGuard} it also passes a request for which
 *       the browser vouches with {@code Sec-Fetch-Site: same-origin} or {@code none}, and a
 *       request with neither {@code Origin} nor {@code Sec-Fetch-Site} - a client that is not a
 *       browser - unless the guard is configured with
 *       {@link RestOriginGuard.MissingHeaders#REFUSE}. That suffices against CSRF; the origin
 *       the browser signed into the credential is checked independently (next point). A
 *       request the guard refuses gets its {@code 403} and is audited.</li>
 *   <li>Origin (Architecture 6.1): the origin of every ceremony is the configured one, never a
 *       request header; the ceremony service compares it, and the one the browser signed, with
 *       its configured origins.</li>
 *   <li>Uniform answers (Architecture 6.7): every refused sign-in or step-up assertion - and
 *       every refused start of one - is answered {@code 401} with
 *       {@value CeremonyError#ASSERTION_REJECTED}; the precise reason is in the audit trail of the
 *       ceremony service. Only a throttle ({@code 429} with {@code Retry-After}) and an
 *       unavailable store ({@code 503}) are told apart.</li>
 *   <li>Volume (Architecture 6.6): ceremony starts and assertions are throttled and counted by
 *       the ceremony service on the security-key sign-in path; a lockout that a failed step-up
 *       reaches ends the session ({@value #CODE_SESSION_ENDED}).</li>
 *   <li>Bounded input (CWE-770): bodies above {@value #MAX_BODY_BYTES} bytes are refused
 *       ({@code 413}) before they are parsed.</li>
 * </ul>
 *
 * <p><strong>Error answers</strong> are {@code {"code": ..., "message": ...}}. Codes of this
 * handler: {@value #CODE_INVALID_REQUEST} ({@code 400}), {@value #CODE_NOT_FOUND}
 * ({@code 404}, also for an endpoint whose services are not configured),
 * {@value #CODE_METHOD_NOT_ALLOWED} ({@code 405}), {@value #CODE_REQUEST_TOO_LARGE}
 * ({@code 413}), {@value #CODE_UNSUPPORTED_MEDIA_TYPE} ({@code 415}), {@value #CODE_NO_SESSION},
 * {@value #CODE_STEP_UP_UNMET}, {@value #CODE_SESSION_ENDED},
 * {@value CeremonyError#ASSERTION_REJECTED} and
 * {@value RestSecondFactorTokens#CODE_REJECTED} ({@code 401}), {@code webauthn/throttled}
 * ({@code 429}), {@code webauthn/unavailable} ({@code 503}). A refused registration carries the
 * code of its {@link CeremonyError}; {@link #registrationStatus(CeremonyError)} gives its status.
 * A request without a subject is answered by the {@link RestAuthenticationFilter} through the
 * published decision mapper ({@code 401}, {@code WWW-Authenticate: Bearer}).</p>
 *
 * <pre>{@code
 *   RestHandler webauthn = WebAuthnRestHandler.builder(ceremonyService, "https://login.example.org")
 *       .subjectResolver(subjects)
 *       .signIn(tokenService)
 *       .onSignIn(signIn -> appSessions.open(signIn.pair()))   // Result<SessionId, String>
 *       .secondFactor(interimTokens)
 *       .assurance(assuranceStore)
 *       .build();
 *   router.mount("/auth/webauthn", webauthn);   // every path below the prefix
 * }</pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class WebAuthnRestHandler implements RestHandler, HasLogger {

  /** Where the endpoints are mounted unless configured otherwise. */
  public static final String DEFAULT_MOUNT_PATH = "/auth/webauthn";

  /** Registration options. */
  public static final String PATH_REGISTRATION_OPTIONS = "/registration/options";
  /** Registration finish. */
  public static final String PATH_REGISTRATION = "/registration";
  /** Sign-in options, passwordless or second factor. */
  public static final String PATH_AUTHENTICATION_OPTIONS = "/authentication/options";
  /** Sign-in finish. */
  public static final String PATH_AUTHENTICATION = "/authentication";
  /** Step-up options. */
  public static final String PATH_STEP_UP_OPTIONS = "/step-up/options";
  /** Step-up finish. */
  public static final String PATH_STEP_UP = "/step-up";

  /** The largest request body read: {@value} bytes. */
  public static final int MAX_BODY_BYTES = 64 * 1024;

  /** The body is no JSON object, or a member is missing or of the wrong type. */
  public static final String CODE_INVALID_REQUEST = "webauthn/invalid-request";
  /** No such endpoint, or its services are not configured. */
  public static final String CODE_NOT_FOUND = "webauthn/not-found";
  /** A method other than {@code POST}. */
  public static final String CODE_METHOD_NOT_ALLOWED = "webauthn/method-not-allowed";
  /** A body that is not declared as JSON. */
  public static final String CODE_UNSUPPORTED_MEDIA_TYPE = "webauthn/unsupported-media-type";
  /** A body above {@link #MAX_BODY_BYTES}. */
  public static final String CODE_REQUEST_TOO_LARGE = "webauthn/request-too-large";
  /** A signed-in request whose resolver reports no session id. */
  public static final String CODE_NO_SESSION = "webauthn/no-session";
  /** The step-up key was proved, but the proof does not meet the requirement (no UV). */
  public static final String CODE_STEP_UP_UNMET = "webauthn/step-up-unmet";
  /** A failed step-up reached the lockout of the security-key path; the session is ended. */
  public static final String CODE_SESSION_ENDED = "webauthn/session-ended";

  /** JSON member: the handle of a ceremony. */
  public static final String FIELD_CEREMONY_ID = "ceremonyId";
  /** JSON member: the WebAuthn options. */
  public static final String FIELD_PUBLIC_KEY = "publicKey";
  /** JSON member: when the ceremony expires. */
  public static final String FIELD_EXPIRES_AT = "expiresAt";
  /** JSON member: the client's {@code PublicKeyCredential}. */
  public static final String FIELD_CREDENTIAL = "credential";
  /** JSON member: the name the authenticator shows for the account. */
  public static final String FIELD_DISPLAY_NAME = "displayName";
  /** JSON member: the step-up method of the requirement. */
  public static final String FIELD_METHOD = "method";

  static final String FIELD_CODE = "code";
  static final String FIELD_MESSAGE = "message";
  static final String HEADER_CONTENT_TYPE = "Content-Type";
  static final String HEADER_CACHE_CONTROL = "Cache-Control";
  static final String HEADER_ALLOW = "Allow";
  static final String NO_STORE = "no-store";
  static final String METHOD_POST = "POST";
  static final String MFA = "MFA";
  static final String REAUTH = PolicyDecision.StepUpMethod.REAUTH.name();

  /* Scopes of the ceremony bindings: one per kind of ceremony within a session or token. */
  static final String SCOPE_REGISTRATION = "rest|registration";
  static final String SCOPE_STEP_UP = "rest|step-up";
  static final String SCOPE_SECOND_FACTOR = "rest|second-factor";
  static final String SCOPE_PASSWORDLESS = "rest|passwordless";

  /** Separates the ceremony id from the transaction of a passwordless handle. */
  static final char HANDLE_SEPARATOR = '.';
  static final int TRANSACTION_BYTES = 32;

  private final WebAuthnCeremonyService ceremonies;
  private final String origin;
  private final TenantId tenant;
  private final String mountPath;
  private final RestOriginGuard guard;
  private final RestSubjectResolver subjects;
  private final TokenService tokens;
  private final RestSecondFactorTokens interim;
  private final AuthenticationAssuranceStore assurances;
  private final StepUpService stepUp;
  private final StepUpRequirement stepUpRequirement;
  private final SignInHook signInHook;
  private final SecureRandom random;

  private WebAuthnRestHandler(Builder builder) {
    this.ceremonies = builder.ceremonies;
    this.origin = builder.origin;
    this.tenant = builder.tenant;
    this.mountPath = builder.mountPath;
    this.guard = builder.guard;
    this.subjects = builder.subjects;
    this.tokens = builder.tokens;
    this.interim = builder.interim;
    this.assurances = builder.assurances;
    this.stepUp = builder.stepUp;
    this.stepUpRequirement = builder.stepUpRequirement;
    this.signInHook = builder.signInHook;
    this.random = builder.random;
  }

  /**
   * Starts a configuration.
   *
   * @param ceremonies the ceremony service, normally {@code DefaultWebAuthnCeremonyService};
   *                   non-null
   * @param origin     the configured origin of the application, for example
   *                   {@code https://login.example.org} - one of the ceremony service's
   *                   origins; non-null
   * @return the builder
   */
  public static Builder builder(WebAuthnCeremonyService ceremonies, String origin) {
    return new Builder(ceremonies, origin);
  }

  /**
   * The fresh-proof check for a ceremony service whose registrations come through this
   * handler: the session of a registration is the one whose ceremonies are bound to it, and its
   * assurance is found under {@link RestAuthenticationAssurance#sessionKey}.
   *
   * @param store the assurance store the handler records into; non-null
   * @return the check, for {@code DefaultWebAuthnCeremonyService.Builder.freshProof(...)}
   */
  public static FreshProofCheck freshProofCheck(AuthenticationAssuranceStore store) {
    return FreshProofCheck.fromAssuranceStore(store,
        binding -> Optional.of(SessionId.of(binding.sessionRef())));
  }

  /** @return the mount path the endpoint paths are relative to */
  public String mountPath() {
    return mountPath;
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
    Optional<Route> route = routeOf(request.path());
    if (route.isEmpty() || !offered(route.get())) {
      problem(response, HttpStatus.NOT_FOUND, CODE_NOT_FOUND, "no such WebAuthn endpoint");
      return;
    }
    if (!METHOD_POST.equalsIgnoreCase(String.valueOf(request.method()))) {
      response.header(HEADER_ALLOW, METHOD_POST);
      problem(response, HttpStatus.METHOD_NOT_ALLOWED, CODE_METHOD_NOT_ALLOWED,
          "the WebAuthn endpoints take POST");
      return;
    }
    // CSRF (CWE-352, Architecture 6.10): every endpoint changes state
    if (!guard.allow(request, response)) {
      return;
    }
    if (!declaresJson(request)) {
      problem(response, HttpStatus.UNSUPPORTED_MEDIA_TYPE, CODE_UNSUPPORTED_MEDIA_TYPE,
          "send the body as " + MediaType.APPLICATION_JSON.mime());
      return;
    }
    byte[] bytes = request instanceof BodyRestRequest withBody ? withBody.bodyBytes() : new byte[0];
    if (bytes.length > MAX_BODY_BYTES) {
      problem(response, HttpStatus.CONTENT_TOO_LARGE, CODE_REQUEST_TOO_LARGE,
          "the body exceeds " + MAX_BODY_BYTES + " bytes");
      return;
    }
    String text = new String(bytes, StandardCharsets.UTF_8);
    Result<Map<String, Object>, String> parsed = text.isBlank()
        ? Result.success(Map.of())
        : BoundedJson.parseObject(text);
    if (parsed.isFailure()) {
      invalid(response, "the body is not a JSON object");
      return;
    }
    Map<String, Object> body = parsed.getOrThrow();
    switch (route.get()) {
      case REGISTRATION_OPTIONS -> signedIn(request, response,
          (subject, session) -> registrationOptions(request, response, body, subject, session));
      case REGISTRATION -> signedIn(request, response,
          (subject, session) -> registration(request, response, body, subject, session));
      case AUTHENTICATION_OPTIONS -> authenticationOptions(request, response, body);
      case AUTHENTICATION -> authentication(request, response, body);
      case STEP_UP_OPTIONS -> signedIn(request, response,
          (subject, session) -> stepUpOptions(request, response, subject, session));
      case STEP_UP -> signedIn(request, response,
          (subject, session) -> stepUpFinish(request, response, body, subject, session));
      default -> problem(response, HttpStatus.NOT_FOUND, CODE_NOT_FOUND,
          "no such WebAuthn endpoint");
    }
  }

  private Optional<Route> routeOf(String path) {
    if (path == null || !path.startsWith(mountPath)) {
      return Optional.empty();
    }
    String relative = path.substring(mountPath.length());
    for (Route route : Route.values()) {
      if (route.path.equals(relative)) {
        return Optional.of(route);
      }
    }
    return Optional.empty();
  }

  private boolean offered(Route route) {
    return switch (route) {
      case REGISTRATION_OPTIONS, REGISTRATION -> subjects != null;
      case AUTHENTICATION_OPTIONS, AUTHENTICATION -> tokens != null;
      case STEP_UP_OPTIONS, STEP_UP -> subjects != null && stepUp != null;
    };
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
            logger().warn("webauthn/unavailable: the subject resolver failed ({})",
                resolverFailure.getClass().getName());
            unavailable(out);
            return;
          }
          if (subject.isEmpty()) {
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

  private void registrationOptions(RestRequest request, RestResponse response,
                                   Map<String, Object> body, JCustosSubject subject,
                                   SessionId session) {
    Object requested = body.get(FIELD_DISPLAY_NAME);
    if (requested != null && !(requested instanceof String)) {
      invalid(response, FIELD_DISPLAY_NAME + " is a string");
      return;
    }
    CeremonyBinding binding = sessionBinding(request, session, SCOPE_REGISTRATION);
    SubjectId account = SubjectId.of(subject.subjectId());
    RegistrationRequest registration;
    try {
      registration = RegistrationRequest.forAccount(tenant, account,
          requested != null ? (String) requested : defaultDisplayName(subject), binding);
    } catch (IllegalArgumentException invalidName) {
      invalid(response, FIELD_DISPLAY_NAME + " must have 1 to "
          + RegistrationRequest.MAX_DISPLAY_NAME_LENGTH + " characters and no control characters");
      return;
    }
    ceremonies.startRegistration(registration).peek(options -> options(response, options.id().value(), options, null))
        .peekFailure(error -> registrationProblem(response, error));
  }

  private void registration(RestRequest request, RestResponse response, Map<String, Object> body,
                            JCustosSubject subject, SessionId session) {
    Optional<Answer> answer = answerOf(response, body);
    if (answer.isEmpty()) {
      return;
    }
    Optional<CeremonyId> id = ceremonyIdOf(response, answer.get().handle());
    if (id.isEmpty()) {
      return;
    }
    CeremonyBinding binding = sessionBinding(request, session, SCOPE_REGISTRATION);
    Result<WebAuthnCredentialRecord, CeremonyError> finished =
        ceremonies.finishRegistration(id.get(), answer.get().credentialJson(), binding);
    if (finished instanceof Result.Failure<WebAuthnCredentialRecord, CeremonyError> failure) {
      registrationProblem(response, failure.error());
      return;
    }
    WebAuthnCredentialRecord key = finished.getOrThrow();
    if (!key.subject().value().equals(subject.subjectId()) || !key.tenant().equals(tenant)) {
      // never expected: the ceremony is bound to the account; refuse rather than confirm
      logger().error("webauthn/registration-account-mismatch: a registration finished for "
          + "another account than the session's");
      registrationProblem(response, new CeremonyError.BindingMismatch());
      return;
    }
    StringBuilder json = new StringBuilder("{");
    member(json, "credentialId", key.credentialId().toBase64Url()).append(',');
    member(json, "keyRef", key.credentialId().reference()).append(',');
    member(json, "label", key.label()).append(',');
    member(json, "createdAt", key.createdAt().toString()).append(',');
    json.append("\"deviceBound\":").append(!key.backupEligible()).append(',');
    json.append("\"userVerified\":").append(key.userVerifiedAtRegistration());
    json.append('}');
    json(response, HttpStatus.CREATED, json.toString());
  }

  private void stepUpOptions(RestRequest request, RestResponse response, JCustosSubject subject,
                             SessionId session) {
    CeremonyBinding binding = sessionBinding(request, session, SCOPE_STEP_UP);
    UserVerification userVerification = stepUpRequirement.userVerification()
        ? UserVerification.REQUIRED
        : UserVerification.PREFERRED;
    ceremonies.startAuthentication(new AuthenticationRequest.StepUp(tenant,
            SubjectId.of(subject.subjectId()), binding, userVerification))
        .peek(options -> options(response, options.id().value(), options,
            stepUpRequirement.stepUpMethod()))
        .peekFailure(error -> assertionProblem(response, error, stepUpChallenge()));
  }

  private void stepUpFinish(RestRequest request, RestResponse response, Map<String, Object> body,
                            JCustosSubject subject, SessionId session) {
    Optional<Answer> answer = answerOf(response, body);
    if (answer.isEmpty()) {
      return;
    }
    Optional<CeremonyId> id = ceremonyIdOf(response, answer.get().handle());
    if (id.isEmpty()) {
      return;
    }
    SubjectId account = SubjectId.of(subject.subjectId());
    CeremonyBinding binding = sessionBinding(request, session, SCOPE_STEP_UP);
    Result<VerifiedAssertion, CeremonyError> finished =
        ceremonies.finishAuthentication(id.get(), answer.get().credentialJson(), binding);
    if (finished instanceof Result.Failure<VerifiedAssertion, CeremonyError> failure) {
      // Architecture 5.4 step 5: a step-up that reaches the lockout of the key path ends the
      // session
      boolean lockedOut = ceremonies.securityKeyLockout(account, binding)
          .fold(lockout -> lockout.isPresent(), unknown -> false);
      if (lockedOut) {
        endSession(session, account);
        problemWithChallenge(response, HttpStatus.UNAUTHORIZED, CODE_SESSION_ENDED,
            "the session was ended", HttpStatusDecisionMapper.BEARER_CHALLENGE);
        return;
      }
      assertionProblem(response, failure.error(), stepUpChallenge());
      return;
    }
    VerifiedAssertion verified = finished.getOrThrow();
    if (!provedFor(verified, CeremonyKind.STEP_UP, account)) {
      assertionProblem(response, new CeremonyError.CredentialUnknown(), stepUpChallenge());
      return;
    }
    SessionId key = RestAuthenticationAssurance.sessionKey(session);
    Result<StepUpCheck, AssuranceStoreRefusal> completed;
    try {
      completed = stepUp.completeStepUp(key, tenant, account, verified.toProof(),
          stepUpRequirement, LogFieldScrubber.scrub(String.valueOf(request.path())));
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/unavailable: the step-up could not be recorded ({})",
          storeFailure.getClass().getName());
      unavailable(response);
      return;
    }
    if (completed instanceof Result.Failure<StepUpCheck, AssuranceStoreRefusal> refused) {
      if (refused.error() instanceof AssuranceStoreRefusal.SubjectMismatch) {
        // CWE-384: the session's assurance belongs to somebody else - end the session
        endSession(session, account);
        problemWithChallenge(response, HttpStatus.UNAUTHORIZED, CODE_SESSION_ENDED,
            "the session was ended", HttpStatusDecisionMapper.BEARER_CHALLENGE);
        return;
      }
      logger().warn("webauthn/unavailable: the step-up proof was refused ({})",
          refused.error().code());
      unavailable(response);
      return;
    }
    switch (completed.getOrThrow()) {
      case StepUpCheck.Satisfied satisfied -> {
        StringBuilder json = new StringBuilder("{\"satisfied\":true,");
        member(json, FIELD_METHOD, stepUpRequirement.stepUpMethod()).append(',');
        member(json, "proof", satisfied.proof().method().name());
        json.append('}');
        json(response, HttpStatus.OK, json.toString());
      }
      case StepUpCheck.Required ignored -> problemWithChallenge(response, HttpStatus.UNAUTHORIZED,
          CODE_STEP_UP_UNMET, "the key proof does not meet the requirement", stepUpChallenge());
    }
  }

  // ---------------------------------------------------------------------------------------
  // sign-in endpoints

  private void authenticationOptions(RestRequest request, RestResponse response,
                                     Map<String, Object> body) {
    Object token = body.get(RestSecondFactorTokens.FIELD_INTERIM_TOKEN);
    if (token != null && !(token instanceof String)) {
      invalid(response, RestSecondFactorTokens.FIELD_INTERIM_TOKEN + " is a string");
      return;
    }
    if (token != null) {
      Optional<RestSecondFactorTokens.Pending> pending = pendingOf(response, (String) token);
      if (pending.isEmpty()) {
        return;
      }
      CeremonyBinding binding = interimBinding(request, (String) token);
      ceremonies.startAuthentication(new AuthenticationRequest.SecondFactor(tenant,
              pending.get().subject(), binding))
          .peek(options -> options(response, options.id().value(), options, null))
          .peekFailure(error -> assertionProblem(response, error, secondFactorChallenge()));
      return;
    }
    byte[] bytes = new byte[TRANSACTION_BYTES];
    random.nextBytes(bytes);
    String transaction = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    CeremonyBinding binding = passwordlessBinding(request, transaction);
    ceremonies.startAuthentication(new AuthenticationRequest.Passwordless(tenant, binding))
        .peek(options -> options(response,
            new PasswordlessHandle(options.id(), transaction).asHandle(), options, null))
        .peekFailure(error -> assertionProblem(response, error,
            HttpStatusDecisionMapper.BEARER_CHALLENGE));
  }

  private void authentication(RestRequest request, RestResponse response,
                              Map<String, Object> body) {
    Object token = body.get(RestSecondFactorTokens.FIELD_INTERIM_TOKEN);
    if (token != null && !(token instanceof String)) {
      invalid(response, RestSecondFactorTokens.FIELD_INTERIM_TOKEN + " is a string");
      return;
    }
    Optional<Answer> answer = answerOf(response, body);
    if (answer.isEmpty()) {
      return;
    }
    if (token != null) {
      secondFactor(request, response, (String) token, answer.get());
    } else {
      passwordless(request, response, answer.get());
    }
  }

  private void secondFactor(RestRequest request, RestResponse response, String token,
                            Answer answer) {
    Optional<RestSecondFactorTokens.Pending> pending = pendingOf(response, token);
    if (pending.isEmpty()) {
      return;
    }
    Optional<CeremonyId> id = ceremonyIdOf(response, answer.handle());
    if (id.isEmpty()) {
      return;
    }
    String clientAddress = RestClientAddress.resolve(request).orElse(null);
    Result<VerifiedAssertion, CeremonyError> finished = ceremonies.finishAuthentication(id.get(),
        answer.credentialJson(), interimBinding(request, token));
    if (finished instanceof Result.Failure<VerifiedAssertion, CeremonyError> failure) {
      if (countsAgainstInterimToken(failure.error())) {
        // Architecture 5.2: the password was right and the key is not - counted and audited
        interim.recordFailure(pending.get(), ProofMethod.SECURITY_KEY, failure.error().code(),
            clientAddress);
      }
      assertionProblem(response, failure.error(), secondFactorChallenge());
      return;
    }
    VerifiedAssertion verified = finished.getOrThrow();
    if (!provedFor(verified, CeremonyKind.SECOND_FACTOR, pending.get().subject())) {
      assertionProblem(response, new CeremonyError.CredentialUnknown(), secondFactorChallenge());
      return;
    }
    Result<RestSecondFactorTokens.Pending, String> redeemed = interim.redeem(token);
    if (redeemed instanceof Result.Failure<RestSecondFactorTokens.Pending, String> refused) {
      interimProblem(response, refused.error());
      return;
    }
    signIn(response, verified.subject(), List.of(
        AuthenticationProof.password(pending.get().passwordVerifiedAt()), verified.toProof()));
  }

  private void passwordless(RestRequest request, RestResponse response, Answer answer) {
    Optional<PasswordlessHandle> handle = PasswordlessHandle.parse(answer.handle());
    if (handle.isEmpty()) {
      invalid(response, FIELD_CEREMONY_ID + " is not a ceremony handle of this endpoint");
      return;
    }
    Result<VerifiedAssertion, CeremonyError> finished = ceremonies.finishAuthentication(
        handle.get().id(), answer.credentialJson(),
        passwordlessBinding(request, handle.get().transaction()));
    if (finished instanceof Result.Failure<VerifiedAssertion, CeremonyError> failure) {
      assertionProblem(response, failure.error(), HttpStatusDecisionMapper.BEARER_CHALLENGE);
      return;
    }
    VerifiedAssertion verified = finished.getOrThrow();
    if (!provedFor(verified, CeremonyKind.PASSWORDLESS, verified.subject())) {
      assertionProblem(response, new CeremonyError.CredentialUnknown(),
          HttpStatusDecisionMapper.BEARER_CHALLENGE);
      return;
    }
    signIn(response, verified.subject(), List.of(verified.toProof()));
  }

  /**
   * Whether a refused second factor is a failed key, counted against the interim token and
   * audited as {@code SecondFactorFailedAfterPassword}. A throttle and an unavailable store
   * judged no key: counting them would use up the token's failure budget, and report the
   * password as known to someone else, for a refusal the key had no part in. The bound across
   * attempts is then the login-attempt policy of the key path, which produced the throttle.
   */
  static boolean countsAgainstInterimToken(CeremonyError error) {
    return !(error instanceof CeremonyError.Unavailable)
        && !(error instanceof CeremonyError.Throttled);
  }

  /** Issues the token pair, opens the application's session and records its proofs; fails closed. */
  private void signIn(RestResponse response, SubjectId subject, List<AuthenticationProof> proofs) {
    TokenService.TokenPair pair;
    try {
      pair = tokens.issue(subject);
    } catch (IllegalStateException refused) {
      String reason = String.valueOf(refused.getMessage());
      if (reason.startsWith(TokenService.SIGN_IN_GATE_UNAVAILABLE_CODE)) {
        logger().warn("webauthn/unavailable: {}", TokenService.SIGN_IN_GATE_UNAVAILABLE_CODE);
        unavailable(response);
        return;
      }
      // the account gate refused, or a revocation overtook the sign-in: a failed sign-in
      logger().info("{}: the token pair was refused ({})", CeremonyError.ASSERTION_REJECTED,
          reason.startsWith(TokenService.ACCOUNT_INACTIVE_CODE)
              ? TokenService.ACCOUNT_INACTIVE_CODE : TokenService.SUPERSEDED_CODE);
      problemWithChallenge(response, HttpStatus.UNAUTHORIZED, CeremonyError.ASSERTION_REJECTED,
          "the sign-in was refused", HttpStatusDecisionMapper.BEARER_CHALLENGE);
      return;
    } catch (RuntimeException storeFailure) {
      // the refresh-token store did not answer: fail closed, nothing was handed out
      logger().warn("webauthn/unavailable: the token pair could not be issued ({})",
          storeFailure.getClass().getName());
      unavailable(response);
      return;
    }
    SignIn signIn = new SignIn(tenant, pair,
        proofs.stream().map(AuthenticationProof::method).toList());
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
      logger().warn("webauthn/unavailable: the sign-in hook failed ({})",
          hookFailure.getClass().getName());
      return Optional.empty();
    }
    if (opened == null) {
      logger().warn("webauthn/unavailable: the sign-in hook answered null");
      return Optional.empty();
    }
    return opened.fold(session -> {
      if (session == null) {
        logger().warn("webauthn/unavailable: the sign-in hook answered no session id");
        return Optional.<SessionId>empty();
      }
      return Optional.of(session);
    }, refusal -> {
      logger().warn("webauthn/unavailable: the sign-in hook refused the session ({})",
          LogFieldScrubber.scrub(String.valueOf(refusal)));
      return Optional.<SessionId>empty();
    });
  }

  /** Tells the hook that the session it opened will not be used; its failure changes nothing. */
  private void abandoned(SignIn signIn, SessionId session) {
    try {
      signInHook.abandoned(signIn, session);
    } catch (RuntimeException hookFailure) {
      logger().warn("webauthn/sign-in-abandoned: the sign-in hook could not discard the session "
          + "({})", hookFailure.getClass().getName());
    }
  }

  /** Revokes the refresh token of a pair that is not handed out; a store failure is logged. */
  private void takeBack(TokenService.TokenPair pair) {
    try {
      tokens.revoke(pair.refreshToken());
    } catch (RuntimeException storeFailure) {
      // the pair never left the server; its refresh token expires unused
      logger().warn("webauthn/sign-in-abandoned: the refresh token could not be revoked ({})",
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
          logger().warn("webauthn/unavailable: the sign-in proof was refused ({})",
              no.error().code());
          return false;
        }
      }
      return true;
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/unavailable: the sign-in proofs could not be recorded ({})",
          storeFailure.getClass().getName());
      return false;
    }
  }

  private Optional<RestSecondFactorTokens.Pending> pendingOf(RestResponse response, String token) {
    if (interim == null) {
      interimProblem(response, RestSecondFactorTokens.CODE_REJECTED);
      return Optional.empty();
    }
    Result<RestSecondFactorTokens.Pending, String> pending = interim.peek(token);
    if (pending instanceof Result.Failure<RestSecondFactorTokens.Pending, String> refused) {
      interimProblem(response, refused.error());
      return Optional.empty();
    }
    return Optional.of(pending.getOrThrow());
  }

  private boolean provedFor(VerifiedAssertion verified, CeremonyKind kind, SubjectId account) {
    boolean matches = verified.kind() == kind && verified.tenant().equals(tenant)
        && verified.subject().equals(account);
    if (!matches) {
      // never expected: the ceremony store binds kind, tenant and account
      logger().error("webauthn/assertion-mismatch: an assertion of kind {} was verified where {} "
          + "was expected", verified.kind(), kind);
    }
    return matches;
  }

  /** Ends the session of a failed step-up: assurance removed, session record revoked. */
  private void endSession(SessionId session, SubjectId account) {
    if (assurances != null) {
      try {
        assurances.remove(RestAuthenticationAssurance.sessionKey(session));
      } catch (RuntimeException storeFailure) {
        logger().warn("webauthn/session-end: the assurance could not be removed ({})",
            storeFailure.getClass().getName());
      }
    }
    Optional<SessionStore> store = RestSessionRevocation.findSessionStore();
    if (store.isEmpty()) {
      logger().warn("webauthn/session-end: no SessionStore is registered with "
          + "RestSessionRevocation; the session of {} keeps its token until it expires",
          LogFieldScrubber.scrub(account.value()));
      return;
    }
    try {
      store.get().findById(session).ifPresent(
          record -> store.get().save(record.withStatus(SessionStatus.REVOKED)));
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/session-end: the session could not be revoked ({})",
          storeFailure.getClass().getName());
    }
  }

  // ---------------------------------------------------------------------------------------
  // bindings and request members

  private CeremonyBinding sessionBinding(RestRequest request, SessionId session, String scope) {
    return new CeremonyBinding(session.value(), origin, RestClientAddress.resolve(request), scope);
  }

  private CeremonyBinding interimBinding(RestRequest request, String token) {
    return new CeremonyBinding(token, origin, RestClientAddress.resolve(request),
        SCOPE_SECOND_FACTOR);
  }

  private CeremonyBinding passwordlessBinding(RestRequest request, String transaction) {
    return new CeremonyBinding(transaction, origin, RestClientAddress.resolve(request),
        SCOPE_PASSWORDLESS);
  }

  private static String defaultDisplayName(JCustosSubject subject) {
    String name = subject.displayName();
    boolean usable = !name.isBlank() && name.length() <= RegistrationRequest.MAX_DISPLAY_NAME_LENGTH
        && name.chars().noneMatch(Character::isISOControl);
    return usable ? name : subject.subjectId();
  }

  /** The ceremony handle and the credential of a finish request. */
  private record Answer(String handle, String credentialJson) {
  }

  private static Optional<Answer> answerOf(RestResponse response, Map<String, Object> body) {
    if (!(body.get(FIELD_CEREMONY_ID) instanceof String handle) || handle.isBlank()) {
      invalid(response, FIELD_CEREMONY_ID + " is required");
      return Optional.empty();
    }
    if (!(body.get(FIELD_CREDENTIAL) instanceof Map<?, ?> credential)) {
      invalid(response, FIELD_CREDENTIAL + " is required as the PublicKeyCredential object");
      return Optional.empty();
    }
    return Optional.of(new Answer(handle, JsonText.write(credential)));
  }

  private static Optional<CeremonyId> ceremonyIdOf(RestResponse response, String handle) {
    try {
      return Optional.of(new CeremonyId(handle));
    } catch (IllegalArgumentException notAnId) {
      invalid(response, FIELD_CEREMONY_ID + " is not a ceremony handle");
      return Optional.empty();
    }
  }

  /**
   * The handle of a passwordless ceremony: the ceremony id and the transaction it is bound to,
   * so that every start has a binding of its own and no two clients share one.
   */
  record PasswordlessHandle(CeremonyId id, String transaction) {

    String asHandle() {
      return id.value() + HANDLE_SEPARATOR + transaction;
    }

    static Optional<PasswordlessHandle> parse(String handle) {
      int separator = handle.indexOf(HANDLE_SEPARATOR);
      if (separator <= 0 || separator == handle.length() - 1
          || handle.indexOf(HANDLE_SEPARATOR, separator + 1) >= 0) {
        return Optional.empty();
      }
      try {
        return Optional.of(new PasswordlessHandle(new CeremonyId(handle.substring(0, separator)),
            handle.substring(separator + 1)));
      } catch (IllegalArgumentException notAnId) {
        return Optional.empty();
      }
    }
  }

  // ---------------------------------------------------------------------------------------
  // answers

  private String stepUpChallenge() {
    return HttpStatusDecisionMapper.STEP_UP_SCHEME + " method=\""
        + stepUpRequirement.stepUpMethod() + "\"";
  }

  private static String secondFactorChallenge() {
    return HttpStatusDecisionMapper.STEP_UP_SCHEME + " method=\"" + MFA + "\"";
  }

  private static String reauthChallenge() {
    return HttpStatusDecisionMapper.STEP_UP_SCHEME + " method=\"" + REAUTH + "\"";
  }

  private static void options(RestResponse response, String handle, CeremonyOptions options,
                              String method) {
    StringBuilder json = new StringBuilder("{");
    member(json, FIELD_CEREMONY_ID, handle).append(',');
    // the options JSON is produced by the ceremony service, not by the client
    json.append('"').append(FIELD_PUBLIC_KEY).append("\":").append(options.publicKeyOptionsJson())
        .append(',');
    member(json, FIELD_EXPIRES_AT, options.expiresAt().toString());
    if (method != null) {
      json.append(',');
      member(json, FIELD_METHOD, method);
    }
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  /**
   * The status of a refused registration: the key's holder is signed in, so the code of the
   * {@link CeremonyError} is answered as it is. A missing fresh proof ({@code 401}) carries
   * {@code WWW-Authenticate: StepUp method="REAUTH"}: an account registering its first key has
   * no factor the REST endpoints could confirm, so signing in again is the answer that every
   * account can meet; an account that holds a key may confirm the session through
   * {@value #PATH_STEP_UP_OPTIONS} and {@value #PATH_STEP_UP} instead, whose key proof the
   * fresh-proof check accepts.
   *
   * @param error the refusal; non-null
   * @return the status
   */
  public static HttpStatus registrationStatus(CeremonyError error) {
    return switch (error) {
      case CeremonyError.Malformed ignored -> HttpStatus.BAD_REQUEST;
      case CeremonyError.FreshProofRequired ignored -> HttpStatus.UNAUTHORIZED;
      case CeremonyError.OriginRejected ignored -> HttpStatus.FORBIDDEN;
      case CeremonyError.BindingMismatch ignored -> HttpStatus.FORBIDDEN;
      case CeremonyError.AccountRefused ignored -> HttpStatus.FORBIDDEN;
      case CeremonyError.EnrolmentLinkRejected ignored -> HttpStatus.FORBIDDEN;
      case CeremonyError.DuplicateCredential ignored -> HttpStatus.CONFLICT;
      case CeremonyError.ChallengeUnknownOrUsed ignored -> HttpStatus.GONE;
      case CeremonyError.ChallengeExpired ignored -> HttpStatus.GONE;
      case CeremonyError.ChallengeMismatch ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.RpIdMismatch ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.SignatureInvalid ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.UserVerificationMissing ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.UserPresenceMissing ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.AttestationRejected ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.KeyClassRejected ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.CredentialUnknown ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.CredentialNotUsable ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.SignCountRegressed ignored -> HttpStatus.UNPROCESSABLE_CONTENT;
      case CeremonyError.Throttled ignored -> HttpStatus.TOO_MANY_REQUESTS;
      case CeremonyError.Unavailable ignored -> HttpStatus.SERVICE_UNAVAILABLE;
    };
  }

  private void registrationProblem(RestResponse response, CeremonyError error) {
    HttpStatus status = registrationStatus(error);
    switch (error) {
      case CeremonyError.Throttled throttled -> throttled(response, throttled);
      // no REST factor confirms a session without a key: signing in again meets the check for
      // every account (an account with a key may run the step-up endpoints instead)
      case CeremonyError.FreshProofRequired ignored -> problemWithChallenge(response, status,
          error.code(), "sign in again, or confirm the session with a registered key",
          reauthChallenge());
      default -> problem(response, status, error.code(), messageOf(status));
    }
  }

  /** Sign-in and step-up: one answer for every refused assertion (Architecture 6.7). */
  private void assertionProblem(RestResponse response, CeremonyError error, String challenge) {
    switch (error) {
      case CeremonyError.Throttled throttled -> throttled(response, throttled);
      case CeremonyError.Unavailable ignored -> unavailable(response);
      default -> {
        logger().info("{} ({})", CeremonyError.ASSERTION_REJECTED, error.code());
        problemWithChallenge(response, HttpStatus.UNAUTHORIZED, CeremonyError.ASSERTION_REJECTED,
            "the security key was not accepted", challenge);
      }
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

  private static void throttled(RestResponse response, CeremonyError.Throttled throttled) {
    response.header(RestThrottleResponses.RETRY_AFTER,
        RestThrottleResponses.retryAfterValue(throttled.retryAfter()));
    problem(response, HttpStatus.TOO_MANY_REQUESTS, throttled.code(), "try again later");
  }

  private static void unavailable(RestResponse response) {
    problem(response, HttpStatus.SERVICE_UNAVAILABLE, new CeremonyError.Unavailable().code(),
        "try again later");
  }

  private static void invalid(RestResponse response, String message) {
    problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST, message);
  }

  private static String messageOf(HttpStatus status) {
    return switch (status) {
      case CONFLICT -> "the key is registered already";
      case GONE -> "the ceremony is no longer open; start again";
      case FORBIDDEN -> "the registration was refused";
      case BAD_REQUEST -> "the credential cannot be read";
      case SERVICE_UNAVAILABLE -> "try again later";
      default -> "the key was not accepted";
    };
  }

  private static void problemWithChallenge(RestResponse response, HttpStatus status, String code,
                                           String message, String challenge) {
    response.header(RestHeaders.WWW_AUTHENTICATE, challenge);
    problem(response, status, code, message);
  }

  private static void problem(RestResponse response, HttpStatus status, String code,
                              String message) {
    StringBuilder json = new StringBuilder("{");
    member(json, FIELD_CODE, code).append(',');
    member(json, FIELD_MESSAGE, message);
    json.append('}');
    json(response, status, json.toString());
  }

  private static void json(RestResponse response, HttpStatus status, String body) {
    response.header(HEADER_CONTENT_TYPE, MediaType.APPLICATION_JSON.withCharsetUtf8());
    response.status(status.code());
    response.body(body);
  }

  private static StringBuilder member(StringBuilder json, String name, String value) {
    JsonText.string(json, name);
    json.append(':');
    JsonText.string(json, value);
    return json;
  }

  /** The endpoints, relative to the mount path. */
  private enum Route {
    REGISTRATION_OPTIONS(PATH_REGISTRATION_OPTIONS),
    REGISTRATION(PATH_REGISTRATION),
    AUTHENTICATION_OPTIONS(PATH_AUTHENTICATION_OPTIONS),
    AUTHENTICATION(PATH_AUTHENTICATION),
    STEP_UP_OPTIONS(PATH_STEP_UP_OPTIONS),
    STEP_UP(PATH_STEP_UP);

    private final String path;

    Route(String path) {
      this.path = path;
    }
  }

  /**
   * A sign-in through the endpoints, as the {@link SignInHook} sees it.
   *
   * @param tenant  the tenant of the handler and of the pair; non-null
   * @param pair    the token pair that will be answered; its {@code toString()} masks both
   *                tokens; non-null
   * @param methods the proof methods of the sign-in, in the order they were proved
   *                ({@code PASSWORD} then {@code SECURITY_KEY}, or {@code SECURITY_KEY}
   *                alone); non-null, not empty
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record SignIn(TenantId tenant, TokenService.TokenPair pair, List<ProofMethod> methods) {

    /** Validates the components and copies the methods. */
    public SignIn {
      Objects.requireNonNull(tenant, "tenant must not be null");
      Objects.requireNonNull(pair, "pair must not be null");
      methods = List.copyOf(Objects.requireNonNull(methods, "methods must not be null"));
      if (methods.isEmpty()) {
        throw new IllegalArgumentException("a sign-in has at least one proof method");
      }
    }

    /** @return the subject the pair authenticates */
    public SubjectId subject() {
      return pair.subjectId();
    }
  }

  /**
   * The application's part of every sign-in through the endpoints: {@link TokenService} keeps
   * no record of the access tokens it issues, so the application records the pair - and opens
   * its session - before the client receives it.
   *
   * <p>A typical hook stores the access token for its {@link RestSubjectResolver}, saves a
   * {@code SessionRecord} in the {@link SessionStore} registered with
   * {@link RestSessionRevocation}, so that revocation and lifetime apply to the new session,
   * and answers the id of that session. Prefer an id that stays the same when the refresh
   * endpoint rotates the pair (the session record's id): the proofs of the sign-in are stored
   * under {@link RestAuthenticationAssurance#sessionKey} of it and then survive every rotation.
   * A hook that answers the access token itself must move the assurance in its refresh
   * endpoint with {@link RestAuthenticationAssurance#rekey}.</p>
   *
   * <p>Fail closed: a hook that answers a failure, throws, or answers no session id makes the
   * handler revoke the pair's refresh token and answer {@code 503 webauthn/unavailable}; the
   * pair is never written.</p>
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  @FunctionalInterface
  public interface SignInHook {

    /**
     * Opens the application's session for a new token pair; called after the pair is issued
     * and before its proofs are recorded and it is written.
     *
     * @param signIn the sign-in; non-null
     * @return the session id the application's resolver will report for requests that carry
     *         the pair's access token; or a failure with a stable code (no secret: it is
     *         logged), which refuses the sign-in
     */
    Result<SessionId, String> opened(SignIn signIn);

    /**
     * The session {@link #opened} answered will not be used: the proofs of the sign-in could
     * not be recorded, the pair's refresh token is revoked and the pair is not written. The
     * access token never left the server; the application may remove what it recorded.
     * The default does nothing; a failure here is logged and changes nothing.
     *
     * @param signIn  the sign-in; non-null
     * @param session the session id {@link #opened} answered; non-null
     */
    default void abandoned(SignIn signIn, SessionId session) {
      // nothing recorded beyond what the hook itself keeps
    }
  }

  /**
   * Configures a {@link WebAuthnRestHandler}. Not thread-safe.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final WebAuthnCeremonyService ceremonies;
    private final String origin;
    private TenantId tenant = TenantId.DEFAULT;
    private String mountPath = DEFAULT_MOUNT_PATH;
    private RestOriginGuard guard;
    private RestSubjectResolver subjects;
    private TokenService tokens;
    private RestSecondFactorTokens interim;
    private AuthenticationAssuranceStore assurances;
    private StepUpService stepUp;
    private StepUpRequirement stepUpRequirement =
        StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE);
    private SignInHook signInHook;
    private SecureRandom random;

    private Builder(WebAuthnCeremonyService ceremonies, String origin) {
      this.ceremonies = Objects.requireNonNull(ceremonies, "ceremonies must not be null");
      Objects.requireNonNull(origin, "origin must not be null");
      // the same parser the origin guard uses: scheme://host[:port], nothing else
      RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(origin));
      if (origin.isBlank() || origin.length() > CeremonyBinding.MAX_ORIGIN_LENGTH) {
        throw new IllegalArgumentException("origin must have 1 to "
            + CeremonyBinding.MAX_ORIGIN_LENGTH + " characters");
      }
      this.origin = origin;
    }

    /**
     * @param tenant the tenant of the ceremony service and of the sign-ins; non-null; default
     *               {@link TenantId#DEFAULT}
     * @return this builder
     */
    public Builder tenant(TenantId tenant) {
      this.tenant = Objects.requireNonNull(tenant, "tenant must not be null");
      return this;
    }

    /**
     * @param mountPath the path the endpoint paths are relative to, starting with {@code /}
     *                  and without a trailing {@code /}; non-null; default
     *                  {@value #DEFAULT_MOUNT_PATH}
     * @return this builder
     */
    public Builder mountPath(String mountPath) {
      Objects.requireNonNull(mountPath, "mountPath must not be null");
      if (!mountPath.startsWith("/") || (mountPath.length() > 1 && mountPath.endsWith("/"))) {
        throw new IllegalArgumentException("mountPath starts with / and does not end with /");
      }
      this.mountPath = "/".equals(mountPath) ? "" : mountPath;
      return this;
    }

    /**
     * @param guard the CSRF guard every endpoint runs first; non-null; default
     *              {@code RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(origin))}: an
     *              {@code Origin} header must name the configured origin; requests with
     *              {@code Sec-Fetch-Site: same-origin} or {@code none}, and requests with
     *              neither header (no browser), pass as with every {@link RestOriginGuard} -
     *              {@code withMissingHeaders(MissingHeaders.REFUSE)} refuses the latter
     * @return this builder
     */
    public Builder originGuard(RestOriginGuard guard) {
      this.guard = Objects.requireNonNull(guard, "guard must not be null");
      return this;
    }

    /**
     * @param subjects resolves the subject and the session id of a signed-in request; enables
     *                 registration (and, with an assurance, the step-up); non-null
     * @return this builder
     */
    public Builder subjectResolver(RestSubjectResolver subjects) {
      this.subjects = Objects.requireNonNull(subjects, "subjects must not be null");
      return this;
    }

    /**
     * @param tokens issues the token pair of a sign-in with a key; enables the sign-in
     *               endpoints together with {@link #onSignIn(SignInHook)}; its tenant must be
     *               the handler's; non-null
     * @return this builder
     */
    public Builder signIn(TokenService tokens) {
      this.tokens = Objects.requireNonNull(tokens, "tokens must not be null");
      return this;
    }

    /**
     * @param interim the interim tokens of the password login; enables the key as second factor;
     *                of the handler's tenant; non-null
     * @return this builder
     */
    public Builder secondFactor(RestSecondFactorTokens interim) {
      this.interim = Objects.requireNonNull(interim, "interim must not be null");
      return this;
    }

    /**
     * @param assurances the store of the session assurances: the proofs of every sign-in are
     *                   recorded there, and it enables the step-up (over a
     *                   {@link StoreBackedStepUpService} unless {@link #stepUpService} names
     *                   another); non-null
     * @return this builder
     */
    public Builder assurance(AuthenticationAssuranceStore assurances) {
      this.assurances = Objects.requireNonNull(assurances, "assurances must not be null");
      return this;
    }

    /**
     * @param stepUp the step-up service that records the proofs; non-null; default a
     *               {@link StoreBackedStepUpService} over {@link #assurance}
     * @return this builder
     */
    public Builder stepUpService(StepUpService stepUp) {
      this.stepUp = Objects.requireNonNull(stepUp, "stepUp must not be null");
      return this;
    }

    /**
     * @param requirement what the step-up endpoints confirm; must accept
     *                    {@link ProofMethod#SECURITY_KEY}; non-null; default
     *                    {@code StepUpRequirement.securityKey(DEFAULT_MAX_AGE)}
     * @return this builder
     */
    public Builder stepUpRequirement(StepUpRequirement requirement) {
      Objects.requireNonNull(requirement, "requirement must not be null");
      if (!requirement.accepted().contains(ProofMethod.SECURITY_KEY)) {
        throw new IllegalArgumentException("a step-up with a security key needs a requirement "
            + "that accepts SECURITY_KEY");
      }
      this.stepUpRequirement = requirement;
      return this;
    }

    /**
     * @param hook opens the application's session for the token pair of every sign-in, before
     *             the pair is written, and names the session id its resolver will report for
     *             the pair's access token; required with {@link #signIn(TokenService)};
     *             non-null
     * @return this builder
     */
    public Builder onSignIn(SignInHook hook) {
      this.signInHook = Objects.requireNonNull(hook, "hook must not be null");
      return this;
    }

    /**
     * @param random the source of the passwordless transactions; non-null; default a new
     *               {@link SecureRandom}
     * @return this builder
     */
    public Builder random(SecureRandom random) {
      this.random = Objects.requireNonNull(random, "random must not be null");
      return this;
    }

    /**
     * @return the handler
     * @throws IllegalArgumentException when the interim tokens belong to another tenant
     * @throws IllegalStateException    when {@link #signIn(TokenService)} is configured without
     *                                  {@link #onSignIn(SignInHook)}: the issued access token
     *                                  would be known to no resolver and no session store
     */
    public WebAuthnRestHandler build() {
      if (tokens != null && signInHook == null) {
        throw new IllegalStateException("signIn(tokens) needs onSignIn(hook): TokenService keeps "
            + "no record of its access tokens, so the application must open the session of "
            + "every pair");
      }
      if (interim != null && !interim.tenant().equals(tenant)) {
        throw new IllegalArgumentException("the interim tokens belong to tenant "
            + interim.tenant().value() + ", the handler to " + tenant.value());
      }
      if (guard == null) {
        guard = RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(origin));
      }
      if (stepUp == null && assurances != null) {
        stepUp = new StoreBackedStepUpService(assurances);
      }
      if (random == null) {
        random = new SecureRandom();
      }
      return new WebAuthnRestHandler(this);
    }
  }
}
