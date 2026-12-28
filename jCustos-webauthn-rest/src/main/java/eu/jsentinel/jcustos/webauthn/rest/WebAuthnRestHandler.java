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
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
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
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryRedemption;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.rest.BodyRestRequest;
import eu.jsentinel.jcustos.rest.HttpStatusDecisionMapper;
import eu.jsentinel.jcustos.rest.RestAuditCorrelation;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestAuthenticationFilter;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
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
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.util.json.BoundedJson;
import eu.jsentinel.jcustos.webauthn.FreshProofCheck;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The WebAuthn endpoints over REST (00.86.00, S10a and S10b; Architecture-WebAuthn 5.1-5.8,
 * 6.7, 6.10, 7.2): registration of a key from a signed-in session, sign-in with a key - as second
 * factor after the password or without a password - and the step-up of a signed-in session;
 * since S10b also the own keys, recovery codes, enrolment links and the administration of other
 * accounts' keys.
 *
 * <p><strong>Endpoints.</strong> Paths are relative to the mount path
 * ({@value #DEFAULT_MOUNT_PATH} unless configured); every ceremony endpoint takes {@code POST}
 * with a JSON object ({@code Content-Type: application/json}), and every endpoint answers JSON
 * with {@code Cache-Control: no-store}:</p>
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
 * key proof. A passwordless sign-in records the key proof alone. A failed key is a key that was
 * checked and refused ({@link CeremonyError#countsAsFailedFactor()}); a locked account, a
 * throttle, a store that is down and a stale, used or foreign ceremony - a double submit, for
 * instance - are refused with their usual answers but neither counted against the interim token
 * nor audited as {@code SecondFactorFailedAfterPassword}.</p>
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
 *       request header; the ceremony service checks that it names one of its configured
 *       origins, binds the ceremony to it and, since 00.87.00 (SC052, CWE-346), accepts only a
 *       browser response signed on exactly this origin. A deployment served under several
 *       configured origins builds one handler per origin.</li>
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
 * <p><strong>Key management, recovery codes, enrolment links and administration</strong>
 * (00.86.00, S10b; Architecture-WebAuthn 4.4, 4.5, 5.6-5.8, 7.2). Further endpoints, each
 * offered only when its service is configured:</p>
 * <table>
 *   <caption>Management endpoints</caption>
 *   <tr><th>Method and path</th><th>Body</th><th>Answer</th><th>Needs</th></tr>
 *   <tr><td>{@code GET} {@value #PATH_CREDENTIALS}</td><td>-</td>
 *       <td>{@code 200} the own keys and the standing</td><td>signed in</td></tr>
 *   <tr><td>{@code PATCH} {@value #PATH_CREDENTIALS}{@code /{keyRef}}</td>
 *       <td>{@code {"label"}}</td><td>{@code 200} the key</td><td>signed in</td></tr>
 *   <tr><td>{@code DELETE} {@value #PATH_CREDENTIALS}{@code /{keyRef}}</td><td>-</td>
 *       <td>{@code 200} the removal; {@code 409} for the last required key</td>
 *       <td>signed in, fresh second factor</td></tr>
 *   <tr><td>{@code GET} {@value #PATH_RECOVERY_CODES}</td><td>-</td>
 *       <td>{@code 200} the remaining codes</td><td>signed in</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_RECOVERY_CODES}</td><td>{@code {}}</td>
 *       <td>{@code 201} a new generation, shown once</td><td>signed in, fresh second factor</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_RECOVERY}</td>
 *       <td>{@code {"interimToken", "recoveryCode"}}</td><td>{@code 200} token pair</td>
 *       <td>the interim token of the password login</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ENROLMENT}</td><td>{@code {"token", "password"?}}</td>
 *       <td>{@code 200} an enrolment token</td><td>the enrolment link</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ENROLMENT_REGISTRATION_OPTIONS}</td>
 *       <td>{@code {"enrolmentToken", "displayName"?}}</td><td>{@code 200} options</td>
 *       <td>the enrolment token</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ENROLMENT_REGISTRATION}</td>
 *       <td>{@code {"enrolmentToken", "ceremonyId", "credential"}}</td>
 *       <td>{@code 201} the key</td><td>the enrolment token</td></tr>
 *   <tr><td>{@code GET} {@value #PATH_ADMIN}{@code ?user=}</td><td>-</td>
 *       <td>{@code 200} the account's keys</td><td>{@value SecurityKeyAdministration#PERMISSION}</td></tr>
 *   <tr><td>{@code DELETE} {@value #PATH_ADMIN}{@code /{keyRef}?user=}</td>
 *       <td>{@code {"reason"}}</td><td>{@code 200} the removal; {@code 409} for the last
 *       required key</td><td>{@value SecurityKeyAdministration#PERMISSION}, fresh key</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ADMIN_RESET}{@code ?user=}</td>
 *       <td>{@code {"reason"}}</td><td>{@code 200} the reset with the enrolment link</td>
 *       <td>{@value SecurityKeyAdministration#PERMISSION}, fresh key</td></tr>
 *   <tr><td>{@code POST} {@value #PATH_ADMIN_ENROLMENT_LINK}{@code ?user=}</td>
 *       <td>{@code {"reason"}}</td><td>{@code 201} the enrolment link</td>
 *       <td>{@value SecurityKeyAdministration#PERMISSION}, fresh key</td></tr>
 * </table>
 * <ul>
 *   <li><strong>Own keys</strong> ({@link Builder#keyManagement}) work on the subject of the
 *       session only - a key is named by its {@code keyRef} (the hashed reference, never the
 *       credential id), and a key of another account is {@code 404} (CWE-639). The last key
 *       that meets a requirement, and the last key of a passwordless account, are refused with
 *       {@code 409} ({@code webauthn/last-required-key}, {@code webauthn/last-passwordless-key});
 *       only the administrative reset takes them (Architecture 5.6).</li>
 *   <li><strong>Fresh proof.</strong> A change that needs a fresh proof of the session and finds
 *       none is answered {@code 401} with {@code WWW-Authenticate: StepUp method="..."} - the
 *       method of the requirement. The client confirms the session with
 *       {@value #PATH_STEP_UP_OPTIONS} and {@value #PATH_STEP_UP} and repeats the request: the
 *       services find the proof under {@link RestAuthenticationAssurance#sessionKey}, so they
 *       must check over the assurance store of {@link Builder#assurance}.</li>
 *   <li><strong>Recovery codes</strong> ({@link Builder#recoveryCodes}): a new generation is
 *       answered once and never again; {@value #PATH_RECOVERY} redeems a code in place of the
 *       key after the password - on the recovery-code path with its own counter - and every
 *       refused code counts against the interim token like a refused key.</li>
 *   <li><strong>Enrolment links</strong> ({@link Builder#enrolment}): redeeming the link (with
 *       the account's password when it has one, open point 10) consumes it and answers a
 *       short-lived enrolment token ({@value #ENROLMENT_SESSION_TTL_MINUTES} minutes at most,
 *       never beyond the link's own expiry). The token admits registrations of kind
 *       {@code ENROLMENT} for that account and nothing else; it ends when the account holds the
 *       keys its rule demands. Enrolment tokens live in this handler's memory, per node.</li>
 *   <li><strong>Administration</strong> ({@link Builder#administration}): every request passes the
 *       application's {@link RestAuthorizationFilter} against
 *       {@code @RequiresPermission(}{@value SecurityKeyAdministration#PERMISSION}{@code )}
 *       first; the four-eyes rule, the administrator's fresh key and the mandatory reason are
 *       those of {@link SecurityKeyAdministration}. An issued enrolment link is in the answer
 *       once; the handler keeps no copy.</li>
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
 * The management endpoints answer the codes of {@code KeyChangeError}, {@code RecoveryCodeError},
 * {@code EnrolmentRedemptionError} and {@code KeyAdministrationError}, plus
 * {@value #CODE_ENROLMENT_TOKEN_REJECTED} ({@code 403}).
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
  /** The own keys ({@code GET}); one of them below it ({@code PATCH}, {@code DELETE}). */
  public static final String PATH_CREDENTIALS = "/credentials";
  /** The own recovery codes: how many remain ({@code GET}), a new generation ({@code POST}). */
  public static final String PATH_RECOVERY_CODES = "/recovery-codes";
  /** Sign-in with a recovery code in place of the key, after the password. */
  public static final String PATH_RECOVERY = "/recovery";
  /** Redemption of an enrolment link. */
  public static final String PATH_ENROLMENT = "/enrolment";
  /** Registration options of an enrolment. */
  public static final String PATH_ENROLMENT_REGISTRATION_OPTIONS =
      "/enrolment/registration/options";
  /** Registration finish of an enrolment. */
  public static final String PATH_ENROLMENT_REGISTRATION = "/enrolment/registration";
  /** The keys of an account ({@code GET}); one of them below it ({@code DELETE}). */
  public static final String PATH_ADMIN = "/admin/security-keys";
  /** The administrative reset of all keys of an account. */
  public static final String PATH_ADMIN_RESET = PATH_ADMIN + "/reset";
  /** An enrolment link for an account, without removing a key. */
  public static final String PATH_ADMIN_ENROLMENT_LINK = PATH_ADMIN + "/enrolment-link";

  /** Query parameter of the administration: the account concerned. */
  public static final String PARAM_USER = "user";

  /** The longest an enrolment token is valid, in minutes: {@value}. */
  public static final int ENROLMENT_SESSION_TTL_MINUTES = 15;
  /** Upper bound on the open enrolment tokens of a handler: {@value}. */
  public static final int MAX_ENROLMENT_SESSIONS = 10_000;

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
  /** An enrolment token that is unknown, expired or ended. */
  public static final String CODE_ENROLMENT_TOKEN_REJECTED = "webauthn/enrolment-token-rejected";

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
  /** JSON member: the new label of a key. */
  public static final String FIELD_LABEL = "label";
  /** JSON member: the recovery code presented in place of the key. */
  public static final String FIELD_RECOVERY_CODE = "recoveryCode";
  /** JSON member: the enrolment link token. */
  public static final String FIELD_TOKEN = "token";
  /** JSON member: the account's password presented with an enrolment link. */
  public static final String FIELD_PASSWORD = "password";
  /** JSON member: the enrolment token a redeemed link answers. */
  public static final String FIELD_ENROLMENT_TOKEN = "enrolmentToken";
  /** JSON member: the reason of an administrative change. */
  public static final String FIELD_REASON = "reason";
  /** JSON member of a recovery sign-in: how many codes of the generation remain. */
  public static final String FIELD_RECOVERY_CODES_REMAINING = "recoveryCodesRemaining";
  /** JSON member of a recovery sign-in: whether so few codes remain that new ones are due. */
  public static final String FIELD_RECOVERY_CODES_RUNNING_LOW = "recoveryCodesRunningLow";

  /** The longest recovery code read: {@value} characters. */
  static final int MAX_RECOVERY_CODE_LENGTH = 64;

  static final String FIELD_CODE = "code";
  /* JSON members of answers shared by the handler and its endpoint classes. */
  static final String FIELD_SUBJECT_ID = "subjectId";
  static final String FIELD_CREDENTIAL_ID = "credentialId";
  static final String FIELD_CREATED_AT = "createdAt";
  static final String FIELD_DEVICE_BOUND = "deviceBound";
  static final String FIELD_USER_VERIFIED = "userVerified";
  static final String FIELD_AT = "at";
  static final String FIELD_MESSAGE = "message";
  /** Message of every throttled or unavailable answer; one text, so the answers do not differ. */
  static final String MESSAGE_TRY_AGAIN_LATER = "try again later";
  /** Message of an unknown WebAuthn endpoint. */
  static final String MESSAGE_NO_SUCH_ENDPOINT = "no such WebAuthn endpoint";
  /** Message of a request whose session a failed step-up has ended. */
  static final String MESSAGE_SESSION_ENDED = "the session was ended";
  /** Message of every refused recovery code; one text, so the refusals do not differ. */
  static final String MESSAGE_RECOVERY_CODE_REFUSED = "the recovery code was not accepted";
  /** Message of a registration without a fresh proof (SC049). */
  static final String MESSAGE_FRESH_PROOF_REQUIRED = "confirm the session with a second factor "
      + "of the account - a registered key, TOTP or a recovery code; an account without one "
      + "signs in again";
  static final String HEADER_CONTENT_TYPE = "Content-Type";
  static final String HEADER_CACHE_CONTROL = "Cache-Control";
  static final String HEADER_ALLOW = "Allow";
  static final String NO_STORE = "no-store";
  static final String METHOD_POST = "POST";
  static final String METHOD_GET = "GET";
  static final String METHOD_PATCH = "PATCH";
  static final String METHOD_DELETE = "DELETE";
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
  private final RecoveryCodeService recoveryCodes;
  private final Function<SubjectId, String> usernames;
  private final AccountEndpoints accountEndpoints;
  private final EnrolmentEndpoints enrolmentEndpoints;
  private final AdministrationEndpoints administrationEndpoints;
  private final RestAuthorizationFilter administrationFilter;
  /** SC080: the time of a revocation - the anchor of the retention of its REVOKED mark. */
  private final Clock clock;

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
    this.recoveryCodes = builder.recoveryCodes;
    this.usernames = builder.usernames;
    this.accountEndpoints = builder.accounts == null && builder.recoveryCodes == null
        ? null
        : new AccountEndpoints(builder.tenant, builder.accounts, builder.recoveryCodes);
    this.enrolmentEndpoints = builder.enrolment == null || builder.accounts == null
        ? null
        : new EnrolmentEndpoints(builder.ceremonies, builder.enrolment, builder.accounts,
            builder.tenant, builder.origin, new EnrolmentSessions(builder.random, builder.clock,
                Duration.ofMinutes(ENROLMENT_SESSION_TTL_MINUTES),
                MAX_ENROLMENT_SESSIONS));
    this.administrationEndpoints = builder.administration == null
        ? null
        : new AdministrationEndpoints(builder.administration, builder.tenant);
    this.administrationFilter = builder.administrationFilter;
    this.clock = builder.clock;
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
    List<Match> candidates = candidatesOf(request.path());
    if (candidates.isEmpty()) {
      problem(response, HttpStatus.NOT_FOUND, CODE_NOT_FOUND, MESSAGE_NO_SUCH_ENDPOINT);
      return;
    }
    String method = String.valueOf(request.method()).toUpperCase(Locale.ROOT);
    Optional<Match> chosen = chosen(candidates, method);
    if (chosen.isEmpty()) {
      String allowed = String.join(", ", candidates.stream()
          .map(candidate -> candidate.route().method).distinct().sorted().toList());
      response.header(HEADER_ALLOW, allowed);
      problem(response, HttpStatus.METHOD_NOT_ALLOWED, CODE_METHOD_NOT_ALLOWED,
          "this WebAuthn endpoint takes " + allowed);
      return;
    }
    Match match = chosen.get();
    // CSRF (CWE-352, Architecture 6.10): every state-changing endpoint; the guard lets the safe
    // methods pass
    if (!guard.allow(request, response)) {
      return;
    }
    Optional<Map<String, Object>> body = match.route().takesBody()
        ? bodyOf(request, response)
        : Optional.of(Map.of());
    if (body.isEmpty()) {
      return;
    }
    route(request, response, match, body.get());
  }

  private void route(RestRequest request, RestResponse response, Match match,
                     Map<String, Object> body) {
    switch (match.route()) {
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
      case CREDENTIALS -> signedIn(request, response,
          (subject, session) -> accountEndpoints.list(response, subject));
      case CREDENTIAL_RENAME -> signedIn(request, response,
          (subject, session) -> accountEndpoints.rename(response, body, subject, match.ref()));
      case CREDENTIAL_REMOVE -> signedIn(request, response,
          (subject, session) -> accountEndpoints.remove(response, subject, session, match.ref()));
      case RECOVERY_CODES_STATUS -> signedIn(request, response,
          (subject, session) -> accountEndpoints.recoveryStatus(response, subject));
      case RECOVERY_CODES -> signedIn(request, response,
          (subject, session) -> accountEndpoints.regenerate(response, subject, session));
      case RECOVERY -> recovery(request, response, body);
      case ENROLMENT -> enrolmentEndpoints.redeem(request, response, body);
      case ENROLMENT_REGISTRATION_OPTIONS ->
          enrolmentEndpoints.registrationOptions(request, response, body);
      case ENROLMENT_REGISTRATION -> enrolmentEndpoints.registration(request, response, body);
      case ADMIN_OVERVIEW -> administered(request, response,
          (subject, session) -> administrationEndpoints.overview(request, response));
      case ADMIN_REMOVE -> administered(request, response,
          (subject, session) -> administrationEndpoints.remove(request, response, body, subject,
              session, match.ref()));
      case ADMIN_RESET -> administered(request, response,
          (subject, session) -> administrationEndpoints.reset(request, response, body, subject,
              session));
      case ADMIN_ENROLMENT_LINK -> administered(request, response,
          (subject, session) -> administrationEndpoints.enrolmentLink(request, response, body,
              subject, session));
      default -> problem(response, HttpStatus.NOT_FOUND, CODE_NOT_FOUND,
          MESSAGE_NO_SUCH_ENDPOINT);
    }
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
  }

  /** A route and, for a route below a key, the {@code keyRef} the path names. */
  private record Match(Route route, String ref) {
  }

  /** The offered routes whose path matches, whatever their method. */
  private List<Match> candidatesOf(String path) {
    if (path == null || !path.startsWith(mountPath)) {
      return List.of();
    }
    String relative = path.substring(mountPath.length());
    List<Match> matches = new ArrayList<>();
    for (Route route : Route.values()) {
      if (!offered(route)) {
        continue;
      }
      if (!route.keyed && route.path.equals(relative)) {
        matches.add(new Match(route, null));
      } else if (route.keyed && relative.startsWith(route.path + "/")) {
        String ref = relative.substring(route.path.length() + 1);
        if (!ref.isEmpty() && ref.indexOf('/') < 0) {
          matches.add(new Match(route, ref));
        }
      }
    }
    return matches;
  }

  /** The candidate for the method; a fixed path wins over a key below a path. */
  private static Optional<Match> chosen(List<Match> candidates, String method) {
    Optional<Match> fixed = candidates.stream()
        .filter(candidate -> !candidate.route().keyed && candidate.route().method.equals(method))
        .findFirst();
    if (fixed.isPresent()) {
      return fixed;
    }
    return candidates.stream()
        .filter(candidate -> candidate.route().method.equals(method))
        .findFirst();
  }

  private boolean offered(Route route) {
    return switch (route) {
      case REGISTRATION_OPTIONS, REGISTRATION -> subjects != null;
      case AUTHENTICATION_OPTIONS, AUTHENTICATION -> tokens != null;
      case STEP_UP_OPTIONS, STEP_UP -> subjects != null && stepUp != null;
      case CREDENTIALS, CREDENTIAL_RENAME, CREDENTIAL_REMOVE ->
          subjects != null && accountEndpoints != null && accountEndpoints.managesKeys();
      case RECOVERY_CODES_STATUS, RECOVERY_CODES ->
          subjects != null && accountEndpoints != null && accountEndpoints.managesRecoveryCodes();
      case RECOVERY -> tokens != null && interim != null && recoveryCodes != null;
      case ENROLMENT, ENROLMENT_REGISTRATION_OPTIONS, ENROLMENT_REGISTRATION ->
          enrolmentEndpoints != null;
      case ADMIN_OVERVIEW, ADMIN_REMOVE, ADMIN_RESET, ADMIN_ENROLMENT_LINK ->
          subjects != null && administrationEndpoints != null && administrationFilter != null;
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

  /**
   * Runs {@code work} for an administrator: the application's authorisation filter decides
   * {@code @RequiresPermission(SecurityKeyAdministration.PERMISSION)} first, then the request
   * needs a subject and a session like every signed-in endpoint.
   */
  private void administered(RestRequest request, RestResponse response, SignedInWork work) {
    administrationFilter.authorizeAndHandle(request, response,
        (filtered, out) -> signedIn(filtered, out, work), AdministrationAccess.class);
  }

  /**
   * The secured element of the administration endpoints: the filter reads the permission from
   * it, as it reads it from a handler class.
   */
  @RequiresPermission(SecurityKeyAdministration.PERMISSION)
  static final class AdministrationAccess {
    private AdministrationAccess() {
      throw new AssertionError("no instances");
    }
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
    member(json, FIELD_CREDENTIAL_ID, key.credentialId().toBase64Url()).append(',');
    member(json, AccountEndpoints.FIELD_KEY_REF, key.credentialId().reference()).append(',');
    member(json, FIELD_LABEL, key.label()).append(',');
    member(json, FIELD_CREATED_AT, key.createdAt().toString()).append(',');
    json.append('"').append(FIELD_DEVICE_BOUND).append("\":");
    json.append(!key.backupEligible()).append(',');
    json.append('"').append(FIELD_USER_VERIFIED).append("\":");
    json.append(key.userVerifiedAtRegistration());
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
            MESSAGE_SESSION_ENDED, HttpStatusDecisionMapper.BEARER_CHALLENGE);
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
            MESSAGE_SESSION_ENDED, HttpStatusDecisionMapper.BEARER_CHALLENGE);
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
      if (failure.error().countsAsFailedFactor()) {
        // Architecture 5.2: the password was right and the key is not - counted and audited.
        // A lock, a throttle, a store that is down or a stale or foreign ceremony judged no key
        // (CeremonyError#countsAsFailedFactor, the predicate of Vaadin and the OAuth2 server).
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
    signIn(response, verified.subject(), pending.get().passwordVerifiedAt(), List.of(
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
    signIn(response, verified.subject(), null, List.of(verified.toProof()));
  }

  /**
   * A recovery code in place of the key, after the password (Architecture 5.7): the interim
   * token names the account, the code is checked for that account only on the recovery-code
   * path with its own counter, and a refused code counts against the interim token like a
   * refused key. The code is consumed when the service accepts it; should the interim token be
   * gone by then, the code stays used and the holder signs in again (fail closed).
   */
  private void recovery(RestRequest request, RestResponse response, Map<String, Object> body) {
    if (!(body.get(RestSecondFactorTokens.FIELD_INTERIM_TOKEN) instanceof String token)
        || token.isBlank()) {
      invalid(response, RestSecondFactorTokens.FIELD_INTERIM_TOKEN + " is required");
      return;
    }
    if (!(body.get(FIELD_RECOVERY_CODE) instanceof String code) || code.isBlank()
        || code.length() > MAX_RECOVERY_CODE_LENGTH) {
      invalid(response, FIELD_RECOVERY_CODE + " is required, at most " + MAX_RECOVERY_CODE_LENGTH
          + " characters");
      return;
    }
    Optional<RestSecondFactorTokens.Pending> pending = pendingOf(response, token);
    if (pending.isEmpty()) {
      return;
    }
    SubjectId account = pending.get().subject();
    String clientAddress = RestClientAddress.resolve(request).orElse(null);
    String username = usernames.apply(account);
    if (username == null || username.isBlank()) {
      logger().warn("{}: no user name for the account of the interim token",
          RecoveryCodeError.UNAVAILABLE);
      problem(response, HttpStatus.SERVICE_UNAVAILABLE, RecoveryCodeError.UNAVAILABLE,
          MESSAGE_TRY_AGAIN_LATER);
      return;
    }
    SecretValue presented = SecretValue.ofString(code);
    Result<RecoveryRedemption, RecoveryCodeError> redeemed;
    try {
      redeemed = recoveryCodes.redeem(tenant, account,
          LoginAttemptContext.now(username, clientAddress, null), presented);
    } catch (RuntimeException serviceFailure) {
      logger().warn("{}: the recovery code could not be checked ({})",
          RecoveryCodeError.UNAVAILABLE, serviceFailure.getClass().getName());
      redeemed = Result.failure(new RecoveryCodeError.Unavailable());
    } finally {
      presented.destroy();
    }
    if (redeemed instanceof Result.Failure<RecoveryRedemption, RecoveryCodeError> refused) {
      switch (refused.error()) {
        case RecoveryCodeError.Throttled throttled -> throttled(response, throttled.code(),
            throttled.retryAfter());
        case RecoveryCodeError.Unavailable unavailable -> problem(response,
            HttpStatus.SERVICE_UNAVAILABLE, unavailable.code(), MESSAGE_TRY_AGAIN_LATER);
        default -> {
          // Architecture 5.2, 5.7: the password was right and the code is not
          interim.recordFailure(pending.get(), ProofMethod.RECOVERY_CODE,
              RecoveryCodeError.REJECTED, clientAddress);
          problemWithChallenge(response, HttpStatus.UNAUTHORIZED, RecoveryCodeError.REJECTED,
              MESSAGE_RECOVERY_CODE_REFUSED, secondFactorChallenge());
        }
      }
      return;
    }
    RecoveryRedemption redemption = redeemed.getOrThrow();
    if (!redemption.subject().equals(account) || !redemption.tenant().equals(tenant)) {
      // never expected: the service checks the code of the account it was given
      logger().error("recovery-code/account-mismatch: a code was redeemed for another account "
          + "than the interim token's");
      problemWithChallenge(response, HttpStatus.UNAUTHORIZED, RecoveryCodeError.REJECTED,
          MESSAGE_RECOVERY_CODE_REFUSED, secondFactorChallenge());
      return;
    }
    Result<RestSecondFactorTokens.Pending, String> taken = interim.redeem(token);
    if (taken instanceof Result.Failure<RestSecondFactorTokens.Pending, String> refused) {
      interimProblem(response, refused.error());
      return;
    }
    signIn(response, account, pending.get().passwordVerifiedAt(), List.of(
            AuthenticationProof.password(pending.get().passwordVerifiedAt()), redemption.proof()),
        json -> {
          json.append(",\"").append(FIELD_RECOVERY_CODES_REMAINING).append("\":")
              .append(redemption.remaining());
          json.append(",\"").append(FIELD_RECOVERY_CODES_RUNNING_LOW).append("\":")
              .append(redemption.runningLow());
        });
  }

  /**
   * Issues the token pair, opens the application's session and records its proofs; fails closed.
   *
   * @param passwordVerifiedAt the instant of the password step of a sign-in in two steps, or
   *                           {@code null} for the passwordless sign-in in one step
   */
  private void signIn(RestResponse response, SubjectId subject, Instant passwordVerifiedAt,
                      List<AuthenticationProof> proofs) {
    signIn(response, subject, passwordVerifiedAt, proofs, json -> { });
  }

  /**
   * As {@link #signIn(RestResponse, SubjectId, Instant, List)}; {@code extra} appends further
   * members, each starting with a comma, to the answer. SC016 (CWE-613, CWE-367): a sign-in in
   * two steps is issued for the instant of its password step, so a revocation of the subject's
   * refresh tokens after that step - a password change or reset while the second factor was
   * outstanding - refuses the pair.
   */
  private void signIn(RestResponse response, SubjectId subject, Instant passwordVerifiedAt,
                      List<AuthenticationProof> proofs, Consumer<StringBuilder> extra) {
    TokenService.TokenPair pair;
    try {
      pair = passwordVerifiedAt == null
          ? tokens.issue(subject)
          : tokens.issue(subject, passwordVerifiedAt);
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
        proofs.stream().map(AuthenticationProof::method).toList(),
        passwordVerifiedAt != null ? passwordVerifiedAt : earliestProof(proofs));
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
    member(json, FIELD_SUBJECT_ID, pair.subjectId().value()).append(',');
    member(json, "accessToken", pair.accessToken()).append(',');
    member(json, "accessExpiresAt", pair.accessExpiresAt().toString()).append(',');
    member(json, "refreshToken", pair.refreshToken()).append(',');
    member(json, "refreshExpiresAt", pair.refreshExpiresAt().toString());
    extra.accept(json);
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  /** The instant of the earliest proof of a sign-in: when its first step was proved. */
  private static Instant earliestProof(List<AuthenticationProof> proofs) {
    return proofs.stream().map(AuthenticationProof::at).min(Instant::compareTo).orElseThrow();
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
      // SL059 (CWE-613): revokedAt anchors the retention of the REVOKED mark at the revocation;
      // withStatus kept the login instant, and a short retention purged the mark at once.
      store.get().findById(session).ifPresent(
          record -> store.get().save(record.revokedAt(Instant.now(clock))));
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
  record Answer(String handle, String credentialJson) {
  }

  static Optional<Answer> answerOf(RestResponse response, Map<String, Object> body) {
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

  static Optional<CeremonyId> ceremonyIdOf(RestResponse response, String handle) {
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

  static void options(RestResponse response, String handle, CeremonyOptions options,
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
   * no factor the REST endpoints could confirm, so signing in again is its answer. An account
   * that already holds a second factor needs a fresh proof of it (SC049): it confirms the
   * session through {@value #PATH_STEP_UP_OPTIONS} and {@value #PATH_STEP_UP} with a registered
   * key, or with its TOTP or a recovery code where the application offers those - signing in
   * again with the password alone does not meet the check for such an account.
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
      case CeremonyError.EnrolmentPeriodEnded ignored -> HttpStatus.FORBIDDEN;
      case CeremonyError.DuplicateCredential ignored -> HttpStatus.CONFLICT;
      case CeremonyError.ChallengeUnknownOrUsed ignored -> HttpStatus.GONE;
      case CeremonyError.ChallengeExpired ignored -> HttpStatus.GONE;
      case CeremonyError.KeysReset ignored -> HttpStatus.GONE;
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

  static void registrationProblem(RestResponse response, CeremonyError error) {
    HttpStatus status = registrationStatus(error);
    switch (error) {
      case CeremonyError.Throttled throttled -> throttled(response, throttled);
      // an account without a second factor signs in again; one that holds a factor confirms
      // the session with it - the password alone does not meet the check then (SC049)
      case CeremonyError.FreshProofRequired ignored -> problemWithChallenge(response, status,
          error.code(), MESSAGE_FRESH_PROOF_REQUIRED, reauthChallenge());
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
    throttled(response, throttled.code(), throttled.retryAfter());
  }

  /** {@code 429} with {@code Retry-After}. */
  static void throttled(RestResponse response, String code, Duration retryAfter) {
    response.header(RestThrottleResponses.RETRY_AFTER,
        RestThrottleResponses.retryAfterValue(retryAfter));
    problem(response, HttpStatus.TOO_MANY_REQUESTS, code, MESSAGE_TRY_AGAIN_LATER);
  }

  /** {@code WWW-Authenticate: StepUp method="..."} for a step-up {@code method}. */
  static String stepUpChallenge(String method) {
    return HttpStatusDecisionMapper.STEP_UP_SCHEME + " method=\"" + method + "\"";
  }

  static void unavailable(RestResponse response) {
    problem(response, HttpStatus.SERVICE_UNAVAILABLE, new CeremonyError.Unavailable().code(),
        MESSAGE_TRY_AGAIN_LATER);
  }

  static void invalid(RestResponse response, String message) {
    problem(response, HttpStatus.BAD_REQUEST, CODE_INVALID_REQUEST, message);
  }

  private static String messageOf(HttpStatus status) {
    return switch (status) {
      case CONFLICT -> "the key is registered already";
      case GONE -> "the ceremony is no longer open; start again";
      case FORBIDDEN -> "the registration was refused";
      case BAD_REQUEST -> "the credential cannot be read";
      case SERVICE_UNAVAILABLE -> MESSAGE_TRY_AGAIN_LATER;
      default -> "the key was not accepted";
    };
  }

  static void problemWithChallenge(RestResponse response, HttpStatus status, String code,
                                           String message, String challenge) {
    response.header(RestHeaders.WWW_AUTHENTICATE, challenge);
    problem(response, status, code, message);
  }

  static void problem(RestResponse response, HttpStatus status, String code,
                              String message) {
    StringBuilder json = new StringBuilder("{");
    member(json, FIELD_CODE, code).append(',');
    member(json, FIELD_MESSAGE, message);
    json.append('}');
    json(response, status, json.toString());
  }

  static void json(RestResponse response, HttpStatus status, String body) {
    response.header(HEADER_CONTENT_TYPE, MediaType.APPLICATION_JSON.withCharsetUtf8());
    response.status(status);
    response.body(body);
  }

  static StringBuilder member(StringBuilder json, String name, String value) {
    JsonText.string(json, name);
    json.append(':');
    JsonText.string(json, value);
    return json;
  }

  /**
   * The endpoints, relative to the mount path: method, path and whether one key below the path
   * is named ({@code /credentials/{keyRef}}).
   */
  private enum Route {
    REGISTRATION_OPTIONS(METHOD_POST, PATH_REGISTRATION_OPTIONS, false),
    REGISTRATION(METHOD_POST, PATH_REGISTRATION, false),
    AUTHENTICATION_OPTIONS(METHOD_POST, PATH_AUTHENTICATION_OPTIONS, false),
    AUTHENTICATION(METHOD_POST, PATH_AUTHENTICATION, false),
    STEP_UP_OPTIONS(METHOD_POST, PATH_STEP_UP_OPTIONS, false),
    STEP_UP(METHOD_POST, PATH_STEP_UP, false),
    CREDENTIALS(METHOD_GET, PATH_CREDENTIALS, false),
    CREDENTIAL_RENAME(METHOD_PATCH, PATH_CREDENTIALS, true),
    CREDENTIAL_REMOVE(METHOD_DELETE, PATH_CREDENTIALS, true),
    RECOVERY_CODES_STATUS(METHOD_GET, PATH_RECOVERY_CODES, false),
    RECOVERY_CODES(METHOD_POST, PATH_RECOVERY_CODES, false),
    RECOVERY(METHOD_POST, PATH_RECOVERY, false),
    ENROLMENT(METHOD_POST, PATH_ENROLMENT, false),
    ENROLMENT_REGISTRATION_OPTIONS(METHOD_POST, PATH_ENROLMENT_REGISTRATION_OPTIONS, false),
    ENROLMENT_REGISTRATION(METHOD_POST, PATH_ENROLMENT_REGISTRATION, false),
    ADMIN_OVERVIEW(METHOD_GET, PATH_ADMIN, false),
    ADMIN_REMOVE(METHOD_DELETE, PATH_ADMIN, true),
    ADMIN_RESET(METHOD_POST, PATH_ADMIN_RESET, false),
    ADMIN_ENROLMENT_LINK(METHOD_POST, PATH_ADMIN_ENROLMENT_LINK, false);

    private final String method;
    private final String path;
    private final boolean keyed;

    Route(String method, String path, boolean keyed) {
      this.method = method;
      this.path = path;
      this.keyed = keyed;
    }

    /**
     * Whether the route reads a JSON body: every {@code POST} and {@code PATCH}, and the
     * administrative removal, which carries the reason. A {@code GET} and the removal of an own
     * key read none.
     */
    boolean takesBody() {
      return METHOD_POST.equals(method) || METHOD_PATCH.equals(method) || this == ADMIN_REMOVE;
    }
  }

  /**
   * A sign-in through the endpoints, as the {@link SignInHook} sees it.
   *
   * @param tenant  the tenant of the handler and of the pair; non-null
   * @param pair    the token pair that will be answered; its {@code toString()} masks both
   *                tokens; non-null
   * @param methods the proof methods of the sign-in, in the order they were proved
   *                ({@code PASSWORD} then {@code SECURITY_KEY} or {@code RECOVERY_CODE}, or
   *                {@code SECURITY_KEY} alone); non-null, not empty
   * @param authenticatedAt when the sign-in's first step was proved - the password check of the
   *                interim token ({@code RestSecondFactorTokens.Pending#passwordVerifiedAt()}),
   *                or the key of a passwordless sign-in; a sign-in in two steps was issued for
   *                this instant, and a hook may compare it with the account's last credential
   *                change (since 00.87.00, SC016); non-null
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
    private SecurityKeyAccountService accounts;
    private RecoveryCodeService recoveryCodes;
    private Function<SubjectId, String> usernames = SubjectId::value;
    private EnrolmentLinkRedemption enrolment;
    private SecurityKeyAdministration administration;
    private RestAuthorizationFilter administrationFilter;
    private Clock clock = Clock.systemUTC();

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
     * Sets the store of the session assurances. Every sign-in adds a session to this bounded
     * store. Remove the assurance where the session ends -
     * {@link RestAuthenticationAssurance#endSessionOf} in the logout endpoint,
     * {@link RestAuthenticationAssurance#logoutListener()} on the {@code LogoutService}, the REST
     * filters for revoked and expired sessions once the lookup is installed - and bound the store
     * by the application's session lifetime, which a full store uses to drop abandoned sessions
     * (RF02). Otherwise the store fills, and every further sign-in is refused with {@code 503}.
     *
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
     * Enables the self-service of the own keys ({@value #PATH_CREDENTIALS}) and, with
     * {@link #enrolment}, the enrolment endpoints. The service decides on the subject of the
     * session only and checks the fresh proof of a removal over the assurance store of
     * {@link #assurance}, where the step-up endpoints record it (00.86.00, S10b).
     *
     * @param accounts the self-service, normally {@code DefaultSecurityKeyAccountService} of
     *                 the handler's tenant; non-null
     * @return this builder
     */
    public Builder keyManagement(SecurityKeyAccountService accounts) {
      this.accounts = Objects.requireNonNull(accounts, "accounts must not be null");
      return this;
    }

    /**
     * Enables the recovery codes: the own codes ({@value #PATH_RECOVERY_CODES}) for a signed-in
     * session and, with {@link #signIn} and {@link #secondFactor}, the sign-in with a code in
     * place of the key ({@value #PATH_RECOVERY}). A new generation needs a fresh proof checked
     * over the assurance store of {@link #assurance} (00.86.00, S10b).
     *
     * @param recoveryCodes the service, normally {@code DefaultRecoveryCodeService}; non-null
     * @return this builder
     */
    public Builder recoveryCodes(RecoveryCodeService recoveryCodes) {
      this.recoveryCodes = Objects.requireNonNull(recoveryCodes,
          "recoveryCodes must not be null");
      return this;
    }

    /**
     * Names the user name of an account for the recovery sign-in.
     *
     * @param usernames the user name of an account, which keys the counter of the
     *                  recovery-code path as the password login keys the password path;
     *                  non-null; default {@link SubjectId#value()}. A resolver that answers no
     *                  name refuses the recovery sign-in with {@code 503} (fail closed).
     * @return this builder
     */
    public Builder usernameResolver(Function<SubjectId, String> usernames) {
      this.usernames = Objects.requireNonNull(usernames, "usernames must not be null");
      return this;
    }

    /**
     * Enables the enrolment links ({@value #PATH_ENROLMENT}); needs {@link #keyManagement},
     * which tells how many keys the account still needs. The ceremony service must be
     * configured with the enrolment-link store of the redemption (00.86.00, S10b).
     *
     * @param redemption the redemption of the links, with the password check of open point 10;
     *                   non-null
     * @return this builder
     */
    public Builder enrolment(EnrolmentLinkRedemption redemption) {
      this.enrolment = Objects.requireNonNull(redemption, "redemption must not be null");
      return this;
    }

    /**
     * Enables the administration ({@value #PATH_ADMIN}). Every request passes {@code filter}
     * against {@code @RequiresPermission(}{@value SecurityKeyAdministration#PERMISSION}{@code )}
     * before anything else; there is deliberately no way to offer the administration without a
     * filter. The administration checks the administrator's fresh proof over the assurance store
     * of {@link #assurance} (00.86.00, S10b).
     *
     * @param administration the administration, normally
     *                       {@code DefaultSecurityKeyAdministration}; non-null
     * @param filter         the application's authorisation filter, over the same subject
     *                       resolver as {@link #subjectResolver}; non-null
     * @return this builder
     */
    public Builder administration(SecurityKeyAdministration administration,
                                  RestAuthorizationFilter filter) {
      this.administration = Objects.requireNonNull(administration,
          "administration must not be null");
      this.administrationFilter = Objects.requireNonNull(filter, "filter must not be null");
      return this;
    }

    /**
     * SC080 (CWE-613): the clock of the session end after a failed step-up or a foreign
     * assurance - the instant the {@code REVOKED} record is anchored at
     * ({@link eu.jsentinel.jcustos.session.SessionRecord#revokedAt}), from which a
     * {@code SweepingSessionStore} counts its retention - and of the enrolment sessions. Pass
     * the clock of the session store and policy so that a revocation and its retention are
     * measured on one time line.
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
