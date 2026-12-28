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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.test.authenticator.webauthn.PackedAuthenticator;
import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentPasswordCheck;
import eu.jsentinel.jcustos.credential.webauthn.recovery.DefaultRecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeEligibility;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSecondFactorTokens;
import eu.jsentinel.jcustos.rest.RestSessionRevocation;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.util.json.BoundedJson;
import eu.jsentinel.jcustos.webauthn.DefaultWebAuthnCeremonyService;
import eu.jsentinel.jcustos.webauthn.SecurityKeyRules;
import eu.jsentinel.jcustos.webauthn.WebAuthnConfiguration;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The real wiring of the loopback tests: {@link DefaultWebAuthnCeremonyService} over the
 * in-memory stores of the core, the {@link TokenService}, the interim tokens, the assurance
 * store and a {@link WebAuthnRestHandler} on a {@link LoopbackServer}; the JDK HTTP client plays
 * the browser (it sends {@code Origin} and the JSON body) and {@link EmulatedBrowser} the
 * authenticator. Bearer token = session: the {@link Sessions} resolver knows which token belongs
 * to which account and session. {@link AppSessions} is the application's sign-in hook: it opens
 * a session with a stable id and a {@link SessionRecord} in the {@link InMemorySessionStore}
 * registered with {@link RestSessionRevocation}, and makes the access token known to the
 * resolver; {@link #refresh} is the application's refresh endpoint. No mocks.
 */
final class RestFixture implements AutoCloseable {

  static final String RP_ID = "example.com";
  static final String ORIGIN = "https://example.com";
  static final UUID MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-00000000c0de");
  static final RoleName EDITOR = new RoleName("EDITOR");
  /** S10b: two keys of any authenticator after the password. */
  static final RoleName OFFICE = new RoleName("OFFICE");
  /** S10b: attested hardware keys; no recovery codes (WebAuthn-5). */
  static final RoleName AUDITOR = new RoleName("AUDITOR");
  /** S10b: the password of {@code carol}; the other accounts have none. */
  static final String CAROL_PASSWORD = "carol's long passphrase";

  final RecordingAuditSink audit = new RecordingAuditSink();
  final InMemoryWebAuthnCredentialStore credentials = new InMemoryWebAuthnCredentialStore();
  final InMemorySecurityKeyAccountStateStore accounts = new InMemorySecurityKeyAccountStateStore();
  final InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
  final InMemoryAuthenticationAssuranceStore assurances = new InMemoryAuthenticationAssuranceStore();
  final InMemoryRefreshTokenStore refreshTokens = new InMemoryRefreshTokenStore();
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.requiredSecondFactor(EDITOR),
          RoleSecurityKeyRule.requiredSecondFactor(OFFICE).withMinimumKeys(2),
          RoleSecurityKeyRule.required(AUDITOR, Set.of(MODEL)))));
  final WebAuthnConfiguration configuration =
      WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN).build();
  /** RF07: accounts the sign-in gate refuses - an administrative lock set by a test. */
  final Set<String> lockedAccounts = ConcurrentHashMap.newKeySet();
  final SignInPathPolicies paths =
      SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
          .signInGate((tenant, subject) -> !lockedAccounts.contains(subject.value()))
          .build();
  final DefaultWebAuthnCeremonyService service;
  final TokenService tokens;
  final RestSecondFactorTokens interim;
  final Sessions sessions = new Sessions();
  final InMemorySessionStore sessionStore = new InMemorySessionStore();
  final AppSessions appSessions = new AppSessions();
  // S10b: key management, recovery codes, enrolment links and administration over the same
  // stores; offered by the handler of withManagement() only
  final EnrolmentLinkStore links = EnrolmentLinkStore.inMemory(Clock.systemUTC());
  final InMemoryCredentialStore passwords = new InMemoryCredentialStore();
  final PasswordHashingService hashing = fastHashing();
  final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances);
  final List<String> changes = new CopyOnWriteArrayList<>();
  final DefaultSecurityKeyAccountService accountService;
  final DefaultRecoveryCodeService recoveryCodes;
  final DefaultSecurityKeyAdministration administration;
  final EnrolmentLinkRedemption redemption;
  final WebAuthnRestHandler handler;
  final HttpClient client = HttpClient.newHttpClient();
  private final AtomicInteger sessionCounter = new AtomicInteger();
  private LoopbackServer server;

  RestFixture() throws IOException {
    this(UnaryOperator.identity());
  }

  /** A fixture whose handler is configured further by {@code configure}. */
  RestFixture(UnaryOperator<WebAuthnRestHandler.Builder> configure) throws IOException {
    this((fixture, builder) -> configure.apply(builder), false, ORIGIN);
  }

  /** A fixture whose handler is configured further by {@code configure}, with the fixture at hand. */
  static RestFixture configured(
      BiFunction<RestFixture, WebAuthnRestHandler.Builder, WebAuthnRestHandler.Builder> configure)
      throws IOException {
    return new RestFixture(configure, false, ORIGIN);
  }

  /**
   * RF10: a fixture whose handler is built with {@code handlerOrigin} instead of
   * {@link #ORIGIN}, against the configuration of {@link #ORIGIN}; browsers and requests still
   * report {@link #ORIGIN}.
   */
  static RestFixture withHandlerOrigin(String handlerOrigin) throws IOException {
    return new RestFixture((fixture, builder) -> builder, false, handlerOrigin);
  }

  /**
   * A fixture whose handler also offers the S10b endpoints: key management, recovery codes,
   * enrolment links and the administration behind a {@link RestAuthorizationFilter} over the
   * same resolver.
   */
  static RestFixture withManagement() throws IOException {
    return new RestFixture((fixture, builder) -> builder, true, ORIGIN);
  }

  private RestFixture(
      BiFunction<RestFixture, WebAuthnRestHandler.Builder, WebAuthnRestHandler.Builder> configure,
      boolean management, String handlerOrigin)
      throws IOException {
    JCustosServiceResolver.resetAll();
    RestOriginGuard.reset();
    RestSessionRevocation.reset();
    RestSessionRevocation.useSessionStore(sessionStore);
    JCustosServiceResolver.setJCustosAuditService(audit);
    service = DefaultWebAuthnCeremonyService.builder(configuration, credentials, accounts,
            SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE))
        .signInPaths(paths)
        .freshProof(WebAuthnRestHandler.freshProofCheck(assurances),
            DefaultWebAuthnCeremonyService.DEFAULT_FRESH_PROOF_MAX_AGE)
        .enrolmentLinks(links)
        .audit(audit)
        .build();
    accountService = new DefaultSecurityKeyAccountService(credentials, accounts, evaluator,
        roles, stepUp, RP_ID)
        .withHierarchy(NoopRoleHierarchy.INSTANCE)
        .withAudit(audit)
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause));
    recoveryCodes = new DefaultRecoveryCodeService(new InMemorySingleUseTokenStore<>(), hashing,
        RecoveryCodeEligibility.byRoles(evaluator,
            (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
            () -> NoopRoleHierarchy.INSTANCE),
        stepUp, paths)
        .withAudit(audit);
    administration = new DefaultSecurityKeyAdministration(accountService, stepUp, links,
        recoveryCodes);
    redemption = new EnrolmentLinkRedemption(links, paths, accounts,
        EnrolmentPasswordCheck.over(passwords, hashing, SubjectId::value), RP_ID)
        .withAudit(audit)
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause));
    passwords.register(new CredentialRecord("carol",
        hashing.hash(CAROL_PASSWORD.toCharArray()).encodedHash(), CredentialStatus.ACTIVE, 1L,
        Instant.now(), Instant.now()));
    tokens = new TokenService(refreshTokens, new Sha256TokenHasher(), audit);
    interim = RestSecondFactorTokens.builder().audit(audit).build();
    WebAuthnRestHandler.Builder builder = WebAuthnRestHandler.builder(service, handlerOrigin)
        .subjectResolver(sessions)
        .signIn(tokens)
        .onSignIn(appSessions)
        .secondFactor(interim)
        .assurance(assurances);
    if (management) {
      builder.keyManagement(accountService)
          .recoveryCodes(recoveryCodes)
          .enrolment(redemption)
          .administration(administration, new RestAuthorizationFilter(sessions));
    }
    handler = configure.apply(this, builder).build();
    serve(handler);
  }

  /** Serves {@code routes} instead of the handler alone, for example with a protected route. */
  void serve(RestHandler routes) throws IOException {
    if (server != null) {
      server.close();
    }
    server = new LoopbackServer(routes);
  }

  @Override
  public void close() {
    server.close();
    RestOriginGuard.reset();
    RestSessionRevocation.reset();
    JCustosServiceResolver.resetAll();
  }

  // ---------------------------------------------------------------------------------------
  // HTTP

  /** {@code POST} of a JSON body to an endpoint, from the configured origin. */
  HttpResponse<String> post(String endpoint, String body, String bearer) {
    return send("POST", WebAuthnRestHandler.DEFAULT_MOUNT_PATH + endpoint, body,
        bearer == null ? Map.of("Origin", ORIGIN, "Content-Type",
            MediaType.APPLICATION_JSON.mime())
            : Map.of("Origin", ORIGIN, "Content-Type", MediaType.APPLICATION_JSON.mime(),
                "Authorization", "Bearer " + bearer));
  }

  /** A request with {@code method} to an endpoint, from the configured origin. */
  HttpResponse<String> request(String method, String endpoint, String body, String bearer) {
    Map<String, String> headers = new java.util.HashMap<>();
    headers.put("Origin", ORIGIN);
    if (body != null) {
      headers.put("Content-Type", MediaType.APPLICATION_JSON.mime());
    }
    if (bearer != null) {
      headers.put("Authorization", "Bearer " + bearer);
    }
    return send(method, WebAuthnRestHandler.DEFAULT_MOUNT_PATH + endpoint, body, headers);
  }

  HttpResponse<String> send(String method, String path, String body, Map<String, String> headers) {
    HttpRequest.Builder request = HttpRequest.newBuilder(server.uri(path))
        .method(method, body == null
            ? HttpRequest.BodyPublishers.noBody()
            : HttpRequest.BodyPublishers.ofString(body));
    headers.forEach(request::header);
    try {
      return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException | InterruptedException failure) {
      throw new AssertionError("the loopback request failed", failure);
    }
  }

  static Map<String, Object> json(HttpResponse<String> response) {
    return BoundedJson.parseObject(response.body()).fold(object -> object, reason -> {
      throw new AssertionError("not a JSON object (" + reason + "): " + response.body());
    });
  }

  /** Asserts status and error code of a refusal. */
  static void assertProblem(HttpResponse<String> response, HttpStatus status, String code) {
    assertEquals(status.code(), response.statusCode(), response.body());
    assertEquals(code, json(response).get(WebAuthnRestHandler.FIELD_CODE), response.body());
    assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(null));
  }

  /** The {@code publicKey} member of an options answer, as JSON text for the authenticator. */
  static String publicKey(HttpResponse<String> options) {
    assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
    return JsonText.write(json(options).get(WebAuthnRestHandler.FIELD_PUBLIC_KEY));
  }

  static String ceremonyId(HttpResponse<String> options) {
    return (String) json(options).get(WebAuthnRestHandler.FIELD_CEREMONY_ID);
  }

  /** The body of a finish request. */
  static String answer(String ceremonyId, String credentialJson) {
    return "{\"ceremonyId\":\"" + ceremonyId + "\",\"credential\":" + credentialJson + "}";
  }

  static String withInterim(String body, String interimToken) {
    return "{\"interimToken\":\"" + interimToken + "\"," + body.substring(1);
  }

  // ---------------------------------------------------------------------------------------
  // accounts, keys, sessions

  static EmulatedBrowser newKey() {
    return newKey(ORIGIN);
  }

  /** An emulated key in a browser that reports {@code origin}. */
  static EmulatedBrowser newKey(String origin) {
    return new EmulatedBrowser(origin, new PackedAuthenticator(new AAGUID(MODEL)));
  }

  /**
   * A signed-in session of {@code user}: a new bearer token, and a password proof recorded
   * {@code proofAgeSeconds} ago in the session's assurance.
   */
  String session(String user, long proofAgeSeconds) {
    String token = "session-" + user + "-" + sessionCounter.incrementAndGet();
    sessions.subjects.put(token, user);
    Instant at = Instant.now().minusSeconds(proofAgeSeconds);
    assurances.recordProof(sessionKey(token), TenantId.DEFAULT, SubjectId.of(user),
        AuthenticationProof.password(at), Instant.now());
    return token;
  }

  /** Records a key proof now in the session of {@code token}, as a step-up with a key does. */
  void keyProof(String token, String user) {
    assurances.recordProof(sessionKey(token), TenantId.DEFAULT, SubjectId.of(user),
        AuthenticationProof.deviceBoundKey(Instant.now(), true), Instant.now());
  }

  /** A freshly signed-in session (password proof now). */
  String session(String user) {
    return session(user, 0);
  }

  static SessionId sessionKey(String token) {
    return RestAuthenticationAssurance.sessionKey(SessionId.of(token));
  }

  /** The assurance key of the session the resolver reports for {@code token}. */
  SessionId sessionKeyOf(String token) {
    return RestAuthenticationAssurance.sessionKey(sessions.sessionIdOf(token).orElseThrow(
        () -> new AssertionError("the resolver knows no session of the token")));
  }

  /**
   * The application's refresh endpoint: rotates the pair with the {@link TokenService} and
   * hands the new access token the session of the old one (a stable session id).
   */
  TokenService.TokenPair refresh(String accessToken, String refreshToken) {
    TokenService.TokenPair next = tokens.rotate(refreshToken)
        .orElseThrow(() -> new AssertionError("the refresh token was refused"));
    SessionId session = sessions.sessionIdOf(accessToken).orElseThrow();
    sessions.forget(accessToken);
    sessions.bind(next.accessToken(), next.subjectId().value(), session.value());
    return next;
  }

  /** The token pair of a sign-in answer. */
  static TokenPairAnswer pairOf(HttpResponse<String> signedIn) {
    assertEquals(HttpStatus.OK.code(), signedIn.statusCode(), signedIn.body());
    Map<String, Object> pair = json(signedIn);
    return new TokenPairAnswer((String) pair.get("subjectId"), (String) pair.get("accessToken"),
        (String) pair.get("refreshToken"));
  }

  record TokenPairAnswer(String subjectId, String accessToken, String refreshToken) {
  }

  /**
   * Registers a key for {@code user} through the REST endpoints of a fresh session. A further
   * key needs a proof of a second factor (SC049): the session of an account that holds a key
   * gets a key proof as a step-up with that key would record it.
   */
  String register(String user, EmulatedBrowser key) {
    String token = session(user);
    if (!credentials.listFor(TenantId.DEFAULT, SubjectId.of(user), RP_ID).isEmpty()) {
      keyProof(token, user);
    }
    HttpResponse<String> options = post(WebAuthnRestHandler.PATH_REGISTRATION_OPTIONS, "{}", token);
    HttpResponse<String> finished = post(WebAuthnRestHandler.PATH_REGISTRATION,
        answer(ceremonyId(options), key.create(publicKey(options))), token);
    assertEquals(HttpStatus.CREATED.code(), finished.statusCode(), finished.body());
    return (String) json(finished).get("credentialId");
  }

  /** Gives {@code user} exactly {@code granted}. */
  void grant(String user, RoleName... granted) {
    roles.setRoles(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(user)), Set.of(granted));
  }

  /** Confirms the session of {@code token} with {@code key} through the step-up endpoints. */
  void stepUp(String token, EmulatedBrowser key) {
    HttpResponse<String> options = post(WebAuthnRestHandler.PATH_STEP_UP_OPTIONS, "{}", token);
    HttpResponse<String> confirmed = post(WebAuthnRestHandler.PATH_STEP_UP,
        answer(ceremonyId(options), key.get(publicKey(options))), token);
    assertEquals(HttpStatus.OK.code(), confirmed.statusCode(), confirmed.body());
  }

  /** The key references of {@code user}, oldest first. */
  List<String> keyRefsOf(String user) {
    return credentials.listFor(TenantId.DEFAULT, SubjectId.of(user), RP_ID).stream()
        .map(record -> record.credentialId().reference()).toList();
  }

  private static PasswordHashingService fastHashing() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return PasswordHashingServices.defaults(DefaultPasswordHashPolicy.builder()
            .policyVersion(1)
            .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
            .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
            .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
            .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
            .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
            .build(),
        NoLimitKdfExecutionLimiter.INSTANCE, NoOpPepperService.INSTANCE,
        VerificationCostFloor.of(Duration.ofMillis(1)));
  }

  /** A new interim token for {@code user}, as the password login would issue it. */
  String interimFor(String user) {
    return interim.issue(SubjectId.of(user), null)
        .fold(issued -> new String(issued.token().asChars()), error -> {
          throw new AssertionError(error);
        });
  }

  static <T, E> T success(Result<T, E> result) {
    return result.fold(value -> value, error -> {
      throw new AssertionError("expected success, got " + error);
    });
  }

  /**
   * The application's sign-in hook: a new session with a stable id of its own, its
   * {@link SessionRecord}, and the access token made known to {@link Sessions}.
   */
  final class AppSessions implements WebAuthnRestHandler.SignInHook {

    final List<WebAuthnRestHandler.SignIn> opened = new CopyOnWriteArrayList<>();
    final List<SessionId> abandoned = new CopyOnWriteArrayList<>();

    @Override
    public Result<SessionId, String> opened(WebAuthnRestHandler.SignIn signIn) {
      SessionId id = SessionId.of("app-session-" + sessionCounter.incrementAndGet());
      Instant now = Instant.now();
      sessionStore.save(new SessionRecord(id, signIn.subject(), signIn.tenant(), now, now,
          JCustosVersion.INITIAL, SessionStatus.ACTIVE));
      sessions.bind(signIn.pair().accessToken(), signIn.subject().value(), id.value());
      opened.add(signIn);
      return Result.success(id);
    }

    @Override
    public void abandoned(WebAuthnRestHandler.SignIn signIn, SessionId session) {
      abandoned.add(session);
      sessions.forget(signIn.pair().accessToken());
      sessionStore.delete(session);
    }
  }

  /**
   * Bearer token = session. {@link #subjects} maps a token to its account and
   * {@link #sessionIds} to its session id (the token itself when none is mapped); a token
   * listed in {@link #withoutSessionId} resolves a subject but no session id.
   */
  static final class Sessions implements RestSubjectResolver {

    final Map<String, String> subjects = new ConcurrentHashMap<>();
    final Map<String, String> sessionIds = new ConcurrentHashMap<>();
    final Set<String> withoutSessionId = ConcurrentHashMap.newKeySet();
    /** Accounts that hold the permission of the security-key administration. */
    final Set<String> administrators = ConcurrentHashMap.newKeySet();
    private final BearerTokenExtractor bearer = new BearerTokenExtractor();

    void bind(String token, String user, String sessionId) {
      subjects.put(token, user);
      sessionIds.put(token, sessionId);
    }

    void forget(String token) {
      subjects.remove(token);
      sessionIds.remove(token);
    }

    Optional<SessionId> sessionIdOf(String token) {
      return Optional.ofNullable(subjects.containsKey(token) ? token : null)
          .filter(known -> !withoutSessionId.contains(known))
          .map(known -> SessionId.of(sessionIds.getOrDefault(known, known)));
    }

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return bearer.extract(request).map(subjects::get)
          .map(user -> new JCustosSubject(user, user, Set.of(), administrators.contains(user)
              ? Set.of(new PermissionName(SecurityKeyAdministration.PERMISSION))
              : Set.of()));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return bearer.extract(request).flatMap(this::sessionIdOf);
    }
  }
}
