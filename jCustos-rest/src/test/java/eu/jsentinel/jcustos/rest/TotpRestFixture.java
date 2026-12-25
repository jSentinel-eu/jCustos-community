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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpGenerator;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.service.OtherSecondFactors;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEligibility;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentRecord;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpProofMethods;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.util.json.BoundedJson;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The real wiring of the TOTP loopback tests (00.86.00, T5): the TOTP services of the core over
 * the in-memory credential, enrolment and assurance stores, AES-GCM with a fixed test key, the
 * security-key policy with an optional ({@link #EDITOR}), a second-factor ({@link #FINANCE}) and
 * a hardware role ({@link #OFFICE}), the sign-in path policies, the {@link TokenService}, the
 * interim tokens and a {@link TotpRestHandler} on a {@link TotpLoopbackServer}. The JDK HTTP
 * client plays the client, {@link App} the authenticator app with the real generator, and a
 * clock the test moves stands in for time. Bearer token = session: {@link Sessions} knows which
 * token belongs to which account and session; {@link AppSessions} is the application's sign-in
 * hook. No mocks.
 */
final class TotpRestFixture implements AutoCloseable {

  static final String ISSUER = "jCustos Test";
  static final RoleName EDITOR = new RoleName("EDITOR");
  static final RoleName FINANCE = new RoleName("FINANCE");
  static final RoleName OFFICE = new RoleName("OFFICE");
  static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");
  static final String ADMIN = "admin";

  final MovableClock clock = new MovableClock();
  final RecordingAuditSink audit = new RecordingAuditSink();
  final InMemoryTotpCredentialStore credentials = new InMemoryTotpCredentialStore();
  final InMemorySingleUseTokenStore<TotpEnrolmentRecord> enrolments =
      new InMemorySingleUseTokenStore<>();
  final AesGcmTotpSecretCipher cipher = cipher();
  final InMemoryAuthenticationAssuranceStore assurances;
  final InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(OFFICE, Set.of(NITROKEY)),
          RoleSecurityKeyRule.requiredSecondFactor(FINANCE),
          RoleSecurityKeyRule.optional(EDITOR))));
  final TotpEligibility eligibility = TotpEligibility.byRoles(evaluator,
      (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
      () -> NoopRoleHierarchy.INSTANCE);
  final StoreBackedStepUpService stepUp;
  final SignInPathPolicies paths;
  final TotpEnrolmentService enrolment;
  final TotpVerificationService verification;
  final TotpAdministration administration;
  final InMemoryRefreshTokenStore refreshTokens = new InMemoryRefreshTokenStore();
  final TokenService tokens;
  /** The security versions the administration's revoking listener raises (SC009). */
  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  final RestSecondFactorTokens interim;
  final Sessions sessions = new Sessions();
  final InMemorySessionStore sessionStore = new InMemorySessionStore();
  final AppSessions appSessions = new AppSessions();
  /** The account name the application gives the app; a test may replace it. */
  volatile Function<String, String> accountName = user -> user + "@example.org";
  final TotpRestHandler handler;
  final HttpClient client = HttpClient.newHttpClient();
  private final AtomicInteger sessionCounter = new AtomicInteger();
  private final TotpLoopbackServer server;

  TotpRestFixture() throws IOException {
    this(UnaryOperator.identity());
  }

  /** A fixture whose handler is configured further by {@code configure}. */
  TotpRestFixture(UnaryOperator<TotpRestHandler.Builder> configure) throws IOException {
    this((fixture, builder) -> configure.apply(builder));
  }

  /** A fixture whose handler is configured by {@code configure}, with the fixture at hand. */
  TotpRestFixture(BiFunction<TotpRestFixture, TotpRestHandler.Builder, TotpRestHandler.Builder>
                      configure) throws IOException {
    this(new InMemoryAuthenticationAssuranceStore(), configure);
  }

  /** A fixture over the given assurance store (RF02: a bounded one), configured by {@code configure}. */
  TotpRestFixture(InMemoryAuthenticationAssuranceStore assurances,
                  BiFunction<TotpRestFixture, TotpRestHandler.Builder, TotpRestHandler.Builder>
                      configure) throws IOException {
    this.assurances = assurances;
    JCustosServiceResolver.resetAll();
    RestOriginGuard.reset();
    RestSessionRevocation.reset();
    RestSessionRevocation.useSessionStore(sessionStore);
    JCustosServiceResolver.setJCustosAuditService(audit);
    stepUp = new StoreBackedStepUpService(assurances,
        TotpProofMethods.including(AvailableProofMethods.accepted(), credentials, eligibility),
        AssuranceVocabulary.standard(), audit, clock);
    paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy(
            LoginAttemptConfiguration.defaults(), clock, audit))
        .clock(clock)
        .auditService(audit)
        .build();
    enrolment = new TotpEnrolmentService(credentials, enrolments, cipher, eligibility, stepUp,
        paths, ISSUER)
        .withClock(clock).withAudit(audit).withOtherSecondFactors(OtherSecondFactors.none());
    verification = new TotpVerificationService(credentials, cipher, eligibility, stepUp, paths)
        .withClock(clock).withAudit(audit);
    // SC016: the token service and the interim tokens share one time source, as the REST guide
    // requires - the pair of a two-step sign-in is issued for the instant of the password step
    tokens = new TokenService(refreshTokens, new Sha256TokenHasher(), audit, TenantId.DEFAULT,
        clock, () -> UUID.randomUUID() + "-" + UUID.randomUUID(), Duration.ofMinutes(15),
        Duration.ofDays(30));
    // SC009: the administration as the REST guide wires it - without a listener every reset is
    // refused
    administration = new TotpAdministration(credentials, enrolments, stepUp)
        .withClock(clock).withAudit(audit)
        .withChangeListener(RevokingCredentialChangeListener.builder().versionStore(versions)
            .refreshTokens(tokens).failClosed().build());
    interim = RestSecondFactorTokens.builder().audit(audit).clock(clock).build();
    for (String user : List.of("alice", "bob", "carol", ADMIN)) {
      roles.setRoles(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(user)), Set.of(EDITOR));
    }
    grant("bob", FINANCE);
    grant("carol", OFFICE);
    sessions.administrators.add(ADMIN);
    TotpRestHandler.Builder builder = TotpRestHandler.builder()
        .subjectResolver(sessions)
        .enrolment(enrolment, subject -> accountName.apply(subject.subjectId()))
        .verification(verification)
        .signIn(tokens)
        .onSignIn(appSessions)
        .secondFactor(interim)
        .assurance(assurances)
        .stepUpService(stepUp)
        .administration(administration, new RestAuthorizationFilter(sessions));
    handler = configure.apply(this, builder).build();
    server = new TotpLoopbackServer(handler);
  }

  @Override
  public void close() {
    server.close();
    RestOriginGuard.reset();
    RestSessionRevocation.reset();
    JCustosServiceResolver.resetAll();
  }

  private static AesGcmTotpSecretCipher cipher() {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    Arrays.fill(key, (byte) 0x2a);
    return AesGcmTotpSecretCipher.builder().activeKey("totp-test", key).build();
  }

  // ---------------------------------------------------------------------------------------
  // HTTP

  /** The origin of the loopback server, as a browser on its pages sends it. */
  String ownOrigin() {
    String uri = server.uri("/").toString();
    return uri.substring(0, uri.length() - 1);
  }

  /** {@code POST} of a JSON body below the mount path. */
  HttpResponse<String> post(String endpoint, String body, String bearer) {
    return request("POST", TotpRestHandler.DEFAULT_MOUNT_PATH + endpoint, body, bearer);
  }

  /** A request with {@code method} to {@code path}, from the own origin. */
  HttpResponse<String> request(String method, String path, String body, String bearer) {
    Map<String, String> headers = new HashMap<>();
    headers.put("Origin", ownOrigin());
    if (body != null) {
      headers.put("Content-Type", MediaType.APPLICATION_JSON.mime());
    }
    if (bearer != null) {
      headers.put("Authorization", "Bearer " + bearer);
    }
    return send(method, path, body, headers);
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

  /** Asserts status and error code of a refusal, and {@code Cache-Control: no-store}. */
  static void assertProblem(HttpResponse<String> response, HttpStatus status, String code) {
    assertEquals(status.code(), response.statusCode(), response.body());
    assertEquals(code, json(response).get(TotpRestHandler.FIELD_ERROR_CODE), response.body());
    assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(null));
  }

  static String challenge(HttpResponse<String> response) {
    return response.headers().firstValue("WWW-Authenticate").orElse(null);
  }

  // ---------------------------------------------------------------------------------------
  // accounts, sessions, codes

  void grant(String user, RoleName... granted) {
    roles.setRoles(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(user)), Set.of(granted));
  }

  /**
   * A signed-in session of {@code user}: a new bearer token, a session record, and a password
   * proof recorded {@code proofAgeSeconds} ago in the session's assurance.
   */
  String session(String user, long proofAgeSeconds) {
    String token = "session-" + user + "-" + sessionCounter.incrementAndGet();
    sessions.subjects.put(token, user);
    Instant now = clock.instant();
    sessionStore.save(new SessionRecord(SessionId.of(token), SubjectId.of(user), TenantId.DEFAULT,
        now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    assurances.recordProof(sessionKey(token), TenantId.DEFAULT, SubjectId.of(user),
        AuthenticationProof.password(now.minusSeconds(proofAgeSeconds)), now);
    return token;
  }

  /** A freshly signed-in session (password proof now). */
  String session(String user) {
    return session(user, 0);
  }

  /** Records a fresh TOTP proof in the session of {@code token}, as a step-up would. */
  void freshTotpProof(String token, String user) {
    assurances.recordProof(sessionKey(token), TenantId.DEFAULT, SubjectId.of(user),
        AuthenticationProof.totp(clock.instant()), clock.instant());
  }

  static SessionId sessionKey(String token) {
    return RestAuthenticationAssurance.sessionKey(SessionId.of(token));
  }

  Optional<AuthenticationAssurance> assuranceOf(SessionId session) {
    return assurances.find(RestAuthenticationAssurance.sessionKey(session));
  }

  /** Sets up TOTP for {@code user} through the endpoints; the app that holds the secret. */
  App enrol(String user) {
    String token = session(user);
    HttpResponse<String> started = post(TotpRestHandler.PATH_ENROLMENT, "{}", token);
    assertEquals(HttpStatus.OK.code(), started.statusCode(), started.body());
    App app = new App((String) json(started).get(TotpRestHandler.FIELD_MANUAL_KEY));
    HttpResponse<String> confirmed = post(TotpRestHandler.PATH_ENROLMENT_CONFIRM,
        confirmBody((String) json(started).get(TotpRestHandler.FIELD_ENROLMENT_TOKEN),
            app.code()), token);
    assertEquals(HttpStatus.CREATED.code(), confirmed.statusCode(), confirmed.body());
    // the confirming code is used: the next code comes with the next step
    nextStep();
    return app;
  }

  static String confirmBody(String enrolmentToken, String code) {
    return "{\"enrolmentToken\":\"" + enrolmentToken + "\",\"code\":\"" + code + "\"}";
  }

  static String verifyBody(String interimToken, String code) {
    return "{\"interimToken\":\"" + interimToken + "\",\"code\":\"" + code + "\"}";
  }

  static String codeBody(String code) {
    return "{\"code\":\"" + code + "\"}";
  }

  /** A new interim token for {@code user}, as the password login would issue it. */
  String interimFor(String user) {
    return interim.issue(SubjectId.of(user), null)
        .fold(issued -> new String(issued.token().asChars()), error -> {
          throw new AssertionError(error);
        });
  }

  void nextStep() {
    clock.advance(TotpParameters.DEFAULT_PERIOD);
  }

  /** A six-digit code that the app does not show now. */
  static String wrongCode(App app) {
    String right = app.code();
    return right.equals("000000") ? "111111" : "000000";
  }

  /** The authenticator app: holds the secret it read from the manual key. */
  final class App {
    private final byte[] secret;
    private final TotpGenerator generator = new TotpGenerator(TotpParameters.DEFAULT);

    App(String manualKey) {
      this.secret = base32Decode(manualKey);
    }

    String code() {
      return generator.codeAt(secret, clock.instant());
    }
  }

  /** RFC 4648 Base32 without padding, upper case - what an app reads from the manual key. */
  static byte[] base32Decode(String text) {
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    byte[] out = new byte[text.length() * 5 / 8];
    int buffer = 0;
    int bits = 0;
    int next = 0;
    for (char c : text.toCharArray()) {
      int value = alphabet.indexOf(c);
      if (value < 0) {
        throw new IllegalArgumentException("not Base32: " + c);
      }
      buffer = (buffer << 5) | value;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out[next++] = (byte) (buffer >>> bits);
      }
    }
    return out;
  }

  /** A clock the test moves; it starts five seconds into a TOTP step, so codes are stable. */
  static final class MovableClock extends Clock {
    private volatile Instant now;

    MovableClock() {
      long period = TotpParameters.DEFAULT_PERIOD.toSeconds();
      long seconds = Instant.now().getEpochSecond();
      this.now = Instant.ofEpochSecond(seconds - seconds % period + 5);
    }

    void advance(Duration step) {
      now = now.plus(step);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  /**
   * The application's sign-in hook: a new session with a stable id of its own, its
   * {@link SessionRecord}, and the access token made known to {@link Sessions}.
   */
  final class AppSessions implements TotpRestHandler.SignInHook {

    final List<TotpRestHandler.SignIn> opened = new CopyOnWriteArrayList<>();
    final List<SessionId> abandoned = new CopyOnWriteArrayList<>();
    volatile Result<SessionId, String> refusal;

    @Override
    public Result<SessionId, String> opened(TotpRestHandler.SignIn signIn) {
      opened.add(signIn);
      if (refusal != null) {
        return refusal;
      }
      SessionId id = SessionId.of("app-session-" + sessionCounter.incrementAndGet());
      Instant now = clock.instant();
      sessionStore.save(new SessionRecord(id, signIn.subject(), signIn.tenant(), now, now,
          JCustosVersion.INITIAL, SessionStatus.ACTIVE));
      sessions.bind(signIn.pair().accessToken(), signIn.subject().value(), id.value());
      return Result.success(id);
    }

    @Override
    public void abandoned(TotpRestHandler.SignIn signIn, SessionId session) {
      abandoned.add(session);
      sessions.forget(signIn.pair().accessToken());
      sessionStore.delete(session);
    }
  }

  /**
   * Bearer token = session. {@link #subjects} maps a token to its account and
   * {@link #sessionIds} to its session id (the token itself when none is mapped); a token listed
   * in {@link #withoutSessionId} resolves a subject but no session id.
   */
  static final class Sessions implements RestSubjectResolver {

    final Map<String, String> subjects = new ConcurrentHashMap<>();
    final Map<String, String> sessionIds = new ConcurrentHashMap<>();
    final Set<String> withoutSessionId = ConcurrentHashMap.newKeySet();
    /** Accounts that hold the permission of the TOTP administration. */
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
              ? Set.of(new PermissionName(TotpAdministration.PERMISSION))
              : Set.of()));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return bearer.extract(request).flatMap(this::sessionIdOf);
    }
  }
}
