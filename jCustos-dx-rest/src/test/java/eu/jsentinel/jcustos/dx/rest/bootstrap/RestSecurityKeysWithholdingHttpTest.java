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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.accountlifecycle.LoggingNotificationSender;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StoreBackedRoleAuthorizationService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService;
import eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestJCustosVersionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC014 (CWE-863, CWE-308, CWE-684): on REST, the role withholding of {@code .securityKeys(...)}
 * holds whatever source the {@link RestSubjectResolver} reads the roles from.
 *
 * <p>Real {@code RestSecurity.bootstrap()} in {@code STRICT} with an Eclipse-Store storage in a
 * temporary directory, a real {@link WebAuthnServices} bundle whose policy requires a Nitrokey
 * for {@code admin}, a real {@link RestAuthorizationFilter} in front of annotated handlers on a
 * JDK {@link HttpServer} on loopback, a real {@link RestAuthenticationAssurance} over an
 * in-memory assurance store and a {@link RecordingAuditSink}. The ceremony service is a JDK
 * dynamic proxy that refuses every call; no mocks. Until 00.86.00 a resolver that took
 * {@code admin} from a token claim reached the admin handler with a password session
 * ({@code 200}), while the bootstrap reported the withholding as wired.</p>
 */
@DisplayName("SC014 - RestAuthorizationFilter applies the security-key role withholding to the resolver's roles")
class RestSecurityKeysWithholdingHttpTest {

  private static final String RP_ID = "app.example";
  private static final RoleName ADMIN = new RoleName("admin");
  private static final RoleName USER = new RoleName("user");
  private static final String ADMIN_WRITE = "admin:write";
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
  private static final String USER_HEADER = "X-User";
  private static final String SESSION_HEADER = "X-Session";
  private static final String SESSION = "session-alice";

  @TempDir
  Path storageDirectory;

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private final AtomicInteger handled = new AtomicInteger();
  private final List<Boolean> requestInScope = new CopyOnWriteArrayList<>();
  private final HttpClient client = HttpClient.newHttpClient();
  private final Map<String, RestHandler> mounts = new LinkedHashMap<>();

  private EclipseStoreJCustosStorage storage;
  private HttpServer server;
  private String base;
  private RestAuthenticationAssurance lookup;

  @BeforeEach
  void start() throws IOException {
    resetGlobals();
    storage = EclipseStoreJCustosStorage.openAt(storageDirectory);
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
  }

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop(0);
    }
    if (lookup != null) {
      lookup.uninstall();
    }
    storage.close();
    resetGlobals();
  }

  private static void resetGlobals() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    AuthenticationAssuranceLookups.reset();
    WebAuthnServices.clearRegistration();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  // ---- the cases -----------------------------------------------------------------------

  @Test
  @DisplayName("roles from a claim, password session only: /admin is refused, the handler does not run")
  void claimRolesWithoutProofAreRefused() throws Exception {
    boot(true);
    recordProof(AuthenticationProof.password(Instant.now()));

    HttpResponse<String> admin = send("/admin");

    assertEquals(HttpStatus.FORBIDDEN.code(), admin.statusCode(), admin.body());
    assertEquals(0, handled.get(), "until 00.86.00 the admin handler ran");
    assertFalse(audit.all(AccessDenied.class).isEmpty());
    assertTrue(audit.all(AccessGranted.class).isEmpty());
    assertEquals(HttpStatus.OK.code(), send("/user").statusCode(),
        "a role without a requirement stays granted");
  }

  @Test
  @DisplayName("roles from a claim, password and key proof in the session, two Nitrokeys: /admin is granted")
  void claimRolesWithProofAreGranted() throws Exception {
    boot(true);
    recordProof(AuthenticationProof.password(Instant.now()));
    registerKeys();
    recordProof(AuthenticationProof.deviceBoundKey(Instant.now(), true));

    HttpResponse<String> admin = send("/admin");

    assertEquals(HttpStatus.OK.code(), admin.statusCode(), admin.body());
    assertEquals(1, handled.get());
  }

  @Test
  @DisplayName("roles through the registered service: the request is in scope inside resolveSubject, a proof releases admin")
  void serviceRolesSeeTheRequestInScope() throws Exception {
    JCustosRuntime runtime = boot(false);
    assertFalse(codes(runtime.warnings())
            .contains(SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE),
        "REST has a source of the session assurance of its own");
    recordProof(AuthenticationProof.password(Instant.now()));
    assertEquals(HttpStatus.FORBIDDEN.code(), send("/admin").statusCode());

    registerKeys();
    recordProof(AuthenticationProof.deviceBoundKey(Instant.now(), true));
    HttpResponse<String> admin = send("/admin");

    assertEquals(HttpStatus.OK.code(), admin.statusCode(), admin.body());
    assertTrue(requestInScope.stream().allMatch(Boolean::booleanValue),
        "until 00.86.00 currentRequest() was empty inside resolveSubject: " + requestInScope);
  }

  @Test
  @DisplayName("a permission the resolver sets goes with the withheld role; deny-by-default stays")
  void permissionGoesWithTheRole() throws Exception {
    boot(true);
    recordProof(AuthenticationProof.password(Instant.now()));

    assertEquals(HttpStatus.FORBIDDEN.code(), send("/write").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(), send("/open").statusCode());
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("without a registered RestAuthenticationAssurance the role stays withheld (fail closed)")
  void withoutLookupFailsClosed() throws Exception {
    boot(true);
    recordProof(AuthenticationProof.password(Instant.now()));
    registerKeys();
    recordProof(AuthenticationProof.deviceBoundKey(Instant.now(), true));
    assertEquals(HttpStatus.OK.code(), send("/admin").statusCode(), "control: the proof counts");
    lookup.uninstall();
    handled.set(0);

    assertEquals(HttpStatus.FORBIDDEN.code(), send("/admin").statusCode());
    assertEquals(0, handled.get());
  }

  // ---- fixture -------------------------------------------------------------------------

  /** Boots STRICT, assigns user and admin to alice and serves the handlers. */
  private JCustosRuntime boot(boolean claimRoles) throws IOException {
    RoleAssignmentStore roles = storage.roleAssignmentStore();
    RestSubjectResolver resolver = new Resolver(claimRoles);
    JCustosRuntime runtime = RestSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .audit(a -> a.securityAuditService(audit))
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new StoreBackedRoleAuthorizationService<String>(roles, SubjectId::of))
        .subjectResolver(resolver)
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .sessions(s -> s.policy(TimeoutSessionPolicy.secureDefault("/login"))
            .securityVersion(storage.securityVersionStore())
            .subjectIdResolver((String subject) -> SubjectId.of(subject)))
        .securityKeys(bundle(roles), k -> k.configurationKeys(
            new WebAuthnConfigurationKeys(name -> null, name -> null)))
        .install();
    assertInstanceOf(WithholdingAuthorizationService.class,
        JCustosServiceResolver.authorizationService());
    RoleAssignmentStore wired = WebAuthnServices.registered().orElseThrow().roleStore();
    RoleAssignmentKey alice = new RoleAssignmentKey(TenantId.DEFAULT, ALICE);
    wired.assignRole(alice, USER);
    wired.assignRole(alice, ADMIN);

    lookup = new RestAuthenticationAssurance(assurances, resolver, TenantId.DEFAULT);
    lookup.install();

    RestAuthorizationFilter filter = new RestAuthorizationFilter(resolver);
    mounts.put("/admin", (request, response) ->
        filter.authorizeAndHandle(request, response, this::handle, AdminOnly.class));
    mounts.put("/user", (request, response) ->
        filter.authorizeAndHandle(request, response, this::handle, UserOnly.class));
    mounts.put("/write", (request, response) ->
        filter.authorizeAndHandle(request, response, this::handle, WriteOnly.class));
    mounts.put("/open", (request, response) ->
        filter.authorizeAndHandle(request, response, this::handle, Unannotated.class));
    mounts.keySet().forEach(mount -> server.createContext(mount, this::serve));
    server.start();
    base = "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort();
    return runtime;
  }

  private void handle(RestRequest request, RestResponse response) {
    handled.incrementAndGet();
    response.status(HttpStatus.OK.code());
    response.body("ok");
  }

  private void recordProof(AuthenticationProof proof) {
    SessionId key = RestAuthenticationAssurance.sessionKey(SessionId.of(SESSION));
    assurances.recordProof(key, TenantId.DEFAULT, ALICE, proof, Instant.now()).getOrThrow();
  }

  private void registerKeys() {
    Instant now = Instant.now();
    UserHandle handle = storage.securityKeyAccountStateStore()
        .find(TenantId.DEFAULT, ALICE, RP_ID).orElseThrow().userHandle();
    storage.webAuthnCredentialStore().add(nitrokey(handle, 1, now)).getOrThrow();
    storage.webAuthnCredentialStore().add(nitrokey(handle, 2, now)).getOrThrow();
  }

  private WebAuthnServices bundle(RoleAssignmentStore roles) {
    return WebAuthnServices.builder(RP_ID, Set.of("https://app.example"))
        .attestationTrustAnchorCount(1)
        .evaluator(SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
            List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY))))))
        .ceremonies(refusingCeremonies())
        .credentials(storage.webAuthnCredentialStore())
        .accountStates(storage.securityKeyAccountStateStore())
        .roleStore(roles)
        .signInPaths(SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
            .signInGate(new CredentialStatusSignInGate(new InMemoryCredentialStore()))
            .build())
        .notificationSender(new LoggingNotificationSender())
        .build();
  }

  private static WebAuthnCredentialRecord nitrokey(UserHandle handle, int number, Instant at) {
    byte[] id = ("credential-alice-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    return new WebAuthnCredentialRecord(TenantId.DEFAULT, ALICE, RP_ID, new CredentialId(id),
        handle, publicKey, 0, Optional.of(NITROKEY), Set.of(KeyTransport.USB), "packed",
        AttestationTrust.TRUSTED_ANCHOR, Optional.of(true), true, false, false, "key " + number,
        KeyStatus.ACTIVE, at, Optional.empty(), 0L);
  }

  private static WebAuthnCeremonyService refusingCeremonies() {
    return (WebAuthnCeremonyService) Proxy.newProxyInstance(
        RestSecurityKeysWithholdingHttpTest.class.getClassLoader(),
        new Class<?>[] {WebAuthnCeremonyService.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "toString" -> "RefusingCeremonies";
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }

  private static List<String> codes(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().map(JCustosBootstrapWarning::code).toList();
  }

  private HttpResponse<String> send(String mount) throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(URI.create(base + mount))
        .GET()
        .header(USER_HEADER, "alice")
        .header(SESSION_HEADER, SESSION)
        .build();
    return client.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private void serve(HttpExchange exchange) throws IOException {
    try (exchange) {
      Map<String, String> headers = new LinkedHashMap<>();
      for (String name : List.of(USER_HEADER, SESSION_HEADER)) {
        Optional.ofNullable(exchange.getRequestHeaders().getFirst(name))
            .ifPresent(value -> headers.put(name, value));
      }
      Captured response = new Captured();
      mounts.get(exchange.getHttpContext().getPath()).handle(
          new Request(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), headers),
          response);
      response.writeTo(exchange);
    }
  }

  // ---- secured elements ----------------------------------------------------------------

  @RequiresRole("admin")
  private static final class AdminOnly {
  }

  @RequiresRole("user")
  private static final class UserOnly {
  }

  @RequiresPermission(ADMIN_WRITE)
  private static final class WriteOnly {
  }

  private static final class Unannotated {
  }

  /**
   * The application's resolver: alice from a header, the session id from another. With
   * {@code claimRoles} the roles come from "the token" ({@code admin}, {@code user} and the
   * permission {@code admin:write}); otherwise through the registered authorization service,
   * as the shipped template reads them.
   */
  private final class Resolver implements RestSubjectResolver {
    private final boolean claimRoles;

    private Resolver(boolean claimRoles) {
      this.claimRoles = claimRoles;
    }

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      String user = request.headers().get(USER_HEADER);
      if (user == null) {
        return Optional.empty();
      }
      requestInScope.add(RestAuthenticationAssurance.currentRequest().isPresent());
      if (claimRoles) {
        return Optional.of(new JCustosSubject(user, user, Set.of(ADMIN, USER),
            Set.of(new PermissionName(ADMIN_WRITE))));
      }
      AuthorizationService<String> service = JCustosServiceResolver.authorizationService();
      return Optional.of(new JCustosSubject(user, user,
          Set.copyOf(service.rolesFor(user).roleNames()),
          Set.copyOf(service.permissionsFor(user).permissionNames())));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return Optional.ofNullable(request.headers().get(SESSION_HEADER))
          .map(value -> SessionId.of(value));
    }

    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      return Optional.empty();
    }

    @Override
    public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
      return Optional.empty();
    }
  }

  private record Request(String method, String path, Map<String, String> headers)
      implements RestRequest {
    @Override
    public Map<String, String> queryParameters() {
      return Map.of();
    }
  }

  private static final class Captured implements RestResponse {
    private int status = HttpStatus.OK.code();
    private String body = "";
    private final Map<String, String> headers = new LinkedHashMap<>();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String value) {
      this.body = value == null ? "" : value;
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
      if (bytes.length > 0) {
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(bytes);
        }
      }
    }
  }
}
