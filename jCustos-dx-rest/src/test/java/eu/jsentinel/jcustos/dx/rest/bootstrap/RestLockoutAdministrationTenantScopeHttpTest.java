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
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.UnlockError;
import eu.jsentinel.jcustos.bruteforce.UnlockOutcome;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestLockoutAdministrationHandler;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.rest.RestTenantResolver;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC013 (CWE-639, CWE-668), end to end: a SaaS installation with the tenants {@code acme} and
 * {@code beta}, one {@link StoreBackedLoginAttemptPolicy} per tenant over a shared real
 * {@link InMemoryLoginAttemptStore}, and per policy one {@link RestLockoutAdministrationHandler}
 * behind the {@link RestAuthorizationFilter}, mounted on a real JDK {@link HttpServer} on loopback
 * at {@code /t/acme/admin/lockouts} and {@code /t/beta/admin/lockouts}. Every administrator
 * holds {@code admin:lockouts}; the {@link RestTenantResolver} is fed from a real
 * {@link SubjectIdResolver} that binds {@code operator-acme} to {@code acme} and
 * {@code operator-beta} to {@code beta}. Until 00.86.00 the administrator of {@code acme} listed
 * and lifted the lockout of {@code bob@beta} through the mount of {@code beta}.
 */
@DisplayName("SC013 - a tenant administrator sees and lifts the lockouts of the own tenant only")
class RestLockoutAdministrationTenantScopeHttpTest {

  private static final String USER_HEADER = "X-Test-User";
  private static final String ACME_MOUNT = "/t/acme/admin/lockouts";
  private static final String BETA_MOUNT = "/t/beta/admin/lockouts";
  private static final String GLOBAL_MOUNT = "/global/admin/lockouts";
  private static final String SHARED_MOUNT = "/shared/admin/lockouts";
  private static final String SINGLE_MOUNT = "/single/admin/lockouts";
  private static final TenantId ACME = TenantId.ofExternal("acme");
  private static final TenantId BETA = TenantId.ofExternal("beta");

  private final RecordingAuditSink recording = new RecordingAuditSink();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RestSubjectResolver subjects = RestLockoutAdministrationTenantScopeHttpTest::resolve;
  private final SubjectIdResolver<String> subjectIds = new SubjectIdResolver<>() {
    @Override
    public SubjectId resolve(String subject) {
      return SubjectId.of(subject);
    }

    @Override
    public TenantId tenantFor(String subject) {
      return switch (subject) {
        case "operator-acme" -> ACME;
        case "operator-beta" -> BETA;
        case "operator-broken" -> throw new IllegalStateException("directory unavailable");
        default -> TenantId.DEFAULT;
      };
    }
  };
  private final RestTenantResolver tenants =
      RestTenantResolver.of(request -> request.headers().get(USER_HEADER), subjectIds);
  private final InMemoryLoginAttemptStore sharedStore = new InMemoryLoginAttemptStore();
  private final Map<String, RestHandler> mounts = new LinkedHashMap<>();
  private StoreBackedLoginAttemptPolicy acmePolicy;
  private StoreBackedLoginAttemptPolicy betaPolicy;
  private StoreBackedLoginAttemptPolicy globalPolicy;
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
    RestSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(subjects)
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .audit(a -> a.securityAuditService(recording))
        .install();
    JCustosAuditService audit = JCustosServiceResolver.securityAuditService();
    acmePolicy = policy(sharedStore, ACME, audit);
    betaPolicy = policy(sharedStore, BETA, audit);
    globalPolicy = policy(new InMemoryLoginAttemptStore(), TenantId.DEFAULT, audit);
    RestAuthorizationFilter filter = new RestAuthorizationFilter(subjects);
    mounts.put(ACME_MOUNT,
        new RestLockoutAdministrationHandler(acmePolicy, subjects, tenants).guardedBy(filter));
    mounts.put(BETA_MOUNT,
        new RestLockoutAdministrationHandler(betaPolicy, subjects, tenants).guardedBy(filter));
    mounts.put(GLOBAL_MOUNT,
        RestLockoutAdministrationHandler.allTenants(globalPolicy, subjects).guardedBy(filter));

    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    for (String mount : List.of(ACME_MOUNT, BETA_MOUNT, GLOBAL_MOUNT, SHARED_MOUNT, SINGLE_MOUNT)) {
      server.createContext(mount, this::serve);
    }
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the acme administrator gets nothing of beta through beta's mount; nothing is lifted")
  void foreignAdministratorIsRefused() throws Exception {
    lock(betaPolicy, "bob");
    recording.clear();

    // a GET without tenant lists the caller's tenant - for beta's policy that is nothing
    HttpResponse<String> listing = send("GET", BETA_MOUNT, "", "operator-acme");
    assertEquals(HttpStatus.OK.code(), listing.statusCode(), listing.body());
    assertEquals("[]", listing.body(), "until 00.86.00 the lockout of bob@beta was listed");

    HttpResponse<String> named = send("GET", BETA_MOUNT, "?tenant=beta", "operator-acme");
    assertEquals(HttpStatus.FORBIDDEN.code(), named.statusCode(), named.body());
    assertTrue(named.body().contains("\"code\":\"" + RestLockoutAdministrationHandler.CODE_TENANT_MISMATCH
        + "\""), named.body());

    HttpResponse<String> unlock = send("POST", BETA_MOUNT, "?user=bob&tenant=beta", "operator-acme");
    assertEquals(HttpStatus.FORBIDDEN.code(), unlock.statusCode(), unlock.body());
    assertTrue(unlock.body().contains(RestLockoutAdministrationHandler.CODE_TENANT_MISMATCH),
        unlock.body());

    HttpResponse<String> implicit = send("POST", BETA_MOUNT, "?user=bob", "operator-acme");
    assertEquals(HttpStatus.NOT_FOUND.code(), implicit.statusCode(),
        "acts in acme, which beta's policy does not serve: " + implicit.body());

    assertTrue(recording.all(RoleRevoked.class).isEmpty(), "nothing was lifted");
    List<AccessDenied> denied = recording.all(AccessDenied.class);
    assertEquals(2, denied.size(), String.valueOf(denied));
    assertTrue(denied.stream().allMatch(event ->
        RestLockoutAdministrationHandler.REASON_TENANT_MISMATCH.equals(event.reason())
            && "operator-acme".equals(event.subjectId())), String.valueOf(denied));
    assertFalse(betaPolicy.lockoutOf(BETA, "bob").isEmpty(), "bob@beta stays locked");
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, peek(betaPolicy, "bob"));
  }

  @Test
  @DisplayName("the beta administrator lists and lifts the lockout of bob@beta")
  void ownAdministratorLiftsTheLockout() throws Exception {
    lock(betaPolicy, "bob");
    lock(acmePolicy, "alice");

    HttpResponse<String> listing = send("GET", BETA_MOUNT, "", "operator-beta");
    assertEquals(HttpStatus.OK.code(), listing.statusCode());
    assertTrue(listing.body().contains("\"tenant\":\"beta\",\"userName\":\"bob\""), listing.body());
    assertFalse(listing.body().contains("alice"), listing.body());

    HttpResponse<String> unlock = send("POST", BETA_MOUNT, "?user=bob", "operator-beta");
    assertEquals(HttpStatus.OK.code(), unlock.statusCode(), unlock.body());
    assertTrue(unlock.body().startsWith("{\"tenant\":\"beta\",\"userName\":\"bob\""), unlock.body());
    assertEquals("operator-beta", recording.single(RoleRevoked.class).revokedBy());
    assertEquals(LoginAttemptDecision.allowed(), peek(betaPolicy, "bob"));
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, peek(acmePolicy, "alice"),
        "the lockout of the other tenant stays");
  }

  @Test
  @DisplayName("a caller whose tenant is the default, or cannot be established, reaches nothing of beta")
  void unresolvableTenantFailsClosed() throws Exception {
    lock(betaPolicy, "bob");
    recording.clear();

    HttpResponse<String> broken = send("GET", BETA_MOUNT, "", "operator-broken");
    assertEquals(HttpStatus.FORBIDDEN.code(), broken.statusCode(), broken.body());
    assertTrue(broken.body().contains(RestLockoutAdministrationHandler.CODE_TENANT_UNRESOLVED),
        broken.body());
    assertEquals(RestLockoutAdministrationHandler.REASON_TENANT_UNRESOLVED,
        recording.single(AccessDenied.class).reason());

    recording.clear();
    // SB69: the default tenant of an unmapped administrator counts as unknown (acceptance 4)
    for (String[] call : new String[][] {
        {"GET", ""}, {"GET", "?tenant=default"}, {"POST", "?user=bob&tenant=beta"},
        {"POST", "?user=bob"}}) {
      HttpResponse<String> refused = send(call[0], BETA_MOUNT, call[1], "operator-default");
      assertEquals(HttpStatus.FORBIDDEN.code(), refused.statusCode(),
          call[0] + call[1] + " " + refused.body());
      assertTrue(refused.body().contains(RestLockoutAdministrationHandler.CODE_TENANT_UNRESOLVED),
          refused.body());
    }
    assertEquals(4, recording.all(AccessDenied.class).size());
    assertTrue(recording.all(AccessDenied.class).stream().allMatch(denied ->
        RestLockoutAdministrationHandler.REASON_TENANT_UNRESOLVED.equals(denied.reason())
            && "operator-default".equals(denied.subjectId())));
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, peek(betaPolicy, "bob"));
    assertTrue(recording.all(RoleRevoked.class).isEmpty());
  }

  @Test
  @DisplayName("an operator console built for every tenant lists and lifts in both tenants")
  void allTenantsKeepsTheOperatorCase() throws Exception {
    lockIn(globalPolicy, ACME, "alice");
    lockIn(globalPolicy, BETA, "bob");

    String listing = send("GET", GLOBAL_MOUNT, "", "operator-global").body();
    assertTrue(listing.contains("\"tenant\":\"acme\",\"userName\":\"alice\""), listing);
    assertTrue(listing.contains("\"tenant\":\"beta\",\"userName\":\"bob\""), listing);
    assertEquals(HttpStatus.OK.code(),
        send("POST", GLOBAL_MOUNT, "?user=bob&tenant=beta", "operator-global").statusCode());
    assertEquals(HttpStatus.OK.code(),
        send("POST", GLOBAL_MOUNT, "?user=alice&tenant=acme", "operator-global").statusCode());
    assertTrue(globalPolicy.lockoutOf(BETA, "bob").isEmpty());
    assertTrue(globalPolicy.lockoutOf(ACME, "alice").isEmpty());
    assertEquals(2, recording.all(RoleRevoked.class).size());
  }

  @Test
  @DisplayName("an administration with one counter for all tenants serves the single-tenant scope only")
  void sharedCountersServeTheSingleTenantScopeOnly() throws Exception {
    InMemoryLoginAttemptPolicy inMemory = new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.defaults(), Clock.systemUTC(),
        JCustosServiceResolver.securityAuditService());
    LoginAttemptAdministration shared = new TenantBlindAdministration(inMemory);
    mounts.put(SHARED_MOUNT, new RestLockoutAdministrationHandler(shared, subjects, tenants)
        .guardedBy(new RestAuthorizationFilter(subjects)));
    lock(inMemory, "carol");

    assertEquals(HttpStatus.FORBIDDEN.code(),
        send("GET", SHARED_MOUNT, "", "operator-acme").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(),
        send("POST", SHARED_MOUNT, "?user=carol", "operator-acme").statusCode());
    // an unmapped administrator would lift the shared counters of every tenant: refused
    assertEquals(HttpStatus.FORBIDDEN.code(),
        send("GET", SHARED_MOUNT, "", "operator-default").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(),
        send("POST", SHARED_MOUNT, "?user=carol", "operator-default").statusCode());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, peek(inMemory, "carol"));

    // the explicit single-tenant scope of the two-argument constructor accepts the default tenant
    mounts.put(SINGLE_MOUNT, new RestLockoutAdministrationHandler(shared, subjects)
        .guardedBy(new RestAuthorizationFilter(subjects)));
    assertTrue(send("GET", SINGLE_MOUNT, "", "operator-default").body().contains("carol"));
    assertEquals(HttpStatus.OK.code(),
        send("POST", SINGLE_MOUNT, "?user=carol", "operator-default").statusCode());
    assertEquals(LoginAttemptDecision.allowed(), peek(inMemory, "carol"));
  }

  @Test
  @DisplayName("the shipped policies separate tenants; the constructors refuse null")
  void contract() {
    assertTrue(acmePolicy.separatesTenants());
    assertFalse(new TenantBlindAdministration(acmePolicy).separatesTenants());
    assertTrue(RestLockoutAdministrationHandler.allTenants(acmePolicy, subjects).isAllTenants());
    assertFalse(new RestLockoutAdministrationHandler(acmePolicy, subjects).isAllTenants());
    assertThrows(NullPointerException.class,
        () -> new RestLockoutAdministrationHandler(acmePolicy, subjects, null));
  }

  // ── the application side ──

  private static StoreBackedLoginAttemptPolicy policy(InMemoryLoginAttemptStore store,
                                                      TenantId tenant, JCustosAuditService audit) {
    return new StoreBackedLoginAttemptPolicy(store, LoginAttemptLimits.defaults(), tenant,
        Clock.systemUTC(), SubjectKeyCanonicalizer.defaults(), audit);
  }

  private static void lock(LoginAttemptPolicy policy, String user) {
    lockIn(policy, TenantId.DEFAULT, user);
  }

  private static void lockIn(LoginAttemptPolicy policy, TenantId tenant, String user) {
    for (int i = 1; i <= LoginAttemptLimits.defaults().perAccount().failureThreshold(); i++) {
      LoginAttemptContext guess = LoginAttemptContext.now(tenant, user, "198.51.100." + i, null);
      policy.beforeAttempt(guess);
      policy.recordFailure(guess);
    }
  }

  private static LoginAttemptDecision peek(LoginAttemptPolicy policy, String user) {
    return policy.peek(new LoginAttemptContext(user, "192.0.2.10", null, Instant.now()));
  }

  private HttpResponse<String> send(String method, String mount, String query, String user)
      throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(URI.create(base + mount + query))
        .method(method, HttpRequest.BodyPublishers.noBody())
        .header(USER_HEADER, user)
        .build();
    return client.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private void serve(HttpExchange exchange) throws IOException {
    try (exchange) {
      Map<String, String> headers = new LinkedHashMap<>();
      Optional.ofNullable(exchange.getRequestHeaders().getFirst(USER_HEADER))
          .ifPresent(user -> headers.put(USER_HEADER, user));
      RestRequest request = new Request(exchange.getRequestMethod(),
          exchange.getRequestURI().getPath(), headers, query(exchange));
      Captured response = new Captured();
      mounts.get(exchange.getHttpContext().getPath()).handle(request, response);
      response.writeTo(exchange);
    }
  }

  private static Map<String, List<String>> query(HttpExchange exchange) {
    Map<String, List<String>> values = new LinkedHashMap<>();
    String raw = exchange.getRequestURI().getRawQuery();
    if (raw == null || raw.isEmpty()) {
      return values;
    }
    for (String pair : raw.split("&")) {
      int eq = pair.indexOf('=');
      String name = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
      String value = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      values.computeIfAbsent(name, ignored -> new ArrayList<>()).add(value);
    }
    return values;
  }

  private static Optional<JCustosSubject> resolve(RestRequest request) {
    String user = request.headers().get(USER_HEADER);
    return user == null || !user.startsWith("operator-")
        ? Optional.empty()
        : Optional.of(new JCustosSubject(user, user, Set.of(),
            Set.of(new PermissionName(LoginAttemptAdministration.PERMISSION))));
  }

  /**
   * An administration as an application wrote it before 00.87.00: it delegates to a real
   * policy and keeps the default {@link LoginAttemptAdministration#separatesTenants()}.
   */
  private record TenantBlindAdministration(LoginAttemptAdministration delegate)
      implements LoginAttemptAdministration {
    @Override
    public Optional<LockoutInfo> lockoutOf(TenantId tenant, String userName) {
      return delegate.lockoutOf(tenant, userName);
    }

    @Override
    public List<LockoutInfo> lockouts(int limit) {
      return delegate.lockouts(limit);
    }

    @Override
    public Result<UnlockOutcome, UnlockError> unlock(TenantId tenant, String userName,
                                                     String actor) {
      return delegate.unlock(tenant, userName, actor);
    }

    @Override
    public Result<UnlockOutcome, UnlockError> unlockAddress(TenantId tenant, String address,
                                                            String actor) {
      return delegate.unlockAddress(tenant, address, actor);
    }
  }

  private record Request(String method, String path, Map<String, String> headers,
                         Map<String, List<String>> values) implements RestRequest {
    @Override
    public Map<String, String> queryParameters() {
      Map<String, String> single = new LinkedHashMap<>();
      values.forEach((name, list) -> single.put(name, list.getFirst()));
      return single;
    }

    @Override
    public Map<String, List<String>> queryParameterValues() {
      return values;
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
