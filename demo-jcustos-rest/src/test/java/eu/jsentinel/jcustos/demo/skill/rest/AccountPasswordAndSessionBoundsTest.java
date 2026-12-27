package eu.jsentinel.jcustos.demo.skill.rest;

import com.sun.net.httpserver.HttpExchange;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.INTERNAL_SERVER_ERROR;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNPROCESSABLE_CONTENT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL091, SL099, SL105 and SL110 on the base reference: the in-memory server on the real JDK
 * {@code HttpServer} on loopback and the real {@link TokenStore} with the real session store.
 *
 * <ul>
 *   <li>SL091 (CWE-521): {@code POST /api/users} and {@code PUT /api/users/{id}/password}
 *       refuse an empty password and one below {@link BootstrapBuilder#MIN_PASSWORD_LENGTH}.</li>
 *   <li>SL105 (CWE-613): the route table decides a restriction before {@code @PublicRoute};
 *       SL099: the route table is the deny-by-default discovery, and a registered
 *       {@code LogoutService} that throws still leaves the logged-out token revoked.</li>
 *   <li>SL110 (CWE-770, CWE-459): the token store drops what is expired, caps the sessions of
 *       an account and of the store, lists only live sessions and ends the session records.</li>
 * </ul>
 *
 * <p>No mocks; time moves through a real {@link Clock} handed to {@link TokenStore#useClock}.
 */
@DisplayName("SL091, SL099, SL105, SL110 - account passwords, logout, route access and token-store bounds")
class AccountPasswordAndSessionBoundsTest {

  private static final String TWELVE = "Kq7-mzt-Rwp4";
  private static final String ELEVEN = "Kq7-mzt-Rwp";
  /** Rounds of the concurrent logout-and-login race of SL110. */
  private static final int RACE_ROUNDS = 20_000;

  private static RestServer server;
  private static DemoHttp http;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(directory);
    server = RestServer.start(0);
    directory.seedInsecureDemoAccounts();
    http = new DemoHttp(server.port());
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
  }

  @AfterEach
  void systemClock() {
    TokenStore.INSTANCE.useClock(Clock.systemUTC());
  }

  // ── SL091 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL091: an empty or short password is refused on create and on change")
  void accountPasswordsHoldTheLengthRule() throws Exception {
    String admin = http.login("admin", "admin");
    for (String weak : List.of("", ELEVEN)) {
      DemoHttp.Response refused = http.post("/api/users", "{\"username\":\"weak-" + weak.length()
          + "\",\"password\":\"" + weak + "\",\"role\":\"USER\"}", admin);
      assertEquals(UNPROCESSABLE_CONTENT.code(), refused.status(), refused.body());
      String name = "weak-" + weak.length();
      assertTrue(UserDirectoryProvider.directory().all().noneMatch(u -> u.name().equals(name)),
          "no account must be created with a refused password");
    }
    long lea = http.createUser(admin, "lea-twelve", TWELVE, "USER");
    assertEquals(OK.code(), http.get("/api/whoami", http.login("lea-twelve", TWELVE)).status());

    for (String weak : List.of("", ELEVEN)) {
      DemoHttp.Response refused = http.send("PUT", "/api/users/" + lea + "/password", admin,
          "{\"password\":\"" + weak + "\"}");
      assertEquals(UNPROCESSABLE_CONTENT.code(), refused.status(), refused.body());
    }
    http.login("lea-twelve", TWELVE);
    assertEquals(OK.code(), http.send("PUT", "/api/users/" + lea + "/password", admin,
        "{\"password\":\"" + TWELVE + "-b\"}").status());
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH,
        BootstrapBuilder.accountPasswordPolicy().minLength().orElseThrow());
  }

  @Test
  @DisplayName("SL091: the length counts code points, not chars")
  void lengthCountsCodePoints() throws Exception {
    String admin = http.login("admin", "admin");
    // eleven code points, twenty-two chars
    String elevenEmoji = "🔒".repeat(11);
    DemoHttp.Response refused = http.post("/api/users",
        "{\"username\":\"emoji-eleven\",\"password\":\"" + elevenEmoji + "\",\"role\":\"USER\"}",
        admin);
    assertEquals(UNPROCESSABLE_CONTENT.code(), refused.status(), refused.body());
    DemoHttp.Response created = http.post("/api/users", "{\"username\":\"emoji-twelve\","
        + "\"password\":\"" + "🔒".repeat(12) + "\",\"role\":\"USER\"}", admin);
    assertEquals(CREATED.code(), created.status(), created.body());
  }

  // ── SL105, SL099 ───────────────────────────────────────────────

  @Test
  @DisplayName("SL105: a restriction wins over @PublicRoute on the handler class")
  void restrictionWinsOverAPublicClass() {
    List<Router.Route> routes = new Router.Builder()
        .add("GET", "/api/restricted", PublicClassProbe.class, "restricted")
        .add("GET", "/api/open", PublicClassProbe.class, "open")
        .add("GET", "/api/forgotten", UnmarkedProbe.class, "forgotten")
        .build();
    assertEquals(Router.Access.RESTRICTED, routes.get(0).access());
    assertEquals(Router.Access.PUBLIC, routes.get(1).access());
    assertEquals(Router.Access.OPEN_BY_OMISSION, routes.get(2).access());

    // SL099: the route table as the deny-by-default discovery names only the forgotten method
    assertEquals(List.of(UnmarkedProbe.class.getName() + "#forgotten"),
        Router.handlerDiscovery(routes).discoverUnannotatedHandlerNames().toList());
    assertEquals(List.of(),
        Router.handlerDiscovery(RestServer.routes()).discoverUnannotatedHandlerNames().toList());
  }

  /** SL105 fixture: {@code @PublicRoute} on the class, a restriction on one method. */
  @PublicRoute
  public static final class PublicClassProbe {

    private PublicClassProbe() {
    }

    @RequiresPermission("api:view")
    public static void restricted(HttpExchange exchange, JCustosSubject subject)
        throws IOException {
      Router.respondJson(exchange, OK.code(), "{}");
    }

    public static void open(HttpExchange exchange, JCustosSubject subject) throws IOException {
      Router.respondJson(exchange, OK.code(), "{}");
    }
  }

  /** SL099 fixture: a handler that names neither a restriction nor {@code @PublicRoute}. */
  public static final class UnmarkedProbe {

    private UnmarkedProbe() {
    }

    public static void forgotten(HttpExchange exchange, JCustosSubject subject)
        throws IOException {
      Router.respondJson(exchange, OK.code(), "{}");
    }
  }

  @Test
  @DisplayName("SL099: a LogoutService that throws fails the logout, yet the token is revoked")
  void throwingLogoutServiceStillEndsTheToken() throws Exception {
    LogoutService registered = JCustosServiceResolver.findLogoutService().orElse(null);
    String token = http.login("admin", "admin");
    assertEquals(OK.code(), http.get("/api/whoami", token).status());
    try {
      JCustosServiceResolver.setLogoutService(new FailingLogoutService());
      DemoHttp.Response logout = http.post("/api/auth/logout", "{}", token);
      assertEquals(INTERNAL_SERVER_ERROR.code(), logout.status(), logout.body());
    } finally {
      JCustosServiceResolver.setLogoutService(registered);
    }
    assertEquals(UNAUTHORIZED.code(), http.get("/api/whoami", token).status(),
        "the token must be revoked although the logout service threw");
  }

  /** SL099 fixture: a real {@link LogoutService} whose logout always fails. */
  private static final class FailingLogoutService implements LogoutService {

    @Override
    public void logout(SubjectId subjectId, LogoutScope scope) {
      throw new IllegalStateException("logout back end unavailable");
    }

    @Override
    public void addListener(LogoutListener listener) {
    }

    @Override
    public void removeListener(LogoutListener listener) {
    }
  }

  // ── SL110 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL110: tokens past their lifetime that are never presented again go at the next login")
  void expiredTokensAreSweptAtTheNextIssue() {
    TokenStore.INSTANCE.clear();
    Instant start = Instant.now();
    TokenStore.INSTANCE.useClock(at(start));
    List<String> old = List.of(issueWithRecord(9_001L), issueWithRecord(9_002L),
        issueWithRecord(9_003L));
    TokenStore.INSTANCE.useClock(at(start.plus(Duration.ofHours(13))));

    String fresh = TokenStore.INSTANCE.resolve(TokenStore.INSTANCE.issue(9_004L, null))
        .orElseThrow().reference();

    assertEquals(List.of(fresh),
        TokenStore.INSTANCE.all().stream().map(TokenStore.Session::reference).toList());
    for (String reference : old) {
      assertFalse(TokenStore.INSTANCE.revokeByReference(reference),
          "the expired entry must be gone from both maps");
      assertEquals(SessionStatus.EXPIRED, status(reference));
    }
  }

  @Test
  @DisplayName("SL110: GET /api/sessions lists only sessions the policy still rates active")
  void idleSessionIsNotListed() throws Exception {
    TokenStore.INSTANCE.useClock(at(Instant.now().minus(Duration.ofMinutes(45))));
    String idle = issueWithRecord(9_101L);
    TokenStore.INSTANCE.useClock(Clock.systemUTC());
    String live = issueWithRecord(9_102L);

    String admin = http.login("admin", "admin");
    String body = http.get("/api/sessions", admin).body();
    assertFalse(body.contains(idle), "an idle session must not be listed: " + body);
    assertTrue(body.contains(live), body);
    assertEquals(SessionStatus.EXPIRED, status(idle));
  }

  @Test
  @DisplayName("SL110: the login beyond the per-account cap ends the oldest session")
  void perAccountCapEndsTheOldestSession() {
    Instant start = Instant.now();
    List<String> references = new ArrayList<>();
    for (int i = 0; i <= TokenStore.MAX_SESSIONS_PER_USER; i++) {
      TokenStore.INSTANCE.useClock(at(start.plusMillis(i)));
      references.add(issueWithRecord(9_201L));
    }
    assertEquals(TokenStore.MAX_SESSIONS_PER_USER, TokenStore.INSTANCE.sessionsOf(9_201L).size());
    assertFalse(listed(references.getFirst()), "the oldest session must end");
    assertEquals(SessionStatus.REVOKED, status(references.getFirst()));
    assertTrue(listed(references.getLast()));
  }

  @Test
  @DisplayName("SL110: the store refuses a login beyond MAX_SESSIONS live sessions")
  void storeCapRefusesTheNextLogin() {
    TokenStore store = TokenStore.INSTANCE;
    try {
      store.clear();
      store.useClock(at(Instant.now()));
      for (long user = 0; user < TokenStore.MAX_SESSIONS; user++) {
        store.issue(1_000_000L + user, null);
      }
      IllegalStateException full = assertThrows(IllegalStateException.class,
          () -> store.issue(42L, null));
      assertEquals(TokenStore.CAPACITY_EXCEEDED, full.getMessage());
    } finally {
      store.clear();
    }
  }

  @Test
  @DisplayName("SL110: start-up marks ACTIVE records of sessions the store does not hold EXPIRED")
  void orphanedRecordsAreExpired() {
    String orphan = "orphan-" + UUID.randomUUID();
    Instant now = Instant.now();
    SessionStoreProvider.sessionStore().save(new SessionRecord(SessionId.of(orphan),
        SubjectId.of("9301"), TenantId.DEFAULT, now, now, JCustosVersion.INITIAL,
        SessionStatus.ACTIVE));
    String live = issueWithRecord(9_302L);

    assertTrue(TokenStore.INSTANCE.expireOrphanedRecords() >= 1);

    assertEquals(SessionStatus.EXPIRED, status(orphan));
    assertEquals(SessionStatus.ACTIVE, status(live), "the record of a live session stays");
  }

  @Test
  @DisplayName("SL110: deleting an account revokes the records of its sessions")
  void revocationEndsTheRecords() {
    String first = issueWithRecord(9_401L);
    String second = issueWithRecord(9_401L);
    TokenStore.INSTANCE.revokeAllOf(9_401L);
    assertEquals(SessionStatus.REVOKED, status(first));
    assertEquals(SessionStatus.REVOKED, status(second));
    assertTrue(TokenStore.INSTANCE.sessionsOf(9_401L).isEmpty());
  }

  @Test
  @DisplayName("SL110: a login while the account's only other session ends stays reachable through revokeAllOf")
  void loginDuringTheLastLogoutStaysIndexed() throws Exception {
    TokenStore store = TokenStore.INSTANCE;
    try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
      for (int round = 0; round < RACE_ROUNDS; round++) {
        long user = 9_500_000L + round;
        String first = store.issue(user, null);
        CyclicBarrier start = new CyclicBarrier(2);
        Future<?> logout = pool.submit(() -> {
          start.await();
          store.revoke(first);
          return null;
        });
        Future<String> login = pool.submit(() -> {
          start.await();
          return store.issue(user, null);
        });
        logout.get();
        String second = login.get();
        String reference = store.resolve(second).orElseThrow().reference();

        assertEquals(List.of(reference),
            store.sessionsOf(user).stream().map(TokenStore.Session::reference).toList(),
            "round " + round + ": the new session must be indexed under its account");
        store.revokeAllOf(user);
        assertTrue(store.resolve(second).isEmpty(),
            "round " + round + ": revokeAllOf must end the session logged in during the logout");
      }
    }
  }

  // ── fixtures ───────────────────────────────────────────────────

  /** Issues a token and saves its record as {@code AuthHandler.login} does; returns the reference. */
  private static String issueWithRecord(long userId) {
    String token = TokenStore.INSTANCE.issue(userId, null);
    TokenStore.Session session = TokenStore.INSTANCE.resolve(token).orElseThrow();
    SessionStoreProvider.sessionStore().save(new SessionRecord(
        SessionId.of(session.reference()), SubjectId.of(String.valueOf(userId)),
        TenantId.DEFAULT, session.createdAt(), session.lastActivityAt(),
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    return session.reference();
  }

  private static boolean listed(String reference) {
    return TokenStore.INSTANCE.all().stream()
        .anyMatch(session -> session.reference().equals(reference));
  }

  private static SessionStatus status(String reference) {
    return SessionStoreProvider.sessionStore().findById(SessionId.of(reference))
        .orElseThrow(() -> new AssertionError("no record for " + reference))
        .status();
  }

  private static Clock at(Instant instant) {
    return Clock.fixed(instant, ZoneOffset.UTC);
  }
}
