package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.VerifiedLogin;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.EnumSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB38-C (CWE-367): a password change or a deletion that happens while a login
 * is checking the old password wins over the login. Up to 00.84.30 the login
 * issued its token after the check, and so after the
 * {@code TokenStore.revokeAllOf} of {@code PUT /api/users/{id}/password} or
 * {@code DELETE /api/users/{id}}: the session survived the change.
 *
 * <p>End to end over the real JDK {@code HttpServer} on loopback with the real
 * {@link InMemoryUserDirectory}. The directory is reached through a JDK dynamic
 * proxy that, right after the real password check of one user name, runs what
 * the users endpoint runs - the directory change, then {@code revokeAllOf}.
 * The server handles one exchange at a time, so a second HTTP request could
 * not interleave with the paused login; the proxy places the change exactly
 * into the window of the finding instead.
 */
@DisplayName("SB38-C — a password change or deletion during a login's password check wins")
class LoginDuringCredentialChangeTest {

  private static final String ADMIN = "admin";
  private static final String ADMIN_PASSWORD = "admin";

  private static final AtomicReference<String> pausedUsername = new AtomicReference<>();
  private static final AtomicReference<Runnable> duringCheck = new AtomicReference<>();
  private static final AtomicInteger hookRuns = new AtomicInteger();

  private static RestServer server;
  private static DemoHttp http;
  private static InMemoryUserDirectory directory;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(interleaving(directory));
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
  void forgetTheHook() {
    pausedUsername.set(null);
    duringCheck.set(null);
  }

  @Test
  @DisplayName("a password change during the check: 401, no token, no session, LoginFailed")
  void passwordChangeDuringTheCheckWins() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long frank = http.createUser(admin, "frank-race", "Frank-pass-2026", "USER");
    runDuringCheckOf("frank-race", () -> {
      directory.changePassword(frank, "Frank-new-pass-2026").getOrThrow();
      TokenStore.INSTANCE.revokeAllOf(frank);
    });
    int runsBefore = hookRuns.get();

    DemoHttp.Response late = login("frank-race", "Frank-pass-2026");

    assertEquals(runsBefore + 1, hookRuns.get(), "the change ran inside the password check");
    assertEquals(UNAUTHORIZED.code(), late.status(), late.body());
    assertEquals("Bearer", late.header("WWW-Authenticate"));
    assertFalse(late.body().contains("\"token\""), late.body());
    assertNoSessionOf(frank);
    assertTrue(JCustosServiceResolver.securityAuditService().query(AuditQuery.all()).stream()
        .anyMatch(e -> e instanceof LoginFailed f
            && "frank-race".equals(f.username())
            && AuthHandler.CREDENTIALS_CHANGED_REASON.equals(f.reason())));

    duringCheck.set(null);
    assertEquals(UNAUTHORIZED.code(), login("frank-race", "Frank-pass-2026").status(),
        "the old password stays refused");
    String fresh = http.login("frank-race", "Frank-new-pass-2026");
    assertEquals(OK.code(), http.get("/api/whoami", fresh).status(), "the new password signs in");
  }

  @Test
  @DisplayName("a deletion during the check: 401, no token, no session")
  void deletionDuringTheCheckWins() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long grace = http.createUser(admin, "grace-race", "Grace-pass-2026", "USER");
    runDuringCheckOf("grace-race", () -> {
      directory.deleteUser(grace).getOrThrow();
      TokenStore.INSTANCE.revokeAllOf(grace);
    });

    DemoHttp.Response late = login("grace-race", "Grace-pass-2026");

    assertEquals(UNAUTHORIZED.code(), late.status(), late.body());
    assertFalse(late.body().contains("\"token\""), late.body());
    assertNoSessionOf(grace);
  }

  @Test
  @DisplayName("a check without a change in between still signs in")
  void undisturbedCheckSignsIn() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long heidi = http.createUser(admin, "heidi-race", "Heidi-pass-2026", "USER");
    // a role change is no credential change: the resolver loads the account per request
    runDuringCheckOf("heidi-race", () ->
        directory.assignRole(heidi, AuthorizationRole.ADMIN).getOrThrow());

    String token = http.login("heidi-race", "Heidi-pass-2026");
    assertEquals(OK.code(), http.get("/api/whoami", token).status());
  }

  @Test
  @DisplayName("the directory raises the credential version on a password change and drops it on deletion")
  void directoryTracksTheCredentialVersion() {
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    User ivan = dir.createUser("ivan", "Ivan-pass-2026", "Ivan",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    VerifiedLogin first = dir.verifyCredentials(new Credentials("ivan", "Ivan-pass-2026")).orElseThrow();
    assertEquals(ivan, first.user());
    assertTrue(dir.isCredentialVersionCurrent(first));

    dir.assignRole(ivan.id(), AuthorizationRole.ADMIN).getOrThrow();
    assertTrue(dir.isCredentialVersionCurrent(first), "a role change keeps the version");

    dir.changePassword(ivan.id(), "Ivan-new-pass-2026").getOrThrow();
    assertFalse(dir.isCredentialVersionCurrent(first), "a password change raises it");
    VerifiedLogin second = dir.verifyCredentials(new Credentials("ivan", "Ivan-new-pass-2026"))
        .orElseThrow();
    assertTrue(dir.isCredentialVersionCurrent(second));

    dir.createUser("root", "Root-pass-2026", "Root", EnumSet.of(AuthorizationRole.ADMIN)).getOrThrow();
    dir.deleteUser(ivan.id()).getOrThrow();
    assertFalse(dir.isCredentialVersionCurrent(second), "a deletion drops it");
    dir.addUser("ivan", "Ivan-new-pass-2026", new User(ivan.id(), "Ivan", EnumSet.of(AuthorizationRole.USER)))
        .getOrThrow();
    assertFalse(dir.isCredentialVersionCurrent(second),
        "an account added again under the same id gets a new version");
  }

  private static void runDuringCheckOf(String username, Runnable change) {
    duringCheck.set(change);
    pausedUsername.set(username);
  }

  private static DemoHttp.Response login(String username, String password) throws Exception {
    return http.post("/api/auth/login",
        "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}", null);
  }

  private static void assertNoSessionOf(long userId) {
    assertTrue(TokenStore.INSTANCE.all().stream().noneMatch(s -> s.userId() == userId),
        "no token of the account is alive");
    assertTrue(SessionStoreProvider.sessionStore()
            .findBySubject(TenantId.DEFAULT, SubjectId.of(String.valueOf(userId))).isEmpty(),
        "no session record of the account is left");
  }

  /**
   * The real directory behind a JDK dynamic proxy: after the real password
   * check of {@link #pausedUsername} it runs {@link #duringCheck} once, the
   * change the users endpoint makes. Every other call goes straight through.
   */
  private static UserDirectory interleaving(UserDirectory real) {
    return (UserDirectory) Proxy.newProxyInstance(UserDirectory.class.getClassLoader(),
        new Class<?>[]{UserDirectory.class}, (proxy, method, args) -> {
          Object result = invoke(real, method, args);
          if ("verifyCredentials".equals(method.getName())
              && args[0] instanceof Credentials credentials
              && credentials.username().equals(pausedUsername.get())) {
            Runnable change = duringCheck.getAndSet(null);
            if (change != null) {
              change.run();
              hookRuns.incrementAndGet();
            }
          }
          return result;
        });
  }

  private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }
}
