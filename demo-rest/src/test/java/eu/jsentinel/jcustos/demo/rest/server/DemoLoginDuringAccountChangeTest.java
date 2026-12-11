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
package eu.jsentinel.jcustos.demo.rest.server;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.rest.RestJCustosVersionFilter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static com.svenruppert.dependencies.core.net.HttpStatus.NO_CONTENT;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF06 (CWE-367, CWE-613): a role change or a deletion that runs while a login is in flight
 * never leaves the login with a token that carries the old role at the new security version.
 * Before 00.85.00 the login took its version snapshot after reading the account; once the
 * handlers ran in parallel (SB74), a demotion between the two reads produced a token that the
 * version filter accepted with the old {@code ROLE_ADMIN} until it expired - and a deletion
 * produced one that also passed for a new account of the same name.
 * <p>
 * The login is held in {@code confirmSuccess} - after the account has been read, before the
 * token is issued - while a second administrator demotes or deletes the account. The token
 * the held login then receives is refused with {@code 401 SessionStale} on its first use.
 * <p>
 * Real {@link DemoRestServer} on the loopback interface, port 0, the JDK {@code HttpClient};
 * the login-attempt policy is the real {@link InMemoryLoginAttemptPolicy} behind a JDK
 * dynamic proxy that holds {@code confirmSuccess} for one user name. No mocks.
 */
@DisplayName("RF06 — a role change or deletion during a login leaves the new token stale")
class DemoLoginDuringAccountChangeTest {

  private static final String HELD_USER = "rf06-alice";
  private static final String PASSWORD = "a-long-enough-password-rf06";
  private static final String NEW_PASSWORD = "another-long-enough-password-rf06";
  private static final long WAIT_SECONDS = 10;

  private final AtomicBoolean armed = new AtomicBoolean();
  private final CountDownLatch reached = new CountDownLatch(1);
  private final CountDownLatch release = new CountDownLatch(1);

  private DemoRestServer server;
  private CliOperationClient client;
  private String adminToken;

  @BeforeEach
  void start() throws IOException, InterruptedException {
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy();
    LoginAttemptPolicy holding = (LoginAttemptPolicy) Proxy.newProxyInstance(
        LoginAttemptPolicy.class.getClassLoader(), new Class<?>[]{LoginAttemptPolicy.class},
        (proxy, method, args) -> {
          if ("confirmSuccess".equals(method.getName())
              && args != null && args[0] instanceof LoginAttemptContext context
              && HELD_USER.equals(context.username())
              && armed.compareAndSet(true, false)) {
            reached.countDown();
            assertTrue(release.await(WAIT_SECONDS, TimeUnit.SECONDS), "the test released the login");
          }
          try {
            return method.invoke(policy, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), holding,
        DemoRestServer.defaultBootstrapAttemptPolicy(), true);
    client = new CliOperationClient("http://127.0.0.1:" + server.port());
    adminToken = token(client.login("admin", "admin"));
    assertEquals(CREATED.code(), client.call("POST", DemoEndpoints.ADMIN_USERS, adminToken,
        userJson(PASSWORD, "ROLE_ADMIN")).statusCode());
    String heldAdmin = token(client.login(HELD_USER, PASSWORD));
    assertEquals(OK.code(), adminStatus(heldAdmin).statusCode(),
        "precondition: the account is an administrator");
  }

  @AfterEach
  void stop() {
    release.countDown();
    if (server != null) {
      server.stop();
    }
  }

  @Test
  @DisplayName("demotion while the login is in flight: the issued token is 401 SessionStale, never 200")
  void demotionDuringLoginLeavesTokenStale() throws Exception {
    CompletableFuture<HttpResponse<String>> login = heldLogin(PASSWORD);

    assertEquals(OK.code(), client.call("PUT", DemoEndpoints.ADMIN_USER_BY_NAME + HELD_USER,
        adminToken, "{\"role\":\"ROLE_VIEWER\"}").statusCode(), "demotion succeeds");
    release.countDown();

    String token = token(login.get(WAIT_SECONDS, TimeUnit.SECONDS));
    assertStale(adminStatus(token));

    String fresh = token(client.login(HELD_USER, PASSWORD));
    assertEquals(FORBIDDEN.code(), adminStatus(fresh).statusCode(),
        "a login after the demotion carries the new role");
  }

  @Test
  @DisplayName("deletion and new account of the same name while the login is in flight: the issued token is 401 SessionStale")
  void deletionDuringLoginLeavesTokenStale() throws Exception {
    CompletableFuture<HttpResponse<String>> login = heldLogin(PASSWORD);

    assertEquals(NO_CONTENT.code(), client.call("DELETE",
        DemoEndpoints.ADMIN_USER_BY_NAME + HELD_USER, adminToken, null).statusCode(),
        "deletion succeeds");
    assertEquals(CREATED.code(), client.call("POST", DemoEndpoints.ADMIN_USERS, adminToken,
        userJson(NEW_PASSWORD, "ROLE_VIEWER")).statusCode(), "the name is taken again");
    release.countDown();

    String token = token(login.get(WAIT_SECONDS, TimeUnit.SECONDS));
    assertStale(adminStatus(token));
    assertStale(client.me(token));

    String fresh = token(client.login(HELD_USER, NEW_PASSWORD));
    assertEquals(FORBIDDEN.code(), adminStatus(fresh).statusCode(),
        "the new account of the same name is a viewer");
  }

  /** Starts a login of the held user and returns once it waits in confirmSuccess. */
  private CompletableFuture<HttpResponse<String>> heldLogin(String password)
      throws InterruptedException {
    armed.set(true);
    HttpRequest request = HttpRequest.newBuilder(
            URI.create("http://127.0.0.1:" + server.port() + DemoEndpoints.LOGIN))
        .timeout(Duration.ofSeconds(WAIT_SECONDS * 2))
        .header("Content-Type", MediaType.APPLICATION_JSON.mime())
        .POST(HttpRequest.BodyPublishers.ofString(
            DemoJson.encode(Map.of("username", HELD_USER, "password", password))))
        .build();
    CompletableFuture<HttpResponse<String>> login = HttpClient.newHttpClient()
        .sendAsync(request, HttpResponse.BodyHandlers.ofString());
    assertTrue(reached.await(WAIT_SECONDS, TimeUnit.SECONDS),
        "the login read the account and waits in confirmSuccess");
    return login;
  }

  private HttpResponse<String> adminStatus(String token) throws IOException, InterruptedException {
    return client.call("GET", DemoEndpoints.ADMIN_STATUS, token, null);
  }

  private static void assertStale(HttpResponse<String> response) {
    assertEquals(UNAUTHORIZED.code(), response.statusCode(),
        "the token issued during the change must not pass: " + response.body());
    assertEquals(RestJCustosVersionFilter.SESSION_STALE_CHALLENGE,
        response.headers().firstValue("WWW-Authenticate").orElse(null),
        "refused by the security-version filter");
  }

  private static String token(HttpResponse<String> login) {
    assertEquals(OK.code(), login.statusCode(), login.body());
    return String.valueOf(DemoJson.decodeObject(login.body()).get("token"));
  }

  private static String userJson(String password, String role) {
    return DemoJson.encode(Map.of("username", HELD_USER, "password", password,
        "displayName", "RF06 Alice", "role", role));
  }
}
