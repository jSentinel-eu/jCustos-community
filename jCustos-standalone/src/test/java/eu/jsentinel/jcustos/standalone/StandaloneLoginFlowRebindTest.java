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
package eu.jsentinel.jcustos.standalone;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.annotations.PropagateToken;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PassThroughStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.propagation.proxy.PropagatingProxy;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL177 (CWE-441, CWE-613): a successful {@link StandaloneLoginFlow#login} replaces the subject
 * and therefore clears the token credential slot of the thread, so the token bound for the
 * previous user is not forwarded on behalf of the new one. Rejected, locked-out and unverifiable
 * logins leave subject and slot alone.
 *
 * <p>No mocks: the real {@link ThreadLocalTokenCredentialStore}, the real
 * {@link InMemoryLoginAttemptPolicy}, a real {@link AuthenticationService} over an in-memory user
 * table with the synthetic accounts {@code alice} and {@code bob}, the real
 * {@link PropagatingProxy} with {@link PassThroughStrategy}, and a JDK {@link HttpServer} on
 * loopback that records the {@code Authorization} header it receives.
 */
@DisplayName("SL177 - a successful login clears the propagated token of the previous subject")
class StandaloneLoginFlowRebindTest {

  private static final int THRESHOLD = LoginAttemptConfiguration.defaults().failureThreshold();
  private static final String ALICE = "alice";
  private static final String BOB = "bob";
  private static final String AUDIENCE = "backend";
  private static final String ALICE_TOKEN = "synthetic-a";
  private static final String BOB_TOKEN = "synthetic-b";
  private static final String NO_HEADER = "<none>";
  private static final String AUTHORIZATION = "Authorization";

  private final ThreadLocalSubjectStore subjects = new ThreadLocalSubjectStore();
  private final ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
  private final UserTable users = new UserTable(Map.of(ALICE, "alice-pass", BOB, "bob-pass"));
  private InMemoryLoginAttemptPolicy policy;
  private StandaloneLoginFlow<Login, String> flow;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(subjects);
    JCustosServiceResolver.setJCustosAuditService(new RecordingAuditSink());
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    policy = new InMemoryLoginAttemptPolicy();
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    flow = new StandaloneLoginFlow<>(users, Clock.systemUTC());
  }

  @AfterEach
  void tearDown() {
    subjects.clear();
    tokens.clear();
    OutboundHeaderContext.clear();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("login(alice), bindToken(alice), login(bob): the slot is empty and the subject is bob")
  void secondSuccessfulLogin_clearsTheSlot() {
    loginAliceAndBindHerToken();

    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        flow.login(new Login(BOB, "bob-pass"), BOB));

    assertTrue(tokens.current().isEmpty(), "alice's token must not survive bob's login");
    assertEquals(Optional.of(BOB), subjects.currentSubject(String.class));
  }

  @Test
  @DisplayName("a rejected login of bob leaves subject alice and her token in place")
  void rejectedLogin_leavesSubjectAndSlot() {
    loginAliceAndBindHerToken();

    assertInstanceOf(StandaloneLoginFlow.LoginResult.Rejected.class,
        flow.login(new Login(BOB, "wrong"), BOB));

    assertEquals(Optional.of(ALICE), subjects.currentSubject(String.class));
    assertEquals(Optional.of(ALICE_TOKEN), tokens.current().map(TokenCredential::value));
  }

  @Test
  @DisplayName("a locked-out login of bob leaves subject alice and her token in place")
  void lockedOutLogin_leavesSubjectAndSlot() {
    loginAliceAndBindHerToken();
    for (int i = 0; i < THRESHOLD; i++) {
      policy.recordFailure(LoginAttemptContext.now(BOB, null, null));
    }

    assertInstanceOf(StandaloneLoginFlow.LoginResult.LockedOut.class,
        flow.login(new Login(BOB, "bob-pass"), BOB));

    assertEquals(Optional.of(ALICE), subjects.currentSubject(String.class));
    assertEquals(Optional.of(ALICE_TOKEN), tokens.current().map(TokenCredential::value));
  }

  @Test
  @DisplayName("a login of bob locked while in flight leaves subject alice and her token in place")
  void lockedInFlightLogin_leavesSubjectAndSlot() {
    loginAliceAndBindHerToken();
    users.duringCheck = () -> {
      for (int i = 0; i < THRESHOLD; i++) {
        policy.recordFailure(LoginAttemptContext.now(BOB, "10.0.0." + i, null));
      }
    };

    assertInstanceOf(StandaloneLoginFlow.LoginResult.LockedOut.class,
        flow.login(new Login(BOB, "bob-pass"), BOB));

    assertEquals(Optional.of(ALICE), subjects.currentSubject(String.class));
    assertEquals(Optional.of(ALICE_TOKEN), tokens.current().map(TokenCredential::value));
  }

  @Test
  @DisplayName("a login of bob that cannot be verified leaves subject alice and her token in place")
  void unverifiableLogin_leavesSubjectAndSlot() {
    loginAliceAndBindHerToken();
    users.duringCheck = () -> {
      throw new CredentialVerificationUnavailableException();
    };

    assertThrows(CredentialVerificationUnavailableException.class,
        () -> flow.login(new Login(BOB, "bob-pass"), BOB));

    assertEquals(Optional.of(ALICE), subjects.currentSubject(String.class));
    assertEquals(Optional.of(ALICE_TOKEN), tokens.current().map(TokenCredential::value));
  }

  @Test
  @DisplayName("with only the SPI-discovered store (nothing installed) login runs through and clears it")
  void spiDiscoveredStore_loginRunsThroughAndClears() {
    // this module registers its store through META-INF/services, so the lookup cannot come back
    // empty here; the flow then uses the discovered default, which shares the thread slot
    JCustosServiceResolver.setTokenCredentialStore(null);
    tokens.bind(audienceToken(ALICE_TOKEN));

    StandaloneLoginFlow.LoginResult<String> result =
        assertDoesNotThrow(() -> flow.login(new Login(BOB, "bob-pass"), BOB));

    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class, result);
    assertEquals(Optional.of(BOB), subjects.currentSubject(String.class));
    assertTrue(tokens.current().isEmpty(), "the discovered store is cleared as well");
  }

  @Test
  @DisplayName("end to end: after bob's login the backend never sees alice's token, after bindToken(bob) it sees bob's")
  void endToEnd_backendNeverSeesThePreviousToken() throws IOException {
    List<String> seen = new CopyOnWriteArrayList<>();
    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/orders", exchange -> {
      String header = exchange.getRequestHeaders().getFirst(AUTHORIZATION);
      seen.add(header == null ? NO_HEADER : header);
      exchange.sendResponseHeaders(HttpStatus.NO_CONTENT.code(), -1);
      exchange.close();
    });
    server.start();
    try (HttpClient client = HttpClient.newHttpClient()) {
      JCustosServiceResolver.registerOutboundTokenStrategy(
          PassThroughStrategy.NAME, PassThroughStrategy.INSTANCE);
      URI target = URI.create("http://" + server.getAddress().getHostString() + ":"
          + server.getAddress().getPort() + "/orders");
      Backend backend = PropagatingProxy.wrap(Backend.class, new HttpBackend(client, target));

      loginAliceAndBindHerToken();
      backend.call();
      flow.login(new Login(BOB, "bob-pass"), BOB);
      backend.call();
      flow.bindToken(audienceToken(BOB_TOKEN));
      backend.call();
    } finally {
      server.stop(0);
    }

    assertEquals(List.of("Bearer " + ALICE_TOKEN, NO_HEADER, "Bearer " + BOB_TOKEN), seen,
        "the call after bob's login must not carry alice's token");
  }

  // ── fixtures ───────────────────────────────────────────────────

  private void loginAliceAndBindHerToken() {
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        flow.login(new Login(ALICE, "alice-pass"), ALICE));
    flow.bindToken(audienceToken(ALICE_TOKEN));
    assertEquals(Optional.of(ALICE_TOKEN), tokens.current().map(TokenCredential::value));
  }

  private static BearerToken audienceToken(String value) {
    return new BearerToken(value, Optional.empty(), Optional.of(AUDIENCE), Optional.empty());
  }

  /** User name and password, synthetic. */
  record Login(String user, String password) {
    @Override
    public String toString() {
      return "Login[user=" + user + "]";
    }
  }

  /** A real authentication service over an in-memory user table. */
  static final class UserTable implements AuthenticationService<Login, String> {
    private final Map<String, String> passwords;
    volatile Runnable duringCheck = () -> { };

    UserTable(Map<String, String> passwords) {
      this.passwords = passwords;
    }

    @Override
    public boolean checkCredentials(Login credentials) {
      duringCheck.run();
      return credentials.password().equals(passwords.get(credentials.user()));
    }

    @Override
    public String loadSubject(Login credentials) {
      return credentials.user();
    }

    @Override
    public Class<String> subjectType() {
      return String.class;
    }
  }

  /** The downstream service; the token may go to {@value #AUDIENCE} only. */
  @PropagateToken(audience = AUDIENCE)
  public interface Backend {
    void call();
  }

  /**
   * The documented interceptor pattern: applies the header {@link PropagatingProxy} put into
   * {@link OutboundHeaderContext} to a real HTTP request.
   */
  static final class HttpBackend implements Backend {
    private final HttpClient client;
    private final URI target;

    HttpBackend(HttpClient client, URI target) {
      this.client = client;
      this.target = target;
    }

    @Override
    public void call() {
      HttpRequest.Builder request = HttpRequest.newBuilder(target).GET();
      OutboundHeaderContext.current().ifPresent((HeaderValue header) ->
          request.header(header.name(), header.value()));
      try {
        HttpResponse<Void> response =
            client.send(request.build(), HttpResponse.BodyHandlers.discarding());
        assertEquals(HttpStatus.NO_CONTENT.code(), response.statusCode());
      } catch (IOException failed) {
        throw new IllegalStateException(failed);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException(interrupted);
      }
    }
  }
}
