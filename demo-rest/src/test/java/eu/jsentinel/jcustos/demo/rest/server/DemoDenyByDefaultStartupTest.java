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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;

import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL074 (CWE-862, CWE-1188): demo-rest starts in {@code STRICT} mode with deny-by-default and
 * lets the bootstrap enumerate its handler classes, so a public handler method without a
 * restriction or {@link PublicRoute} refuses the start - and a handler that escaped the
 * enumeration but is routed through the authorisation filter is refused at request time with
 * {@code 401} / {@code 403}. Real {@link DemoRestServer} instances on loopback (port 0), real
 * reflection over the shipped handler classes, real {@link HttpClient} calls; no mocks.
 */
@DisplayName("SL074 - demo-rest starts STRICT with deny-by-default and enumerated handlers")
class DemoDenyByDefaultStartupTest {

  /** The handlers anybody may call - they authenticate themselves or need no account. */
  private static final Set<String> PUBLIC = Set.of("login", "jwtDemo", "requestPasswordReset",
      "consumePasswordReset", "rotateTokenPair", "revokeTokenPair", "status",
      "createInitialAdmin");
  /** The handlers the router authenticates, without a permission. */
  private static final Set<String> AUTHENTICATED_ONLY = Set.of("me", "operations", "logout",
      "issueTokenPair");

  /** Path of the unannotated handler in {@link #unannotatedHandlerRefusedAtRequestTime}. */
  private static final String FORGOTTEN_PATH = DemoEndpoints.API_PREFIX + "/sl074/forgotten";

  /** A handler class with one handler the author forgot to protect. */
  public static final class ForgottenHandlers {
    public void forgotten(RestRequest request, RestResponse response) {
      response.body("open");
    }
  }

  @Test
  @DisplayName("the default start is STRICT, has no ERROR finding and switches deny-by-default on")
  void defaultStart() throws Exception {
    DemoRestServer server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    try {
      assertEquals(JCustosBootstrapMode.STRICT, server.runtime().mode());
      assertTrue(server.runtime().warnings().stream()
              .noneMatch(warning -> warning.severity() == Severity.ERROR),
          server.runtime().warnings().toString());
      assertTrue(JCustosServiceResolver.isDenyByDefault());
    } finally {
      server.stop();
    }
  }

  @Test
  @DisplayName("an unprotected handler in an enumerated class refuses the start")
  void forgottenHandlerRefusesStart() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> DemoRestServer.start(0, BootstrapConfiguration.disabled(),
            new InMemoryLoginAttemptPolicy(), new InMemoryLoginAttemptPolicy(), true,
            Duration.ofSeconds(10), List.of(ForgottenHandlers.class)));
    assertTrue(refused.getMessage().contains("forgotten"), refused.getMessage());
  }

  @Test
  @DisplayName("an unannotated handler routed through the filter answers 401 anonymously, 403 signed in")
  void unannotatedHandlerRefusedAtRequestTime() throws Exception {
    AtomicInteger reached = new AtomicInteger();
    ForgottenHandlers forgotten = new ForgottenHandlers();
    Method target = ForgottenHandlers.class.getMethod("forgotten", RestRequest.class,
        RestResponse.class);
    DemoHttpRouter.AdditionalRoute route = new DemoHttpRouter.AdditionalRoute("GET",
        FORGOTTEN_PATH, (request, response) -> {
          reached.incrementAndGet();
          forgotten.forgotten(request, response);
        }, target, ForgottenHandlers.class);
    // the class is not enumerated: the start-up check cannot see it, only the filter can
    DemoRestServer server = DemoRestServer.start(0, BootstrapConfiguration.disabled(),
        new InMemoryLoginAttemptPolicy(), new InMemoryLoginAttemptPolicy(), true,
        Duration.ofSeconds(10), List.of(), List.of(route));
    try {
      assertTrue(JCustosServiceResolver.isDenyByDefault());
      String baseUrl = "http://localhost:" + server.port();
      HttpClient http = HttpClient.newHttpClient();

      HttpResponse<String> anonymous = get(http, baseUrl, null);
      assertEquals(UNAUTHORIZED.code(), anonymous.statusCode(), anonymous.body());

      // an account without any permission for it - deny-by-default grants none
      HttpResponse<String> viewer = get(http, baseUrl, login(baseUrl, "viewer", "viewer"));
      assertEquals(FORBIDDEN.code(), viewer.statusCode(), viewer.body());
      // nor does holding every permission of the demo
      HttpResponse<String> admin = get(http, baseUrl, login(baseUrl, "admin", "admin"));
      assertEquals(FORBIDDEN.code(), admin.statusCode(), admin.body());

      assertEquals(0, reached.get(), "the unannotated handler never ran");
      for (HttpResponse<String> refused : List.of(anonymous, viewer, admin)) {
        assertFalse("open".equals(refused.body()), refused.body());
      }
    } finally {
      server.stop();
    }
  }

  @Test
  @DisplayName("no shipped handler is open by omission; the public ones are marked @PublicRoute")
  void shippedHandlersClassified() {
    Set<String> declaredPublic = new TreeSet<>();
    List<String> open = new ArrayList<>();
    for (Class<?> handlerClass : DemoRestServer.HANDLER_CLASSES) {
      for (Method method : handlerClass.getMethods()) {
        if (method.getDeclaringClass() == Object.class || Modifier.isStatic(method.getModifiers())
            || method.isSynthetic()) {
          continue;
        }
        if (RestAuthorizationFilter.isOpenByOmission(method, handlerClass)) {
          open.add(handlerClass.getSimpleName() + "." + method.getName());
        }
        if (RestAuthorizationFilter.isDeclaredPublic(method, handlerClass)) {
          declaredPublic.add(method.getName());
        }
      }
    }
    assertEquals(List.of(), open);
    Set<String> expected = new TreeSet<>(PUBLIC);
    expected.addAll(AUTHENTICATED_ONLY);
    assertEquals(expected, declaredPublic);
  }

  private static HttpResponse<String> get(HttpClient http, String baseUrl, String token)
      throws Exception {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + FORGOTTEN_PATH))
        .GET();
    if (token != null) {
      builder.header("Authorization", "Bearer " + token);
    }
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  private static String login(String baseUrl, String username, String password)
      throws Exception {
    HttpResponse<String> response = new CliOperationClient(baseUrl).login(username, password);
    assertEquals(OK.code(), response.statusCode(), response.body());
    return String.valueOf(DemoJson.decodeObject(response.body()).get("token"));
  }

  @Test
  @DisplayName("the mode property: blank is STRICT, a known name is taken, anything else refuses")
  void modeProperty() {
    assertEquals(JCustosBootstrapMode.STRICT, DemoRestServer.bootstrapMode(null));
    assertEquals(JCustosBootstrapMode.STRICT, DemoRestServer.bootstrapMode("  "));
    assertEquals(JCustosBootstrapMode.PRODUCTION, DemoRestServer.bootstrapMode(" production "));
    assertEquals(JCustosBootstrapMode.DEVELOPMENT, DemoRestServer.bootstrapMode("DEVELOPMENT"));
    IllegalStateException unknown = assertThrows(IllegalStateException.class,
        () -> DemoRestServer.bootstrapMode("lenient"));
    assertTrue(unknown.getMessage().contains(DemoRestServer.BOOTSTRAP_MODE_PROPERTY));
    assertEquals(JCustosBootstrapMode.STRICT, DemoRestServer.DEFAULT_BOOTSTRAP_MODE);
  }
}
