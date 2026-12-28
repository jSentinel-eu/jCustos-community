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
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.impl.JCustosAnnotationScanner;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Method;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC082 (CWE-778): a REST request whose authorisation could not be decided - an evaluator that
 * throws, an ambiguous restriction (SB12), a subject resolver that throws - is audited as
 * {@code AccessDenied} with the reason {@code Misconfigured:<exception class>}, the key of the
 * method path (SB13), and the exception reaches the caller unchanged. Until 00.86.00 such a
 * refusal left no audit event, so probing a failing authorisation path stayed invisible to
 * audit-based monitoring.
 *
 * <p>A real JDK HTTP server on the loopback interface routes every request through a real
 * {@link RestAuthorizationFilter}; the application's error mapping answers what the filter throws
 * with {@code 500} and keeps the exception for the assertions. Evaluators, resolvers and the
 * throwing sink are small classes of the test; the sink is the {@code RecordingAuditSink} of
 * {@code jCustos-test}. No mocks.
 */
@DisplayName("SC082 - RestAuthorizationFilter audits a refusal by exception as Misconfigured")
class RestAuthorizationFilterMisconfiguredAuditHttpTest {

  private static final String REASON = "Misconfigured:java.lang.IllegalStateException";
  private static final String SECRET = "secret-config-value";
  private static final JCustosSubject ALICE =
      new JCustosSubject("alice", "Alice", Set.of(new RoleName("USER")), Set.of());

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final HttpClient client = HttpClient.newHttpClient();
  private final AtomicInteger handled = new AtomicInteger();
  private final AtomicReference<RuntimeException> escaped = new AtomicReference<>();
  private volatile RestSubjectResolver resolver = request -> Optional.empty();
  private volatile JCustosAuditService filterAudit;
  private TotpLoopbackServer server;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    server = new TotpLoopbackServer(this::route);
  }

  @AfterEach
  void stop() {
    server.close();
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("(1) an evaluator that throws: 500, the handler does not run, one AccessDenied Misconfigured with the path as route")
  void throwingEvaluator_isAudited() {
    int status = get("/api/reports/throwing");

    assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), status);
    assertEquals(0, handled.get());
    AccessDenied denied = single();
    assertEquals(REASON, denied.reason(), "until 00.86.00 no event at all");
    assertEquals("/api/reports/throwing", denied.route());
    assertNull(denied.subjectId());
  }

  @Test
  @DisplayName("(2) an ambiguous inherited restriction (SB12) through the (Method, Class) overload: one AccessDenied Misconfigured")
  void ambiguousRestriction_isAudited() {
    resolver = request -> Optional.of(ALICE);

    int status = get("/api/reports/ambiguous");

    assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), status);
    assertEquals(0, handled.get());
    AccessDenied denied = single();
    assertEquals(REASON, denied.reason());
    assertNull(denied.subjectId(), "the scan fails before the subject is resolved");
  }

  @Test
  @DisplayName("(3) a subject resolver that throws: one AccessDenied Misconfigured without a subject id")
  void throwingResolver_isAudited() {
    resolver = request -> {
      throw new IllegalStateException("directory down");
    };

    int status = get("/api/reports/user");

    assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), status);
    assertEquals(0, handled.get());
    AccessDenied denied = single();
    assertEquals(REASON, denied.reason());
    assertNull(denied.subjectId());
  }

  @Test
  @DisplayName("(4) a resolved subject and an evaluator that throws: the event carries the subject id")
  void resolvedSubject_isNamed() {
    resolver = request -> Optional.of(ALICE);

    get("/api/reports/throwing");

    assertEquals("alice", single().subjectId());
  }

  @Test
  @DisplayName("(5) a handler that throws after Granted is no refusal: one AccessGranted, no AccessDenied")
  void throwingHandler_isNoRefusal() {
    resolver = request -> Optional.of(ALICE);

    int status = get("/api/reports/failing-handler");

    assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), status);
    assertEquals(1, handled.get(), "the handler ran");
    assertEquals(1, audit.all(AccessGranted.class).size(), "events: " + audit.events());
    assertTrue(audit.all(AccessDenied.class).isEmpty(), "events: " + audit.events());
  }

  @Test
  @DisplayName("(6) a sink that throws: the caller receives the evaluator's exception, not the sink's")
  void throwingSink_keepsTheOriginalException() {
    resolver = request -> Optional.of(ALICE);
    filterAudit = new ThrowingSink();

    int status = get("/api/reports/throwing");

    assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), status);
    RuntimeException thrown = escaped.get();
    assertInstanceOf(IllegalStateException.class, thrown);
    assertEquals(SECRET, thrown.getMessage());
  }

  @Test
  @DisplayName("(7) the reason never carries the exception's message")
  void reason_neverCarriesTheMessage() {
    resolver = request -> Optional.of(ALICE);

    get("/api/reports/throwing");

    assertFalse(single().reason().contains(SECRET));
    assertEquals(SECRET, escaped.get().getMessage(), "the exception itself is unchanged");
  }

  @Test
  @DisplayName("(8) a path with a line feed: the route of the event carries no line break (SL207)")
  void route_isScrubbed() {
    resolver = request -> Optional.of(ALICE);

    get("/api/reports/throwing%0Ainjected");

    String route = single().route();
    assertFalse(route.contains("\n"), route);
    assertTrue(route.startsWith("/api/reports/throwing"), route);
  }

  // ── the application side ──

  private void route(RestRequest request, RestResponse response) {
    RestAuthorizationFilter filter = new RestAuthorizationFilter(resolver,
        new JCustosAnnotationScanner(), new RestAccessContextFactory(), null, filterAudit);
    try {
      String path = request.path();
      if (path.startsWith("/api/reports/ambiguous")) {
        Method method = AmbiguousHandlers.class.getMethod("purge", RestRequest.class,
            RestResponse.class);
        filter.authorizeAndHandle(request, response, this::handle, method, AmbiguousHandlers.class);
      } else if (path.startsWith("/api/reports/user")) {
        filter.authorizeAndHandle(request, response, this::handle,
            Endpoints.class.getMethod("user", RestRequest.class, RestResponse.class));
      } else if (path.startsWith("/api/reports/failing-handler")) {
        filter.authorizeAndHandle(request, response, (rq, rs) -> {
          handled.incrementAndGet();
          throw new IllegalArgumentException("the handler failed");
        }, Endpoints.class.getMethod("user", RestRequest.class, RestResponse.class));
      } else {
        filter.authorizeAndHandle(request, response, this::handle,
            Endpoints.class.getMethod("throwing", RestRequest.class, RestResponse.class));
      }
    } catch (RuntimeException failure) {
      // the application's generic error mapping
      escaped.set(failure);
      response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
    } catch (NoSuchMethodException missing) {
      throw new AssertionError(missing);
    }
  }

  private void handle(RestRequest request, RestResponse response) {
    handled.incrementAndGet();
    response.status(HttpStatus.NO_CONTENT.code());
  }

  private int get(String path) {
    try {
      return client.send(HttpRequest.newBuilder(server.uri(path)).GET().build(),
          HttpResponse.BodyHandlers.ofString()).statusCode();
    } catch (IOException | InterruptedException failure) {
      throw new AssertionError("the request failed", failure);
    }
  }

  private AccessDenied single() {
    List<AccessDenied> denied = audit.all(AccessDenied.class);
    assertEquals(1, denied.size(), "events: " + audit.events());
    return denied.getFirst();
  }

  // ── fixtures ──

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.METHOD)
  @JCustosAnnotation(ThrowingEvaluator.class)
  public @interface OwnerOnly {
  }

  /** Reads the owner from a store that fails. */
  public static final class ThrowingEvaluator implements AuthorizationEvaluator<OwnerOnly> {
    @Override
    public AuthorizationDecision evaluate(AccessContext context, OwnerOnly annotation) {
      throw new IllegalStateException(SECRET);
    }
  }

  /** The endpoints of the application. */
  public static final class Endpoints {
    @OwnerOnly
    public void throwing(RestRequest request, RestResponse response) {
      response.status(HttpStatus.NO_CONTENT.code());
    }

    @RequiresRole("USER")
    public void user(RestRequest request, RestResponse response) {
      response.status(HttpStatus.NO_CONTENT.code());
    }
  }

  @RequiresRole("A")
  public interface RoleApi {
    void purge(RestRequest request, RestResponse response);
  }

  @RequiresPermission("b")
  public interface PermissionApi {
    void purge(RestRequest request, RestResponse response);
  }

  /** Inherits a role and a permission restriction (SB12). */
  public static final class AmbiguousHandlers implements RoleApi, PermissionApi {
    @Override
    public void purge(RestRequest request, RestResponse response) {
      response.status(HttpStatus.NO_CONTENT.code());
    }
  }

  /** A sink that is down. */
  private static final class ThrowingSink implements JCustosAuditService {
    @Override
    public void publish(AuditEvent event) {
      throw new IllegalStateException("sink down");
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }
}
