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
package eu.jsentinel.jcustos.net.vaadin;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.flow.server.VaadinServletRequest;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.rest.RestAuditCorrelation;
import eu.jsentinel.jcustos.rest.RestAuthenticationFilter;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRequestEvent;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC087 (CWE-488, CWE-778): Vaadin and REST share one worker thread. A Vaadin request refused by
 * an interceptor after {@link VaadinAuditCorrelation} leaves its scope open - {@code requestEnd}
 * never comes. The REST request that the thread serves next must audit under an id of its own,
 * not under the refused request's. Runs in the surefire execution {@code vaadin-and-rest-in-one-jvm}
 * (jCustos-rest on the class path). No mocks: the servlet request is a JDK proxy over a real
 * attribute map, the audit trail the real store-backed service.
 */
@DisplayName("SC087 - a REST request never carries the correlation id of an orphaned Vaadin request")
class VaadinRestCorrelationIsolationTest {

  private final InMemoryAuditEventStore store = new InMemoryAuditEventStore();

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new StoreBackedJCustosAuditService(store));
  }

  @AfterEach
  void stop() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("refused Vaadin request, then a REST request without credentials on the same thread: AccessDenied carries its own id")
  void restRequestAfterARefusedVaadinRequest() {
    VaadinServletRequest vaadinRequest = vaadinRequest(new HashMap<>());
    new VaadinAuditCorrelation().requestStart(vaadinRequest, null);
    // an interceptor after VaadinAuditCorrelation throws here; Vaadin never calls requestEnd
    String refused = AuditCorrelation.current().orElseThrow();

    RecordingResponse response = new RecordingResponse();
    new RestAuthenticationFilter(request -> Optional.empty())
        .requireAuthenticated(new ProbeRequest(), response, (rq, rs) -> { });

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    AuditEnvelope denied = single();
    assertInstanceOf(AccessDenied.class, denied.event());
    assertNotEquals(refused, denied.correlationId(),
        "the probe of another client must not be filed under the refused request's id");
    assertTrue(AuditEnvelope.isValidCorrelationId(denied.correlationId()), denied.correlationId());
    assertEquals(Optional.of(refused), AuditCorrelation.current(),
        "without the request listener the Vaadin scope is left to the RF01 fallback");
  }

  @Test
  @DisplayName("with the request listener the refused request's scope ends with the servlet request; the REST request audits under its own id")
  void requestListenerEndsTheScopeBeforeTheRestRequest() {
    Map<String, Object> attributes = new HashMap<>();
    VaadinServletRequest vaadinRequest = vaadinRequest(attributes);
    ServletRequestEvent event = new ServletRequestEvent(servletContext(), vaadinRequest);
    VaadinAuditCorrelationRequestListener listener = new VaadinAuditCorrelationRequestListener();
    listener.requestInitialized(event);
    new VaadinAuditCorrelation().requestStart(vaadinRequest, null);
    String refused = AuditCorrelation.current().orElseThrow();
    listener.requestDestroyed(event);
    assertEquals(Optional.empty(), AuditCorrelation.current());

    new RestAuthenticationFilter(request -> Optional.empty())
        .requireAuthenticated(new ProbeRequest(), new RecordingResponse(), (rq, rs) -> { });

    assertNotEquals(refused, single().correlationId());
    assertEquals(Optional.empty(), AuditCorrelation.current(), "the thread is clean afterwards");
  }

  @Test
  @DisplayName("control: an application scope around the REST request is still taken over")
  void applicationScopeIsTakenOver() {
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open("app-outer-1")) {
      new RestAuthenticationFilter(request -> Optional.empty())
          .requireAuthenticated(new ProbeRequest(), new RecordingResponse(), (rq, rs) -> { });
    }
    assertEquals("app-outer-1", single().correlationId());
  }

  @Test
  @DisplayName("control: a router that wraps the filters in RestAuditCorrelation.run gives every event of the request one id")
  void restScopeIsTakenOver() {
    ProbeRequest probe = new ProbeRequest();
    RestAuditCorrelation.run(probe, () -> {
      RestAuthenticationFilter filter = new RestAuthenticationFilter(request -> Optional.empty());
      filter.requireAuthenticated(probe, new RecordingResponse(), (rq, rs) -> { });
      filter.requireAuthenticated(probe, new RecordingResponse(), (rq, rs) -> { });
    });
    List<AuditEnvelope> envelopes = store.query(TenantId.DEFAULT, AuditQuery.all());
    assertTrue(envelopes.size() >= 1, envelopes.toString());
    assertEquals(1, envelopes.stream().map(AuditEnvelope::correlationId).distinct().count(),
        envelopes.toString());
  }

  // ── support ──

  private AuditEnvelope single() {
    List<AuditEnvelope> envelopes = store.query(TenantId.DEFAULT, AuditQuery.all());
    assertEquals(1, envelopes.size(), envelopes.toString());
    return envelopes.getFirst();
  }

  /** A Vaadin servlet request over a JDK proxy with a real attribute map; peer 198.51.100.7. */
  private static VaadinServletRequest vaadinRequest(Map<String, Object> attributes) {
    HttpServletRequest http = (HttpServletRequest) Proxy.newProxyInstance(
        HttpServletRequest.class.getClassLoader(), new Class<?>[] {HttpServletRequest.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "getAttribute" -> attributes.get((String) args[0]);
          case "setAttribute" -> {
            attributes.put((String) args[0], args[1]);
            yield null;
          }
          case "removeAttribute" -> {
            attributes.remove((String) args[0]);
            yield null;
          }
          case "getAttributeNames" -> Collections.enumeration(attributes.keySet());
          case "getRemoteAddr" -> "198.51.100.7";
          case "getHeaders" -> Collections.emptyEnumeration();
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "ProxyHttpServletRequest";
          default -> null;
        });
    return new VaadinServletRequest(http, null);
  }

  private static ServletContext servletContext() {
    return (ServletContext) Proxy.newProxyInstance(ServletContext.class.getClassLoader(),
        new Class<?>[] {ServletContext.class}, (proxy, method, args) -> switch (method.getName()) {
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "ProxyServletContext";
          default -> null;
        });
  }

  /** A REST request of another client without credentials: GET /api/admin/users from 203.0.113.99. */
  private static final class ProbeRequest implements RestRequest {
    @Override
    public String method() {
      return "GET";
    }

    @Override
    public String path() {
      return "/api/admin/users";
    }

    @Override
    public Map<String, String> headers() {
      return Map.of();
    }

    @Override
    public Map<String, String> queryParameters() {
      return Map.of();
    }

    @Override
    public Optional<String> remoteAddress() {
      return Optional.of("203.0.113.99");
    }
  }

  private static final class RecordingResponse implements RestResponse {
    int status = HttpStatus.OK.code();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      // not inspected
    }

    @Override
    public void header(String name, String value) {
      // not inspected
    }
  }
}
