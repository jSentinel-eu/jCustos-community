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

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditFieldLimits;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL007 (CWE-770, CWE-779): an anonymous request with a 100 kB path is refused by the real
 * {@link RestAuthenticationFilter}; the {@link AccessDenied} it audits carries the route bounded
 * to {@link AuditFieldLimits#MAX_FIELD_LENGTH} - in the ring buffer of a real
 * {@link CompositeAuditService} and in the real {@link InMemoryAuditEventStore} behind a
 * {@link StoreBackedJCustosAuditService}. Until 00.87.00 both held the whole path. No mocks; the
 * request is a hand-written record.
 */
@DisplayName("REST audit: an over-long request path is bounded in held copies (SL007)")
class RestAuditRouteBoundTest {

  private static final int HUGE = 100 * 1024;

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a 100 kB path reaches ring buffer and store bounded, with the length marker")
  void overLongPathIsBounded() {
    RingBufferAuditSink ring = new RingBufferAuditSink();
    InMemoryAuditEventStore store = new InMemoryAuditEventStore(100);
    JCustosServiceResolver.setJCustosAuditService(new FanOut(
        new CompositeAuditService(ring), new StoreBackedJCustosAuditService(store)));
    String path = "/api/" + "a".repeat(HUGE);

    new RestAuthenticationFilter(request -> Optional.empty())
        .requireAuthenticated(new PathRequest(path), new RestAuditCorrelationTest.RecordingResponse(),
            (request, response) -> { });

    AccessDenied inRing = assertInstanceOf(AccessDenied.class,
        ring.query(AuditQuery.all()).getFirst());
    List<AuditEnvelope> stored = store.query(TenantId.DEFAULT, AuditQuery.all());
    assertEquals(1, stored.size());
    AccessDenied inStore = assertInstanceOf(AccessDenied.class, stored.getFirst().event());
    for (AccessDenied denied : List.of(inRing, inStore)) {
      assertEquals(AuditFieldLimits.MAX_FIELD_LENGTH, denied.route().length());
      assertTrue(denied.route().endsWith(AuditFieldLimits.TRUNCATION_MARKER_PREFIX
          + path.length() + AuditFieldLimits.TRUNCATION_MARKER_SUFFIX), denied.route());
      assertTrue(path.startsWith(denied.route().substring(0, 900)));
    }
  }

  @Test
  @DisplayName("counter-check: an ordinary path is kept as it is")
  void ordinaryPathIsKept() {
    RingBufferAuditSink ring = new RingBufferAuditSink();
    JCustosServiceResolver.setJCustosAuditService(new CompositeAuditService(ring));
    String path = "/api/documents/42";

    new RestAuthenticationFilter(request -> Optional.empty())
        .requireAuthenticated(new PathRequest(path), new RestAuditCorrelationTest.RecordingResponse(),
            (request, response) -> { });

    AccessDenied denied = assertInstanceOf(AccessDenied.class,
        ring.query(AuditQuery.all()).getFirst());
    assertSame(path, denied.route());
  }

  /** Publishes to every real service; queries the first. */
  private record FanOut(JCustosAuditService first, JCustosAuditService second)
      implements JCustosAuditService {

    @Override
    public void publish(AuditEvent event) {
      first.publish(event);
      second.publish(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return new ArrayList<>(first.query(query));
    }
  }

  /** An anonymous request for the given path from a loopback peer. */
  private record PathRequest(String path) implements RestRequest {

    @Override
    public String method() {
      return "GET";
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
      return Optional.of("127.0.0.1");
    }
  }
}
