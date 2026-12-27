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
package eu.jsentinel.jcustos.demo.app.security.services;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.LoggingAuditSink;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;

import java.util.List;

/**
 * Demo {@link JCustosAuditService} that swaps the framework's default
 * ring-buffer service for the V00.70 Phase-2
 * {@link StoreBackedJCustosAuditService} so audit events flow through
 * the {@link AuditEventStore} SPI — the same path a production
 * deployment with a persistent store (e.g. Eclipse-Store) would take.
 * <p>
 * Composition:
 * <ul>
 *   <li>{@link InMemoryAuditEventStore} — the persistent in-memory
 *       backing store wired into {@link StoreBackedJCustosAuditService}.</li>
 *   <li>{@link LoggingAuditSink} — a side-channel that mirrors every
 *       event to {@code java.util.logging}, matching the visibility
 *       of the framework default.</li>
 * </ul>
 *
 * <p>The default constructor bounds the {@link InMemoryAuditEventStore}
 * to {@value #DEMO_CAPACITY} envelopes (SB66): many audit events can be
 * triggered without a login, and an unbounded in-memory store would keep
 * every one of them on the heap. When the bound is reached the store
 * evicts the oldest envelope, counts it and logs
 * {@code audit/in-memory-store-evicting}. Applications that copy this
 * class and need a complete trail inject a persistent store (e.g.
 * Eclipse-Store) and schedule its {@code purgeOlderThan(...)}.
 *
 * <p>Registered via {@code META-INF/services/eu.jsentinel.jcustos.audit.JCustosAuditService}.
 * The demo's bootstrap deliberately calls no {@code .audit(...)}, so this registration is the
 * audit service in effect (SL068); a selection method there would displace it, which the DX
 * bootstrap reports as {@code audit/registered-service-displaced} since 00.87.00.
 */
public final class DemoCompositeAuditService implements JCustosAuditService {

  private final StoreBackedJCustosAuditService persistentDelegate;
  private final LoggingAuditSink loggingSink;
  private final AuditEventStore store;

  /** Capacity of the in-memory store the default constructor builds (SB66). */
  public static final int DEMO_CAPACITY = 10_000;

  public DemoCompositeAuditService() {
    this(new InMemoryAuditEventStore(DEMO_CAPACITY));
  }

  public DemoCompositeAuditService(AuditEventStore store) {
    this.store = store;
    this.persistentDelegate = new StoreBackedJCustosAuditService(store);
    this.loggingSink = new LoggingAuditSink();
  }

  @Override
  public void publish(AuditEvent event) {
    if (event == null) {
      return;
    }
    persistentDelegate.publish(event);
    try {
      loggingSink.accept(event);
    } catch (RuntimeException ignored) {
      // logging side-channel failure must never break the security flow
    }
  }

  @Override
  public List<AuditEvent> query(AuditQuery query) {
    return persistentDelegate.query(query);
  }

  /** Exposed so tests can verify direct store interaction without going through query. */
  public AuditEventStore store() {
    return store;
  }
}
