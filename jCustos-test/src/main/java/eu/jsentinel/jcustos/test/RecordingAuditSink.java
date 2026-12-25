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
package eu.jsentinel.jcustos.test;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Captures every published {@link AuditEvent} into a list for later
 * inspection. Use the typed accessors {@link #single(Class)} /
 * {@link #all(Class)} to assert on specific event types without
 * casting.
 * <p>
 * Thread-safe (ER49): events may be published from several threads while
 * a test reads them. The events are held in a
 * {@link CopyOnWriteArrayList}; {@link #events()} and
 * {@link #query(AuditQuery)} return a read-only live view of it whose
 * iterators and streams work on the state at the moment they were
 * created, so reading never throws a
 * {@link java.util.ConcurrentModificationException}. Events published by
 * one thread appear in the order of publication. Every publication copies
 * the list, which is cheap for the event counts of a test but makes the
 * sink unsuitable as a production audit service.
 */
public final class RecordingAuditSink implements JCustosAuditService {

  private final List<AuditEvent> events = new CopyOnWriteArrayList<>();
  /** {@link AuditTenant#current()} at each publication, by event identity (SC022). */
  private final Map<AuditEvent, Optional<TenantId>> tenants =
      Collections.synchronizedMap(new IdentityHashMap<>());

  /** Creates an empty recording sink. */
  public RecordingAuditSink() {
  }

  @Override
  public void publish(AuditEvent event) {
    tenants.put(event, AuditTenant.current());
    events.add(event);
  }

  /**
   * Returns the {@link AuditTenant} scope that was current when {@code event} was published, so
   * that a test can pin the tenant a producer publishes its records for (SC022).
   *
   * @param event a recorded event, compared by identity
   * @return the tenant of the scope, or empty when the event was published outside a scope
   * @throws AssertionError when {@code event} was not recorded by this sink
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<TenantId> tenantOf(AuditEvent event) {
    Optional<TenantId> tenant = tenants.get(event);
    if (tenant == null) {
      throw new AssertionError("not recorded by this sink: " + event);
    }
    return tenant;
  }

  @Override
  public List<AuditEvent> query(AuditQuery query) {
    return Collections.unmodifiableList(events);
  }

  /**
   * Returns every recorded event in publication order.
   *
   * @return read-only live view of all events; iterating it works on a
   *     snapshot
   */
  public List<AuditEvent> events() {
    return Collections.unmodifiableList(events);
  }

  /**
   * Returns every recorded event of the given type, in publication
   * order.
   *
   * @param type event type filter
   * @param <T>  event type
   * @return read-only list of matching events
   */
  public <T extends AuditEvent> List<T> all(Class<T> type) {
    return events.stream()
        .filter(type::isInstance)
        .map(type::cast)
        .toList();
  }

  /**
   * Returns the single event of the given type. Throws an
   * {@link AssertionError} when zero or more than one event of that
   * type was recorded.
   *
   * @param type event type filter
   * @param <T>  event type
   * @return the matching event
   */
  public <T extends AuditEvent> T single(Class<T> type) {
    List<AuditEvent> recorded = List.copyOf(events);
    List<T> matching = recorded.stream()
        .filter(type::isInstance)
        .map(type::cast)
        .toList();
    if (matching.size() != 1) {
      throw new AssertionError(
          "expected exactly one " + type.getSimpleName()
              + " event, got " + matching.size() + "; recorded: " + recorded);
    }
    return matching.getFirst();
  }

  /** Drops every recorded event. */
  public void clear() {
    events.clear();
    tenants.clear();
  }
}
