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
package eu.jsentinel.jcustos.audit;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import org.slf4j.Logger;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * Bounded in-memory ring buffer of {@link AuditEvent}s. New events are
 * appended at the tail; when the configured {@link #capacity()} is reached
 * the oldest event is dropped.
 * <p>
 * Intended to back the Vaadin {@code /audit}-route with a recent-events
 * view without paying for a persistent backend. The buffer is <em>not</em> an
 * audit trail: it lives in memory, is gone after a restart, and any client can
 * fill it without signing in - every refused login or request adds an event.
 * Combine it with a durable sink (a {@link LoggingAuditSink} with {@code INFO}
 * enabled, a store-backed audit service, a SIEM) inside a
 * {@link CompositeAuditService}; the DX bootstrap reports a composition without
 * one as {@code audit/volatile-only}.
 * <p>
 * SL008 (CWE-778, CWE-770, since 00.87.00):
 * <ul>
 *   <li><strong>Privileged events are kept apart.</strong> Administrative changes -
 *       {@link RoleAssigned}, {@link RoleRevoked}, {@link UserCreated},
 *       {@link UserDeleted}, {@link BootstrapAdminCreated}, {@link BootstrapStateReset},
 *       {@link CredentialStatusChanged} and, since SL073, {@link ApiKeyIssued} and
 *       {@link ApiKeyRevoked}, since SL037 {@link CredentialMassStatusChanged}
 *       ({@link #isPrivileged(AuditEvent)}) - go into
 *       a second buffer of {@link #privilegedCapacity()} slots, so request-driven noise
 *       cannot push them out. {@link #query(AuditQuery)} merges both buffers in the
 *       order the events arrived, oldest first, as before. {@link SessionInvalidated}
 *       stays in the general buffer: every sign-in rotates the session, so a signed-in
 *       client could otherwise flush the privileged buffer (decision SL008-D1).</li>
 *   <li><strong>Eviction is counted.</strong> {@link #evictedCount()} and
 *       {@link #evictedUpTo()} tell how many events were dropped and up to which event
 *       time, so a view can say "n older events discarded". The first eviction, and from
 *       then on at most one a minute, is logged at {@code WARN} as
 *       {@code audit/ring-buffer-evicting}, with counts only and no field value.</li>
 * </ul>
 * Until then a single buffer held every event, and 256 refused logins removed an
 * earlier {@code RoleAssigned} from the view without a trace.
 * <p>
 * Thread-safe via intrinsic locking on the internal buffer.
 */
public final class RingBufferAuditSink implements AuditSink, HasLogger {

  /** Default capacity if no explicit size is configured. */
  public static final int DEFAULT_CAPACITY = 256;

  /**
   * Default number of slots for privileged events ({@link #isPrivileged(AuditEvent)}),
   * kept apart from {@link #capacity()} (SL008).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int DEFAULT_PRIVILEGED_CAPACITY = 256;

  /**
   * Code of the {@code WARN} line written when the buffer starts to evict events (SL008).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String EVICTING_CODE = "audit/ring-buffer-evicting";

  /** Shortest interval between two {@value #EVICTING_CODE} lines. */
  static final Duration EVICTION_WARNING_INTERVAL = Duration.ofMinutes(1);

  /** An event with the order in which it arrived, so both buffers merge as one. */
  private record Entry(long sequence, AuditEvent event) {
  }

  private final int capacity;
  private final int privilegedCapacity;
  /** Guards both buffers, the sequence and the eviction state. */
  private final Object lock = new Object();
  private final Deque<Entry> buffer;
  private final Deque<Entry> privileged;
  private final RateLimitedWarning evictionWarning;
  /** Test seam: the logger of the eviction warning; {@code null} for the framework logger. */
  private final Logger warningLogger;
  private long sequence;
  private long evicted;
  private Instant evictedUpTo;

  /** Builds a ring buffer with {@link #DEFAULT_CAPACITY} slots. */
  public RingBufferAuditSink() {
    this(DEFAULT_CAPACITY);
  }

  /**
   * Builds a ring buffer with {@code capacity} slots for ordinary events and
   * {@link #DEFAULT_PRIVILEGED_CAPACITY} slots for privileged ones.
   *
   * @param capacity maximum retained ordinary events; must be ≥ 1
   */
  public RingBufferAuditSink(int capacity) {
    this(capacity, DEFAULT_PRIVILEGED_CAPACITY);
  }

  /**
   * Builds a ring buffer with separate capacities for ordinary and privileged events (SL008).
   *
   * @param capacity           maximum retained ordinary events; must be ≥ 1
   * @param privilegedCapacity maximum retained privileged events
   *                           ({@link #isPrivileged(AuditEvent)}); must be ≥ 1
   * @since 00.87.00
   */
  public RingBufferAuditSink(int capacity, int privilegedCapacity) {
    this(capacity, privilegedCapacity, System::nanoTime, null);
  }

  /**
   * Test seam (SL008): as the public constructor, on the given monotonic clock, warning
   * through {@code warningLogger} ({@code null} for the framework logger).
   */
  RingBufferAuditSink(int capacity, int privilegedCapacity, LongSupplier nanoTime,
                      Logger warningLogger) {
    if (capacity < 1) {
      throw new IllegalArgumentException("capacity must be >= 1");
    }
    if (privilegedCapacity < 1) {
      throw new IllegalArgumentException("privilegedCapacity must be >= 1");
    }
    this.capacity = capacity;
    this.privilegedCapacity = privilegedCapacity;
    this.buffer = new ArrayDeque<>(capacity);
    this.privileged = new ArrayDeque<>(Math.min(privilegedCapacity, DEFAULT_PRIVILEGED_CAPACITY));
    this.evictionWarning = new RateLimitedWarning(EVICTION_WARNING_INTERVAL,
        Objects.requireNonNull(nanoTime, "nanoTime"));
    this.warningLogger = warningLogger;
  }

  /**
   * Tells whether an event is kept in the privileged buffer (SL008): an administrative
   * change that no client can trigger without signing in.
   *
   * @param event the event; non-null
   * @return {@code true} for {@link RoleAssigned}, {@link RoleRevoked}, {@link UserCreated},
   *     {@link UserDeleted}, {@link BootstrapAdminCreated}, {@link BootstrapStateReset},
   *     {@link CredentialStatusChanged}, {@link ApiKeyIssued} and {@link ApiKeyRevoked}
   *     (SL073) and {@link CredentialMassStatusChanged} (SL037)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static boolean isPrivileged(AuditEvent event) {
    Objects.requireNonNull(event, "event");
    return event instanceof RoleAssigned || event instanceof RoleRevoked
        || event instanceof UserCreated || event instanceof UserDeleted
        || event instanceof BootstrapAdminCreated || event instanceof BootstrapStateReset
        || event instanceof CredentialStatusChanged || event instanceof CredentialMassStatusChanged
        || event instanceof ApiKeyIssued || event instanceof ApiKeyRevoked;
  }

  /** Returns the configured maximum number of retained ordinary events. */
  public int capacity() {
    return capacity;
  }

  /**
   * Returns the configured maximum number of retained privileged events (SL008).
   *
   * @return the capacity of the privileged buffer
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int privilegedCapacity() {
    return privilegedCapacity;
  }

  /** Returns the current number of retained events, privileged ones included. */
  public int size() {
    synchronized (lock) {
      return buffer.size() + privileged.size();
    }
  }

  /**
   * Number of events dropped because their buffer was full (SL008), since construction or
   * the last {@link #clear()}. Events removed by {@link #clear()} are not counted.
   *
   * @return the number of evicted events, {@code 0} if none
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public long evictedCount() {
    synchronized (lock) {
      return evicted;
    }
  }

  /**
   * The latest {@linkplain AuditEvent#timestamp() event time} among the evicted events
   * (SL008): the view is incomplete up to this instant.
   *
   * @return the latest timestamp of an evicted event; empty while nothing was evicted
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<Instant> evictedUpTo() {
    synchronized (lock) {
      return Optional.ofNullable(evictedUpTo);
    }
  }

  @Override
  public void accept(AuditEvent event) {
    Objects.requireNonNull(event, "event");
    boolean evictedNow;
    synchronized (lock) {
      boolean isPrivileged = isPrivileged(event);
      Deque<Entry> target = isPrivileged ? privileged : buffer;
      int limit = isPrivileged ? privilegedCapacity : capacity;
      evictedNow = target.size() == limit;
      if (evictedNow) {
        Instant dropped = target.removeFirst().event().timestamp();
        evicted++;
        if (evictedUpTo == null || dropped.isAfter(evictedUpTo)) {
          evictedUpTo = dropped;
        }
      }
      target.addLast(new Entry(sequence++, event));
    }
    if (evictedNow) {
      // outside the lock: a slow appender must not hold up the publishers
      evictionWarning.occurred(ignored -> warnEviction());
    }
  }

  private void warnEviction() {
    long count = evictedCount();
    Logger target = warningLogger == null ? logger() : warningLogger;
    target.warn("{}: the audit ring buffer is full ({} ordinary, {} privileged slots) and "
            + "drops its oldest events ({} evicted so far); the buffer is no audit trail - "
            + "keep a durable sink (.logging() with INFO enabled, or .storeBacked(...))",
        EVICTING_CODE, capacity, privilegedCapacity, count);
  }

  /**
   * Returns a snapshot of retained events that match {@code query},
   * oldest first - in the order they arrived, privileged and ordinary
   * events merged.
   *
   * @param query filter, never {@code null}
   * @return defensive copy of matching events
   */
  public List<AuditEvent> query(AuditQuery query) {
    Objects.requireNonNull(query, "query");
    List<Entry> snapshot;
    synchronized (lock) {
      snapshot = merged();
    }
    List<AuditEvent> result = new ArrayList<>();
    int limit = query.limit();
    for (Entry entry : snapshot) {
      if (!query.matches(entry.event())) {
        continue;
      }
      result.add(entry.event());
      if (limit > 0 && result.size() >= limit) {
        break;
      }
    }
    return result;
  }

  /** Both buffers merged by arrival; called under {@link #lock}. */
  private List<Entry> merged() {
    List<Entry> out = new ArrayList<>(buffer.size() + privileged.size());
    Iterator<Entry> ordinary = buffer.iterator();
    Iterator<Entry> admin = privileged.iterator();
    Entry nextOrdinary = ordinary.hasNext() ? ordinary.next() : null;
    Entry nextAdmin = admin.hasNext() ? admin.next() : null;
    while (nextOrdinary != null || nextAdmin != null) {
      if (nextAdmin == null
          || (nextOrdinary != null && nextOrdinary.sequence() < nextAdmin.sequence())) {
        out.add(nextOrdinary);
        nextOrdinary = ordinary.hasNext() ? ordinary.next() : null;
      } else {
        out.add(nextAdmin);
        nextAdmin = admin.hasNext() ? admin.next() : null;
      }
    }
    return out;
  }

  /** Drops every retained event and resets {@link #evictedCount()} and {@link #evictedUpTo()}. */
  public void clear() {
    synchronized (lock) {
      buffer.clear();
      privileged.clear();
      evicted = 0L;
      evictedUpTo = null;
    }
  }
}
