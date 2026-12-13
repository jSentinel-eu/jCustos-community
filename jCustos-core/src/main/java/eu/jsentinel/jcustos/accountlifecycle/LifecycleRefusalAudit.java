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
package eu.jsentinel.jcustos.accountlifecycle;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The refusal audit of the account-lifecycle services (ER07-B, CWE-778): one event per refused
 * request or verification, bounded like the reset of the credential store (SB23, CWE-779) -
 * per reason at most one event per subject, token and {@link RefusalAuditThrottle#INTERVAL},
 * the counts of at most {@value #MAX_TRACKED_KEYS} keys per reason kept individually and the
 * rest counted in one aggregate event of the reason.
 *
 * <p>Held-back counts are published by the next refusal of the same key, by the first call of
 * {@link #sweepIfDue(Instant)} a second or more after the previous sweep (at most
 * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events), by {@link #publishDue(Instant)} or
 * by {@link #flushAll(Instant)}. Events of the refusal's own key keep the request's correlation
 * id; those of a sweep or of the aggregate carry none ({@link AuditCorrelation#withoutCorrelation}).
 * A sink that throws is logged and never changes the outcome.</p>
 *
 * @param <R> the reason type of the service's rejection event
 */
final class LifecycleRefusalAudit<R extends Enum<R>> implements HasLogger {

  /** Keys - subject and token - whose counts are kept individually per reason. */
  static final int MAX_TRACKED_KEYS = 1024;

  /**
   * Builds the rejection event of a service.
   *
   * @param <R> the reason type
   */
  @FunctionalInterface
  interface EventFactory<R> {
    /**
     * @param at        the time of the event
     * @param reason    the reason
     * @param subjectId the subject, or the empty string
     * @param tokenHash the hash of the token, or the empty string
     * @param refusals  the refusals the event stands for
     * @return the event
     */
    AuditEvent create(Instant at, R reason, String subjectId, String tokenHash, int refusals);
  }

  private final R[] reasons;
  private final Map<R, RefusalAuditThrottle<Key>> throttles;
  private final EventFactory<R> factory;
  private final JCustosAuditService sink;
  private final AtomicReference<Instant> lastSweep = new AtomicReference<>();
  private final AtomicInteger nextSweepStart = new AtomicInteger();

  LifecycleRefusalAudit(Class<R> reasonType, EventFactory<R> factory, JCustosAuditService sink) {
    this.reasons = reasonType.getEnumConstants();
    this.factory = Objects.requireNonNull(factory, "factory");
    this.sink = Objects.requireNonNull(sink, "sink");
    Map<R, RefusalAuditThrottle<Key>> perReason = new EnumMap<>(reasonType);
    for (R reason : reasons) {
      perReason.put(reason,
          new RefusalAuditThrottle<>(RefusalAuditThrottle.INTERVAL, MAX_TRACKED_KEYS));
    }
    this.throttles = perReason;
  }

  /**
   * Counts one refusal and publishes what the throttle of {@code reason} releases.
   *
   * @param now       the time of the refusal
   * @param subjectId the subject, or {@code null}
   * @param tokenHash the hash of the token, or {@code null}
   * @param reason    the reason
   */
  void refused(Instant now, String subjectId, String tokenHash, R reason) {
    Key key = new Key(subjectId == null ? "" : subjectId, tokenHash == null ? "" : tokenHash);
    for (RefusalAuditThrottle.Publication<Key> publication
        : throttles.get(reason).refused(key, now)) {
      switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<Key> ofKey ->
            publish(event(now, reason, ofKey.key(), ofKey.refusals()));
        case RefusalAuditThrottle.Publication.Aggregate<Key> aggregate ->
            publishUncorrelated(event(now, reason, null, aggregate.refusals()));
      }
    }
  }

  /**
   * Publishes the held-back refusals whose second is over, at most once per
   * {@link RefusalAuditThrottle#INTERVAL} - or at once when {@code now} lies before the previous
   * sweep - and at most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events, each sweep
   * starting at the next reason. One call sweeps; concurrent ones skip.
   *
   * @param now the time of the call
   */
  void sweepIfDue(Instant now) {
    Instant last = lastSweep.get();
    boolean due = last == null
        || Duration.between(last, now).compareTo(RefusalAuditThrottle.INTERVAL) >= 0
        || now.isBefore(last);
    if (!due || !lastSweep.compareAndSet(last, now)) {
      return;
    }
    int start = Math.floorMod(nextSweepStart.getAndIncrement(), reasons.length);
    flush(now, false, start, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP);
  }

  /**
   * @param now the time of the call
   * @return the number of events published for the counts whose second is over
   */
  int publishDue(Instant now) {
    return flush(now, false, 0, Integer.MAX_VALUE);
  }

  /**
   * @param now the time of the call
   * @return the number of events published for every held-back count
   */
  int flushAll(Instant now) {
    return flush(now, true, 0, Integer.MAX_VALUE);
  }

  private int flush(Instant now, boolean all, int start, int maxEvents) {
    int published = 0;
    for (int i = 0; i < reasons.length && (all || published < maxEvents); i++) {
      R reason = reasons[(start + i) % reasons.length];
      RefusalAuditThrottle<Key> throttle = throttles.get(reason);
      List<RefusalAuditThrottle.Publication<Key>> publications = all
          ? throttle.flushAll(now)
          : throttle.flushDue(now, maxEvents - published);
      List<AuditEvent> events = new ArrayList<>(publications.size());
      for (RefusalAuditThrottle.Publication<Key> publication : publications) {
        Key key = publication instanceof RefusalAuditThrottle.Publication.OfKey<Key> ofKey
            ? ofKey.key() : null;
        events.add(event(now, reason, key, publication.refusals()));
      }
      events.forEach(this::publishUncorrelated);
      published += publications.size();
    }
    return published;
  }

  private AuditEvent event(Instant now, R reason, Key key, int refusals) {
    return key == null
        ? factory.create(now, reason, "", "", refusals)
        : factory.create(now, reason, key.subjectId(), key.tokenHash(), refusals);
  }

  private void publishUncorrelated(AuditEvent event) {
    AuditCorrelation.withoutCorrelation(() -> {
      publish(event);
      return null;
    });
  }

  private void publish(AuditEvent event) {
    try {
      sink.publish(event);
    } catch (RuntimeException failure) {
      logger().warn("accountlifecycle/refusal-audit-failed: the audit event {} could not be"
          + " published: {}", event.getClass().getSimpleName(), failure.getClass().getName());
    }
  }

  /** Subject and token a refusal is counted under; empty strings for none. */
  private record Key(String subjectId, String tokenHash) {
  }
}
