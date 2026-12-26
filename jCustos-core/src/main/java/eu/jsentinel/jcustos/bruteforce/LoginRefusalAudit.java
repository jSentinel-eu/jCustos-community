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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;

/**
 * The bundled audit of the attempts a shipped login policy refuses before the credential check,
 * and of the failures a policy or store could not count (SL018, CWE-778): every refusal is
 * passed to a {@link RefusalAuditThrottle}, and what it releases is published as
 * {@link eu.jsentinel.jcustos.audit.RateLimitExceeded} through
 * {@link LoginFailureAudit#publishRefused}, so a sink that fails never changes the decision. At
 * most one event per key and {@link RefusalAuditThrottle#INTERVAL}, each carrying the number of
 * refusals it stands for; held-back counts are published by the key's next refusal, by the sweep
 * that every {@link #sweepIfDue(Instant)} call runs at most once an interval (at most
 * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events) and by {@link #flushAll(Instant)}.
 *
 * <p>The caller passes refusals after it has left its own lock: the audit sink is never called
 * while a login table is locked.</p>
 */
final class LoginRefusalAudit {

  /**
   * What a refusal is counted under. The limit and window travel with the key, so that a
   * held-back count is published with the threshold and window of the counter that refused.
   *
   * @param scope   one of the {@code AUDIT_SCOPE_*} constants of {@link LoginAttemptPolicy}
   * @param tenant  the tenant text of the counter, empty for counters of no tenant
   * @param subject canonical user name, address bucket, or empty
   * @param limit   threshold or bound of the refusing counter; positive
   * @param window  window of the refusing counter; positive
   */
  record Key(String scope, String tenant, String subject, int limit, Duration window) {

    /** Validates the components. */
    Key {
      requireNonNull(scope, "scope");
      requireNonNull(tenant, "tenant");
      requireNonNull(subject, "subject");
      requireNonNull(window, "window");
    }
  }

  private final JCustosAuditService auditService;
  private final RefusalAuditThrottle<Key> throttle = new RefusalAuditThrottle<>();
  /** Limit and window of the aggregate events of untracked keys. */
  private final int aggregateLimit;
  private final Duration aggregateWindow;
  /** When the last sweep ran; {@code null} before the first. */
  private final AtomicReference<Instant> lastSweep = new AtomicReference<>();

  /**
   * @param auditService    the producer's audit service, or {@code null} for the registered one
   * @param aggregateLimit  limit of an aggregate event; positive
   * @param aggregateWindow window of an aggregate event; positive
   */
  LoginRefusalAudit(JCustosAuditService auditService, int aggregateLimit,
                    Duration aggregateWindow) {
    this.auditService = auditService;
    this.aggregateLimit = aggregateLimit;
    this.aggregateWindow = requireNonNull(aggregateWindow, "aggregateWindow");
  }

  /** Counts one refusal of {@code key} and publishes what the throttle releases. */
  void refused(Key key, Instant now) {
    publish(now, throttle.refused(key, now));
  }

  /**
   * Publishes the held-back counts that are due, at most once per
   * {@link RefusalAuditThrottle#INTERVAL} and at most
   * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events - call it after the refusal of the
   * current request, so that the refusal publishes its own key's count first.
   */
  void sweepIfDue(Instant now) {
    Instant last = lastSweep.get();
    boolean due = last == null
        || now.isBefore(last)
        || !now.isBefore(last.plus(RefusalAuditThrottle.INTERVAL));
    if (due && lastSweep.compareAndSet(last, now)) {
      publish(now, throttle.flushDue(now, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP));
    }
  }

  /**
   * Publishes every count still held back, due or not - for a producer that shuts down.
   *
   * @return the number of events published
   */
  int flushAll(Instant now) {
    List<RefusalAuditThrottle.Publication<Key>> publications = throttle.flushAll(now);
    publish(now, publications);
    return publications.size();
  }

  /** @return refusals counted but not yet published - for tests */
  long pendingRefusals() {
    return throttle.pendingRefusals();
  }

  private void publish(Instant at, List<RefusalAuditThrottle.Publication<Key>> publications) {
    for (RefusalAuditThrottle.Publication<Key> publication : publications) {
      switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<Key> ofKey -> {
          Key key = ofKey.key();
          LoginFailureAudit.publishRefused(auditService, at, key.scope(), key.subject(),
              key.limit(), key.window(), ofKey.refusals());
        }
        case RefusalAuditThrottle.Publication.Aggregate<Key> aggregate ->
            LoginFailureAudit.publishRefused(auditService, at,
                LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT, "", aggregateLimit, aggregateWindow,
                aggregate.refusals());
      }
    }
  }
}
