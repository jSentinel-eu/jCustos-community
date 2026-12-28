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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;

import java.time.Duration;
import java.time.Instant;

/**
 * SL012 (CWE-307, CWE-770): the signal of the in-memory login tables that their bound evicted a
 * counter that still held failures or a lockout level. Such an eviction hands the key a fresh
 * counter - the throttle forgets attempts it has seen -, so it is never silent:
 *
 * <ul>
 *   <li>every such eviction is counted ({@link #count()});</li>
 *   <li>{@value #CODE} is logged as WARN at most once per {@link #WARNING_INTERVAL}, with the
 *       number of such evictions so far and no key - the keys are user names and addresses;</li>
 *   <li>the evictions are audited as {@link eu.jsentinel.jcustos.audit.RateLimitExceeded} with
 *       the scope {@link LoginAttemptPolicy#AUDIT_SCOPE_COUNTER_EVICTED}, bundled through the
 *       owner's {@link LoginRefusalAudit}.</li>
 * </ul>
 *
 * <p>The owner calls {@link #evicted()} while it holds its lock - from the eviction listener of
 * its table - and {@link #report(Instant)} after it has left it, so neither the log nor the audit
 * sink runs while a login table is locked.</p>
 */
final class CounterEvictionSignal implements HasLogger {

  /** Code of the WARN line. */
  static final String CODE = "bruteforce/counter-evicted";

  /** At most one WARN line per this interval. */
  static final Duration WARNING_INTERVAL = Duration.ofMinutes(1);

  private final int maxEntries;
  private final LoginRefusalAudit audit;
  private final LoginRefusalAudit.Key auditKey;
  private long evictions;
  private long pending;
  private Instant lastWarning;

  /**
   * @param maxEntries bound of the owner's tables, reported in the log line and the audit event
   * @param audit      the owner's bundled refusal audit
   */
  CounterEvictionSignal(int maxEntries, LoginRefusalAudit audit) {
    this.maxEntries = maxEntries;
    this.audit = audit;
    this.auditKey = new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_COUNTER_EVICTED,
        "", "", maxEntries, RefusalAuditThrottle.INTERVAL);
  }

  /** Counts one eviction of a counter that carried information. */
  synchronized void evicted() {
    evictions++;
    pending++;
  }

  /** @return evictions of counters that carried information, since the owner was built */
  synchronized long count() {
    return evictions;
  }

  /**
   * Logs and audits the evictions counted since the last call; call it after the owner's lock is
   * left.
   */
  void report(Instant now) {
    long toAudit;
    long soFar;
    boolean warn;
    synchronized (this) {
      if (pending == 0) {
        return;
      }
      toAudit = pending;
      pending = 0;
      soFar = evictions;
      warn = lastWarning == null
          || now.isBefore(lastWarning)
          || !now.isBefore(lastWarning.plus(WARNING_INTERVAL));
      if (warn) {
        lastWarning = now;
      }
    }
    if (warn) {
      logger().warn("{}: the {} tracked login keys were full and a counter that still held"
          + " failures or a lockout level was evicted to make room; its key starts afresh ({} so"
          + " far).", CODE, maxEntries, soFar);
    }
    for (long i = 0; i < toAudit; i++) {
      audit.refused(auditKey, now);
    }
    audit.sweepIfDue(now);
  }
}
