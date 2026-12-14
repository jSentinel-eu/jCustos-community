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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * In-memory {@link AuthenticationAssuranceStore} (00.86.00, S2b): one lock per store, bounded to
 * a number of sessions (CWE-770). Every operation runs under the lock, so each change is one
 * atomic read-modify-write. The assurances live as long as the process; a deployment with
 * several nodes needs session affinity (open point 14).
 *
 * <p><strong>Age bound (RF02).</strong> A full store first drops the assurances that have not
 * changed within its maximum session lifetime - {@link #DEFAULT_MAX_SESSION_LIFETIME} unless
 * {@link #InMemoryAuthenticationAssuranceStore(int, Duration)} names another - and refuses the
 * new session only when it is still full. Until the exit review of 00.86.00 a full store
 * refused every new session for good, because nothing in the REST path removed an assurance;
 * after the bound of sessions every second-factor sign-in failed until a restart. The scan
 * runs only when the store is full, and not again before the oldest remaining assurance can
 * have aged out, so a caller that hammers a full store does not buy a scan per call.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class InMemoryAuthenticationAssuranceStore implements AuthenticationAssuranceStore {

  /** Diagnostic namespace of the capacity code. */
  public static final String CAPACITY_NAMESPACE = "assurance/assurance-store";

  private final Map<SessionId, AuthenticationAssurance> assurances = new HashMap<>();
  private final int maxEntries;
  private final Duration maxSessionLifetime;
  /**
   * No assurance can have aged out before this instant, as far as the last scan of a full store
   * saw, moved earlier by every later change; {@code null} until the first scan and after a scan
   * that kept nothing. {@link #remove}, {@link #removeAllFor}, {@link #purgeUpdatedBefore} and
   * {@link #rekey} leave it as it is: removing entries can only make it conservative (the next
   * scan may come earlier than needed), never skip a scan that would drop something.
   */
  private Instant noStaleBefore;

  /**
   * Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} sessions, with the
   * {@link #DEFAULT_MAX_SESSION_LIFETIME}.
   */
  public InMemoryAuthenticationAssuranceStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * Bounded to {@code maxEntries} sessions, with the {@link #DEFAULT_MAX_SESSION_LIFETIME}.
   *
   * @param maxEntries upper bound on the stored sessions; at least 1
   */
  public InMemoryAuthenticationAssuranceStore(int maxEntries) {
    this(maxEntries, DEFAULT_MAX_SESSION_LIFETIME);
  }

  /**
   * Bounded to {@code maxEntries} sessions; when full, the store drops the assurances that have
   * not changed within {@code maxSessionLifetime} before it refuses a new session (RF02).
   *
   * @param maxEntries         upper bound on the stored sessions; at least 1
   * @param maxSessionLifetime the longest (absolute) lifetime of a session of the application;
   *                           positive
   * @since 00.86.00
   */
  public InMemoryAuthenticationAssuranceStore(int maxEntries, Duration maxSessionLifetime) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.maxSessionLifetime = requirePositiveLifetime(maxSessionLifetime);
  }

  /**
   * Checks a maximum session lifetime.
   *
   * @param lifetime the lifetime
   * @return {@code lifetime}
   * @throws NullPointerException     when it is {@code null}
   * @throws IllegalArgumentException when it is zero or negative
   */
  static Duration requirePositiveLifetime(Duration lifetime) {
    Objects.requireNonNull(lifetime, "maxSessionLifetime must not be null");
    if (lifetime.isZero() || lifetime.isNegative()) {
      throw new IllegalArgumentException("maxSessionLifetime must be positive: " + lifetime);
    }
    return lifetime;
  }

  /** @return the maximum session lifetime of the age bound */
  public Duration maxSessionLifetime() {
    return maxSessionLifetime;
  }

  @Override
  public synchronized Optional<AuthenticationAssurance> find(SessionId sessionId) {
    return Optional.ofNullable(assurances.get(
        Objects.requireNonNull(sessionId, "sessionId must not be null")));
  }

  @Override
  public synchronized Result<AuthenticationAssurance, AssuranceStoreRefusal> recordProof(
      SessionId sessionId, TenantId tenant, SubjectId subject, AuthenticationProof proof,
      Instant now) {
    Objects.requireNonNull(sessionId, "sessionId must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(proof, "proof must not be null");
    Objects.requireNonNull(now, "now must not be null");
    AuthenticationAssurance current = assurances.get(sessionId);
    if (current == null) {
      if (assurances.size() >= maxEntries) {
        dropStale(now);
      }
      if (assurances.size() >= maxEntries) {
        return Result.failure(new AssuranceStoreRefusal.CapacityExceeded(
            CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE)));
      }
      AuthenticationAssurance first =
          AuthenticationAssurance.first(sessionId, tenant, subject, proof, now);
      assurances.put(sessionId, first);
      noteUpdated(first.updatedAt());
      return Result.success(first);
    }
    if (!current.belongsTo(tenant, subject) || !current.sameIssuerAs(proof)) {
      return Result.failure(new AssuranceStoreRefusal.SubjectMismatch());
    }
    AuthenticationAssurance next = current.withProof(proof, now);
    assurances.put(sessionId, next);
    noteUpdated(next.updatedAt());
    return Result.success(next);
  }

  @Override
  public synchronized Result<AuthenticationAssurance, AssuranceStoreRefusal> withholdRoles(
      SessionId sessionId, Set<RoleName> roles, Instant now) {
    Objects.requireNonNull(sessionId, "sessionId must not be null");
    Objects.requireNonNull(roles, "roles must not be null");
    Objects.requireNonNull(now, "now must not be null");
    AuthenticationAssurance current = assurances.get(sessionId);
    if (current == null) {
      return Result.failure(new AssuranceStoreRefusal.NotFound());
    }
    AuthenticationAssurance next = current.withWithheldRoles(roles, now);
    assurances.put(sessionId, next);
    noteUpdated(next.updatedAt());
    return Result.success(next);
  }

  @Override
  public synchronized Result<AuthenticationAssurance, AssuranceStoreRefusal> rekey(SessionId from,
                                                                                   SessionId to) {
    Objects.requireNonNull(from, "from must not be null");
    Objects.requireNonNull(to, "to must not be null");
    AuthenticationAssurance current = assurances.get(from);
    if (current == null) {
      return Result.failure(new AssuranceStoreRefusal.NotFound());
    }
    if (from.equals(to)) {
      return Result.success(current);
    }
    if (assurances.containsKey(to)) {
      return Result.failure(new AssuranceStoreRefusal.TargetOccupied());
    }
    AuthenticationAssurance moved = current.withSessionId(to);
    assurances.remove(from);
    assurances.put(to, moved);
    return Result.success(moved);
  }

  @Override
  public synchronized boolean remove(SessionId sessionId) {
    return assurances.remove(Objects.requireNonNull(sessionId, "sessionId must not be null"))
        != null;
  }

  @Override
  public synchronized int removeAllFor(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    int before = assurances.size();
    assurances.values().removeIf(assurance -> assurance.belongsTo(tenant, subject));
    return before - assurances.size();
  }

  @Override
  public synchronized int purgeUpdatedBefore(Instant cutoff) {
    Objects.requireNonNull(cutoff, "cutoff must not be null");
    int before = assurances.size();
    assurances.values().removeIf(assurance -> assurance.updatedAt().isBefore(cutoff));
    return before - assurances.size();
  }

  /**
   * RF02: drops the assurances of a full store that have not changed within the maximum session
   * lifetime before {@code now}. Skipped while the last scan showed that none can have aged out
   * yet.
   */
  private void dropStale(Instant now) {
    if (noStaleBefore != null && now.isBefore(noStaleBefore)) {
      return;
    }
    Instant cutoff = cutoffBefore(now, maxSessionLifetime);
    Instant[] oldestKept = {null};
    assurances.values().removeIf(assurance -> {
      Instant updatedAt = assurance.updatedAt();
      if (updatedAt.isBefore(cutoff)) {
        return true;
      }
      if (oldestKept[0] == null || updatedAt.isBefore(oldestKept[0])) {
        oldestKept[0] = updatedAt;
      }
      return false;
    });
    noStaleBefore = oldestKept[0] == null ? null : staleFrom(oldestKept[0], maxSessionLifetime);
  }

  /** A change at {@code updatedAt} may age out before what the last scan noted. */
  private void noteUpdated(Instant updatedAt) {
    if (noStaleBefore != null) {
      Instant staleFrom = staleFrom(updatedAt, maxSessionLifetime);
      if (staleFrom.isBefore(noStaleBefore)) {
        noStaleBefore = staleFrom;
      }
    }
  }

  /**
   * The oldest {@code updatedAt} a full store keeps at {@code now}.
   *
   * @param now      the time of the record
   * @param lifetime the maximum session lifetime
   * @return {@code now - lifetime}; {@link Instant#MIN} when that is out of range
   */
  static Instant cutoffBefore(Instant now, Duration lifetime) {
    try {
      return now.minus(lifetime);
    } catch (DateTimeException | ArithmeticException outOfRange) {
      return Instant.MIN;
    }
  }

  /**
   * The instant from which an assurance last changed at {@code updatedAt} counts as aged out.
   *
   * @param updatedAt the last change
   * @param lifetime  the maximum session lifetime
   * @return {@code updatedAt + lifetime}; {@link Instant#MAX} when that is out of range
   */
  static Instant staleFrom(Instant updatedAt, Duration lifetime) {
    try {
      return updatedAt.plus(lifetime);
    } catch (DateTimeException | ArithmeticException outOfRange) {
      return Instant.MAX;
    }
  }

  /**
   * Number of stored sessions.
   *
   * @return the number of assurances
   */
  public synchronized int size() {
    return assurances.size();
  }
}
