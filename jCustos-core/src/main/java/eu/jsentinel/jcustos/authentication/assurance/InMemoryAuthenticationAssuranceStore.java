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
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class InMemoryAuthenticationAssuranceStore implements AuthenticationAssuranceStore {

  /** Diagnostic namespace of the capacity code. */
  public static final String CAPACITY_NAMESPACE = "assurance/assurance-store";

  private final Map<SessionId, AuthenticationAssurance> assurances = new HashMap<>();
  private final int maxEntries;

  /** Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} sessions. */
  public InMemoryAuthenticationAssuranceStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * @param maxEntries upper bound on the stored sessions; at least 1
   */
  public InMemoryAuthenticationAssuranceStore(int maxEntries) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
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
        return Result.failure(new AssuranceStoreRefusal.CapacityExceeded(
            CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE)));
      }
      AuthenticationAssurance first =
          AuthenticationAssurance.first(sessionId, tenant, subject, proof, now);
      assurances.put(sessionId, first);
      return Result.success(first);
    }
    if (!current.belongsTo(tenant, subject) || !current.sameIssuerAs(proof)) {
      return Result.failure(new AssuranceStoreRefusal.SubjectMismatch());
    }
    AuthenticationAssurance next = current.withProof(proof, now);
    assurances.put(sessionId, next);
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
   * Number of stored sessions.
   *
   * @return the number of assurances
   */
  public synchronized int size() {
    return assurances.size();
  }
}
