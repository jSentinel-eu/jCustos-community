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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that the SL200 races of {@link RoleAssignmentStoreContract},
 * {@link JCustosVersionStoreContract} and {@link AuditEventStoreContract}
 * recognise a store that reads, changes a copy and writes it back without a
 * lock - the shape of a JPA entity update or a key-value store without a
 * compare-and-set. Each of the three real, deliberately faulty stores passes the
 * sequential tests of its contract and fails the race.
 */
class ConcurrencyContractsCatchReadModifyWriteStoresTest {

  @Test
  @DisplayName("SL200: a read-modify-write role store brings a revoked role back and loses assignments")
  void readModifyWriteRoleStoreFailsTheRaces() {
    RoleAssignmentStoreContract contract = ReadModifyWriteRoleAssignmentStore::new;

    assertDoesNotThrow(contract::assignRoleFirstTime);
    assertDoesNotThrow(contract::assignRolePreservesExisting);
    assertDoesNotThrow(contract::revokePresent);
    assertDoesNotThrow(contract::revokingLastRoleDropsEntry);
    assertDoesNotThrow(contract::tenantScopedAssignments);

    AssertionError revocation = assertThrows(AssertionError.class,
        contract::revocationSurvivesConcurrentAssignment);
    assertTrue(revocation.getMessage().contains("came back or the assignment was lost"),
        revocation.getMessage());
    AssertionError assignments = assertThrows(AssertionError.class,
        contract::concurrentAssignmentsAreAllKept);
    assertTrue(assignments.getMessage().contains("every assignment")
        || assignments.getMessage().contains("was lost"), assignments.getMessage());
  }

  @Test
  @DisplayName("SL200: a read-modify-write version store hands out one version twice")
  void readModifyWriteVersionStoreFailsTheRace() {
    JCustosVersionStoreContract contract = ReadModifyWriteVersionStore::new;

    assertDoesNotThrow(contract::firstIncrementFromInitial);
    assertDoesNotThrow(contract::incrementsMonotonic);
    assertDoesNotThrow(contract::sl054ResetRaisesTheVersion);
    assertDoesNotThrow(contract::tenantPartOfKey);

    AssertionError race = assertThrows(AssertionError.class,
        contract::concurrentIncrementsAreDistinct);
    assertTrue(race.getMessage().contains("the same version"), race.getMessage());
  }

  @Test
  @DisplayName("SL200: a copy-on-write audit store without a lock loses events and repeats ids")
  void readModifyWriteAuditStoreFailsTheRace() {
    AuditEventStoreContract contract = ReadModifyWriteAuditEventStore::new;

    assertDoesNotThrow(contract::appendReturnsEnvelopeWithId);
    assertDoesNotThrow(contract::appendWithoutCorrelationIdKeepsNone);

    AssertionError race = assertThrows(AssertionError.class,
        contract::concurrentAppendsAreAllKept);
    assertTrue(race.getMessage().contains("the same id")
        || race.getMessage().contains("was lost"), race.getMessage());
  }

  /** The pause between read and write, long enough to let a concurrent call in. */
  private static void roundTrip() {
    try {
      Thread.sleep(2);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  /** Writes the whole role set it read, changed, back. */
  private static final class ReadModifyWriteRoleAssignmentStore implements RoleAssignmentStore {

    private final Map<RoleAssignmentKey, Set<RoleName>> roles = new ConcurrentHashMap<>();

    @Override
    public Set<RoleName> findRoles(RoleAssignmentKey key) {
      requireNonNull(key, "key must not be null");
      return Set.copyOf(roles.getOrDefault(key, Set.of()));
    }

    @Override
    public void setRoles(RoleAssignmentKey key, Set<RoleName> newRoles) {
      requireNonNull(key, "key must not be null");
      write(key, newRoles == null ? Set.of() : Set.copyOf(newRoles));
    }

    @Override
    public boolean assignRole(RoleAssignmentKey key, RoleName role) {
      requireNonNull(key, "key must not be null");
      requireNonNull(role, "role must not be null");
      Set<RoleName> copy = new HashSet<>(findRoles(key));
      boolean added = copy.add(role);
      roundTrip();
      write(key, copy);
      return added;
    }

    @Override
    public boolean revokeRole(RoleAssignmentKey key, RoleName role) {
      requireNonNull(key, "key must not be null");
      requireNonNull(role, "role must not be null");
      Set<RoleName> copy = new HashSet<>(findRoles(key));
      boolean removed = copy.remove(role);
      roundTrip();
      write(key, copy);
      return removed;
    }

    @Override
    public void clearRoles(RoleAssignmentKey key) {
      requireNonNull(key, "key must not be null");
      roles.remove(key);
    }

    private void write(RoleAssignmentKey key, Set<RoleName> value) {
      if (value.isEmpty()) {
        roles.remove(key);
      } else {
        roles.put(key, Set.copyOf(value));
      }
    }
  }

  /** Reads the version, adds one and writes it back. */
  private static final class ReadModifyWriteVersionStore implements JCustosVersionStore {

    private final Map<JCustosVersionKey, Long> versions = new ConcurrentHashMap<>();

    @Override
    public JCustosVersion current(JCustosVersionKey key) {
      requireNonNull(key, "key must not be null");
      Long value = versions.get(key);
      return value == null ? JCustosVersion.INITIAL : new JCustosVersion(value);
    }

    @Override
    public JCustosVersion increment(JCustosVersionKey key) {
      JCustosVersion next = new JCustosVersion(current(key).value() + 1);
      roundTrip();
      versions.put(key, next.value());
      return next;
    }

    @Override
    public void reset(JCustosVersionKey key) {
      requireNonNull(key, "key must not be null");
      increment(key);
    }
  }

  /** Copies its list, appends to the copy and writes the copy back; the id is the count it read. */
  private static final class ReadModifyWriteAuditEventStore implements AuditEventStore {

    private volatile List<AuditEnvelope> envelopes = List.of();

    @Override
    public AuditEnvelope append(TenantId tenant, AuditEvent event) {
      return append(tenant, event, null);
    }

    @Override
    public AuditEnvelope append(TenantId tenant, AuditEvent event, String correlationId) {
      requireNonNull(tenant, "tenant must not be null");
      requireNonNull(event, "event must not be null");
      List<AuditEnvelope> read = envelopes;
      AuditEnvelope envelope =
          new AuditEnvelope("audit-" + read.size(), tenant, event, correlationId);
      List<AuditEnvelope> copy = new ArrayList<>(read);
      copy.add(envelope);
      roundTrip();
      envelopes = List.copyOf(copy);
      return envelope;
    }

    @Override
    public List<AuditEnvelope> query(TenantId tenant, AuditQuery query) {
      requireNonNull(tenant, "tenant must not be null");
      requireNonNull(query, "query must not be null");
      List<AuditEnvelope> result = new ArrayList<>();
      for (AuditEnvelope envelope : envelopes) {
        if (envelope.tenant().equals(tenant) && query.matches(envelope.event())) {
          result.add(envelope);
          if (query.limit() > 0 && result.size() >= query.limit()) {
            break;
          }
        }
      }
      return List.copyOf(result);
    }

    @Override
    public int purgeOlderThan(Instant cutoff) {
      requireNonNull(cutoff, "cutoff must not be null");
      List<AuditEnvelope> read = envelopes;
      List<AuditEnvelope> kept = read.stream()
          .filter(envelope -> !envelope.event().timestamp().isBefore(cutoff))
          .toList();
      envelopes = kept;
      return read.size() - kept.size();
    }
  }
}
