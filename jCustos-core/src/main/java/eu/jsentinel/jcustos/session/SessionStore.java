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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Store for {@link SessionRecord}s, keyed on {@link SessionId}.
 * <p>
 * Distinct from the existing
 * {@link eu.jsentinel.jcustos.logout.SubjectSessionRegistry}
 * which only maps a subject to its set of <em>active</em> session
 * ids (an index used by multi-session logout). {@code SessionStore}
 * owns the canonical, queryable representation of every session —
 * including expired and revoked ones, until they age out via
 * retention. Since V00.81 the retention (and the lazy
 * ACTIVE→EXPIRED transition) is implemented by wrapping the
 * concrete store in a {@link SweepingSessionStore}. Since 00.85.00
 * that transition follows the absolute lifetime only (SB71): a
 * record's {@code lastActivityAt} is not advanced while a session is
 * in use, so the idle timeout is enforced by the adapters against the
 * live session, not by the store.
 *
 * <p>Mutation pattern: load a record, copy-with via the {@code with…}
 * methods on {@link SessionRecord}, save the new value. Stores upsert
 * on {@link #save(SessionRecord)} — there is no separate update call.
 *
 * <p>A bounded store (JS-SEC-131, CWE-613; stated for every store since
 * 00.85.00, SB89): a store that holds at most a fixed number of records must
 * not evict a {@link SessionStatus#REVOKED} record within its retention to make
 * room - that record is what tells every node, and every node after a restart,
 * that the session is over. At the bound an {@link SessionStatus#EXPIRED}
 * record goes first, then the oldest {@link SessionStatus#ACTIVE} one; a store
 * full of revoked records refuses the new record by throwing an unchecked
 * exception, and still saves the records it already holds. The Eclipse-Store
 * adapter does so, and {@link InMemorySessionStore} since 00.87.00 (SL053). The
 * {@code SessionStoreContract} in {@code jCustos-persistence-testkit} checks it
 * through its {@code newBoundedStore(int)} hook.
 *
 * <p>Since 00.87.00 (SC110, CWE-770) the retention of a revoked record ends early once it no
 * longer protects anything: a bounded store may evict a {@code REVOKED} record before any
 * active one when the registered session policy calls the absolute lifetime of the session
 * over for the record's {@code createdAt} and {@link SessionEvictionOrder#REVOKED_GRACE} has
 * passed since the revocation; within the absolute lifetime it never may. The shipped bounded
 * stores apply {@link SessionEvictionOrder#isRetired(SessionRecord, java.time.Instant,
 * SessionPolicy)}; both also bound the records of one account (tenant and subject id) to a
 * quota of 64 by default - the Eclipse-Store adapter since SC110, {@link InMemorySessionStore}
 * since RF08 - so that one account can neither evict the sessions of other accounts nor fill
 * the store with revocations that refuse their sign-in.
 *
 * <p>Implementations must be thread-safe.
 */
@ExperimentalJCustosApi
public interface SessionStore {

  /**
   * Persists or replaces the supplied session record. Keyed on
   * {@link SessionRecord#sessionId()}.
   *
   * @param session record to persist; must not be {@code null}
   */
  void save(SessionRecord session);

  /**
   * Looks up the record for a session id.
   *
   * @param sessionId session identifier; must not be {@code null}
   * @return the record, if present
   */
  Optional<SessionRecord> findById(SessionId sessionId);

  /**
   * Returns every record (in any {@link SessionStatus}) belonging to
   * {@code subjectId} within {@code tenant}, in insertion order
   * (oldest first).
   *
   * @param tenant    tenant scope; must not be {@code null}
   * @param subjectId subject; must not be {@code null}
   * @return immutable list of records; empty when none exist
   */
  List<SessionRecord> findBySubject(TenantId tenant, SubjectId subjectId);

  /**
   * Removes the record for {@code sessionId}.
   *
   * @param sessionId session identifier; must not be {@code null}
   * @return {@code true} if a record was removed,
   *         {@code false} when no such session existed
   */
  boolean delete(SessionId sessionId);

  /**
   * Moves the record stored under {@code from} to {@code to} (JS-SEC-060,
   * CWE-384). A record created during login must follow the HTTP session id
   * once the adapter rotates it; otherwise revocation by id misses the live
   * session. The default is find, save under the new id, delete the old id;
   * stores with an atomic primitive may override it.
   *
   * @param from the id the record is currently stored under; non-null
   * @param to   the surviving session id; non-null
   * @return {@code true} when a record was moved (or already lives under
   *         {@code to} because both ids are equal), {@code false} when no
   *         record exists under {@code from}
   * @since 00.84.00
   */
  default boolean rekey(SessionId from, SessionId to) {
    Objects.requireNonNull(from, "from must not be null");
    Objects.requireNonNull(to, "to must not be null");
    Optional<SessionRecord> existing = findById(from);
    if (existing.isEmpty()) {
      return false;
    }
    if (from.equals(to)) {
      return true;
    }
    save(existing.get().withSessionId(to));
    delete(from);
    return true;
  }

  /**
   * Returns every record currently persisted, in insertion order.
   * Used by operator tooling that needs the full session inventory
   * across all subjects and all tenants. A view for the administrator
   * of one tenant reads {@link #findByTenant(TenantId)} instead (SC019).
   * <p>
   * Default returns an empty list so pre-existing implementations
   * keep compiling; concrete stores override.
   *
   * @return immutable list of records, possibly empty; never {@code null}
   */
  default List<SessionRecord> findAll() {
    return List.of();
  }

  /**
   * Returns every record (in any {@link SessionStatus}) of {@code tenant},
   * in insertion order (SC019, CWE-639). The inventory a tenant's
   * administrator sees: no record of another tenant is part of it.
   * <p>
   * The default filters {@link #findAll()}; a store with an index per
   * tenant may override it. Like {@code findAll}, the default answers an
   * empty list for a store that does not override {@code findAll}.
   *
   * @param tenant tenant scope; must not be {@code null}
   * @return immutable list of records, possibly empty; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default List<SessionRecord> findByTenant(TenantId tenant) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    return findAll().stream().filter(record -> tenant.equals(record.tenant())).toList();
  }
}
