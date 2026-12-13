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

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

/**
 * Storage of the {@link AuthenticationAssurance} of each session (Architecture 2.2, 3.5, 4.3 of
 * 00.86.00). The data is volatile and lives with the session; the default is in memory, per
 * node (open point 14: session affinity for several nodes; an application may plug in a shared
 * implementation). {@code AuthenticationAssuranceStoreContract} in
 * {@code jCustos-persistence-testkit} is the measure. The rules:
 * <ul>
 *   <li><strong>Atomic changes.</strong> {@link #recordProof} and {@link #withholdRoles} are
 *       each one atomic read-modify-write: concurrent proofs of one session are all kept, one
 *       per method, the newest of each method winning.</li>
 *   <li><strong>One subject per session.</strong> A proof for a session that holds another
 *       tenant's or subject's assurance is refused with
 *       {@link AssuranceStoreRefusal.SubjectMismatch}, as is a federated proof of another
 *       issuer (CWE-384).</li>
 *   <li><strong>Rotation.</strong> {@link #rekey} moves the assurance to the new session id in
 *       one step and never merges it into an existing one.</li>
 *   <li><strong>Bounded.</strong> A full store refuses a new session and displaces nothing
 *       (CWE-770).</li>
 * </ul>
 *
 * <p><strong>An absent assurance fails closed.</strong> The store is volatile: an entry can be
 * missing although the session is alive - purged, refused for capacity, lost with a node
 * without session affinity, or never written. A consumer must therefore read an
 * authenticated session for which {@link #find} answers empty as a session with
 * <em>no</em> proof whose requirement-bearing roles are <em>all</em> withheld - never as a
 * session without withheld roles. In particular, a role with a security-key requirement is not
 * granted, and a step-up or registration that needs a fresh proof is not admitted, on the
 * strength of a missing entry. {@code withheldRoles} is a restriction; losing the entry must
 * never lift it (fail closed, Architecture 4.3, open point 5).</p>
 *
 * <p><strong>Purge cutoff.</strong> {@link #purgeUpdatedBefore} goes by {@code updatedAt}, which
 * only a proof, {@link #withholdRoles} and {@link #rekey} refresh; session activity does not.
 * The cutoff of a periodic purge must therefore be older than the longest (absolute) session
 * lifetime the application allows, not the idle timeout - otherwise the purge drops the
 * assurance of a live session that has had no new proof. Sessions that end are cleaned up with
 * {@link #remove} and {@link #removeAllFor}; the purge only catches what those missed.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface AuthenticationAssuranceStore {

  /**
   * The assurance of a session.
   *
   * @param sessionId the session; non-null
   * @return the assurance, or empty; for an authenticated session, empty means no proof and
   *         every requirement-bearing role withheld (fail closed, see the type documentation)
   */
  Optional<AuthenticationAssurance> find(SessionId sessionId);

  /**
   * Adds a verified proof to the session's assurance, creating it with the proof when the
   * session has none ({@link AuthenticationAssurance#withProof}).
   *
   * @param sessionId the session; non-null
   * @param tenant    the subject's tenant; non-null
   * @param subject   the subject the proof is of; non-null
   * @param proof     the verified proof; non-null
   * @param now       the time of the record; non-null
   * @return the assurance after the change;
   *         {@link AssuranceStoreRefusal.SubjectMismatch} when the session belongs to someone
   *         else or the proof is federated by another issuer;
   *         {@link AssuranceStoreRefusal.CapacityExceeded} when a new session does not fit
   */
  Result<AuthenticationAssurance, AssuranceStoreRefusal> recordProof(SessionId sessionId,
                                                                     TenantId tenant,
                                                                     SubjectId subject,
                                                                     AuthenticationProof proof,
                                                                     Instant now);

  /**
   * Replaces the session's withheld roles.
   *
   * @param sessionId the session; non-null
   * @param roles     the roles to withhold; non-null, possibly empty
   * @param now       the time of the change; non-null
   * @return the assurance after the change; {@link AssuranceStoreRefusal.NotFound} when the
   *         session has no assurance
   */
  Result<AuthenticationAssurance, AssuranceStoreRefusal> withholdRoles(SessionId sessionId,
                                                                       Set<RoleName> roles,
                                                                       Instant now);

  /**
   * Moves the assurance stored under {@code from} to {@code to}, after the adapter rotated the
   * session id (as {@code SessionStore.rekey}, JS-SEC-060). Equal ids leave it in place.
   *
   * @param from the id the assurance is stored under; non-null
   * @param to   the surviving session id; non-null
   * @return the assurance under {@code to}; {@link AssuranceStoreRefusal.NotFound} when nothing
   *         is stored under {@code from}; {@link AssuranceStoreRefusal.TargetOccupied} when
   *         {@code to} already holds an assurance - nothing is moved then
   */
  Result<AuthenticationAssurance, AssuranceStoreRefusal> rekey(SessionId from, SessionId to);

  /**
   * Removes the assurance of a session - at logout or when the session ends.
   *
   * @param sessionId the session; non-null
   * @return {@code true} when an assurance was removed
   */
  boolean remove(SessionId sessionId);

  /**
   * Removes the assurance of every session of a subject - when its sessions are revoked.
   *
   * @param tenant  the tenant; non-null
   * @param subject the subject; non-null
   * @return the number of assurances removed
   */
  int removeAllFor(TenantId tenant, SubjectId subject);

  /**
   * Removes every assurance that has not changed since before {@code cutoff}; for a periodic
   * clean-up of sessions that ended without a logout.
   *
   * <p>Session activity does not refresh {@code updatedAt}. The cutoff must lie further back
   * than the longest session lifetime of the application (not the idle timeout), so that no
   * live session loses its assurance; one that does is treated fail-closed by the consumers.</p>
   *
   * @param cutoff the oldest {@code updatedAt} that is kept; non-null; at least the longest
   *               session lifetime before now
   * @return the number of assurances removed
   */
  int purgeUpdatedBefore(Instant cutoff);
}
