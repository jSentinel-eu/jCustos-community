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
package eu.jsentinel.jcustos.logout;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Collection;
import java.util.Objects;

/**
 * Tracks active sessions per {@link SubjectId}.
 * <p>
 * The {@code LogoutService} consults the registry to enumerate all
 * sessions for a subject when handling
 * {@link LogoutScope#AllSessionsOfSubject}. Each session is identified
 * by an application-defined string so the registry stays adapter-neutral.
 *
 * <p><strong>Register a reference, never a credential (JS-SEC-117, SL056, CWE-522).</strong>
 * The identifier is a key: a store-backed registry writes it into a
 * {@code SessionStore}, which administration views list, logs print and backups keep. Register
 * a non-secret identifier - {@code SessionRef.of(id)} of the HTTP or Vaadin session id, a
 * session row id, or the token id ({@code jti}) - and never the session cookie value or the
 * bearer token itself. A {@link LogoutListener} that has to end the live session or withdraw
 * the token resolves it through that reference, as {@code VaadinSessionRevocation} and
 * {@code RestSubjectResolver.resolveSessionId} do.
 *
 * <p><strong>Tenants (SL055, since 00.87.00).</strong> A session belongs to a principal, the
 * pair of {@link TenantId} and {@link SubjectId}, as everywhere else in jCustos. The methods
 * without a tenant address the tenant the registry is bound to ({@link TenantId#DEFAULT} unless
 * the implementation is built for another one); the overloads with a {@link TenantId} address
 * the given tenant. The defaults of those overloads serve {@link TenantId#DEFAULT} through the
 * methods without a tenant and refuse every other tenant with
 * {@link UnsupportedOperationException}, so an implementation that does not know tenants never
 * ends, or hides, the sessions of the wrong one. {@link InMemorySubjectSessionRegistry} and
 * {@link StoreBackedSubjectSessionRegistry} implement them.
 * <p>
 * Implementations must be thread-safe.
 */
public interface SubjectSessionRegistry {

  /**
   * Records that {@code sessionId} belongs to {@code subjectId} in the tenant the registry is
   * bound to. Idempotent — registering the same pair twice is a no-op.
   *
   * @param subjectId subject the session belongs to
   * @param sessionId non-secret session reference, such as {@code SessionRef.of(id)}, a
   *                  session row id or a token id - never the session cookie or the bearer
   *                  token (JS-SEC-117)
   */
  void register(SubjectId subjectId, String sessionId);

  /**
   * The tenant the methods without a tenant address (SL055, RF09).
   *
   * <p>{@link SubjectClearingLogoutService} keys the sessions a listener failed for by tenant
   * and subject; it uses this tenant for the logouts without a tenant, so that a logout without
   * a tenant and one with the bound tenant reach the same incomplete sessions. The default
   * returns {@link TenantId#DEFAULT}, the only tenant the tenant-less defaults of this interface
   * serve. An implementation bound to another tenant overrides it, as
   * {@link InMemorySubjectSessionRegistry} and {@link StoreBackedSubjectSessionRegistry} do.
   *
   * @return the bound tenant; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default TenantId boundTenant() {
    return TenantId.DEFAULT;
  }

  /**
   * Records that {@code sessionId} belongs to {@code subjectId} of {@code tenant} (SL055).
   *
   * <p>The default serves {@link TenantId#DEFAULT} through
   * {@link #register(SubjectId, String)} and refuses any other tenant.
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId subject the session belongs to
   * @param sessionId non-secret session reference, see {@link #register(SubjectId, String)}
   * @throws UnsupportedOperationException for a tenant other than {@link TenantId#DEFAULT}
   *     when the implementation does not know tenants
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default void register(TenantId tenant, SubjectId subjectId, String sessionId) {
    requireDefaultTenant(tenant);
    register(subjectId, sessionId);
  }

  /**
   * Removes the {@code (subjectId, sessionId)} association if present.
   * No-op for unknown sessions.
   *
   * <p>For an implementation backed by a {@code SessionStore}, such as
   * {@link StoreBackedSubjectSessionRegistry}, removing means revoking by
   * status (SB29, CWE-613): the record is kept as {@code REVOKED} until the
   * retention sweep, so every node refuses the session and a later
   * {@link #register(SubjectId, String) register} of the id does not
   * revive it.
   *
   * @param subjectId subject the session belongs to
   * @param sessionId the session reference it was registered under
   */
  void unregister(SubjectId subjectId, String sessionId);

  /**
   * Removes the association of {@code sessionId} with {@code subjectId} of {@code tenant}
   * (SL055); an association of the same ids in another tenant is not touched.
   *
   * <p>The default serves {@link TenantId#DEFAULT} through
   * {@link #unregister(SubjectId, String)} and refuses any other tenant.
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId subject the session belongs to
   * @param sessionId the session reference it was registered under
   * @throws UnsupportedOperationException for a tenant other than {@link TenantId#DEFAULT}
   *     when the implementation does not know tenants
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default void unregister(TenantId tenant, SubjectId subjectId, String sessionId) {
    requireDefaultTenant(tenant);
    unregister(subjectId, sessionId);
  }

  /**
   * Returns every session id currently associated with {@code subjectId} in the tenant the
   * registry is bound to.
   * The returned collection is a snapshot; subsequent
   * {@link #register(SubjectId, String) register} /
   * {@link #unregister(SubjectId, String) unregister} calls do not leak
   * into it.
   *
   * @param subjectId subject to query
   * @return snapshot of active session ids, possibly empty
   */
  Collection<String> sessionsOf(SubjectId subjectId);

  /**
   * Returns every session id associated with {@code subjectId} of {@code tenant} (SL055).
   *
   * <p>The default serves {@link TenantId#DEFAULT} through {@link #sessionsOf(SubjectId)} and
   * refuses any other tenant.
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId subject to query
   * @return snapshot of active session ids, possibly empty
   * @throws UnsupportedOperationException for a tenant other than {@link TenantId#DEFAULT}
   *     when the implementation does not know tenants
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Collection<String> sessionsOf(TenantId tenant, SubjectId subjectId) {
    requireDefaultTenant(tenant);
    return sessionsOf(subjectId);
  }

  /**
   * Forgets every association for {@code subjectId} in the tenant the registry is bound to.
   * Returns the removed session references so the caller can drive downstream cleanup: a
   * {@link LogoutListener} resolves the live session or the token through the reference
   * (e.g. {@code VaadinSessionRevocation.terminate}) and ends it.
   *
   * <p>For an implementation backed by a {@code SessionStore}, such as
   * {@link StoreBackedSubjectSessionRegistry}, forgetting means revoking by
   * status (SB29, CWE-613): the records are kept as {@code REVOKED} until the
   * retention sweep instead of being deleted, and the result holds only the
   * ids this call ended - a session that was already revoked is not reported
   * again.
   *
   * @param subjectId subject whose sessions to forget
   * @return the session ids this call removed or revoked
   */
  Collection<String> clearAll(SubjectId subjectId);

  /**
   * Forgets every association for {@code subjectId} of {@code tenant} (SL055); the sessions of
   * the same subject id in another tenant are kept.
   *
   * <p>The default serves {@link TenantId#DEFAULT} through {@link #clearAll(SubjectId)} and
   * refuses any other tenant - ending the sessions of the subject id in the bound tenant
   * instead would end those of another principal (CWE-668).
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId subject whose sessions to forget
   * @return the session ids this call removed or revoked
   * @throws UnsupportedOperationException for a tenant other than {@link TenantId#DEFAULT}
   *     when the implementation does not know tenants
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Collection<String> clearAll(TenantId tenant, SubjectId subjectId) {
    requireDefaultTenant(tenant);
    return clearAll(subjectId);
  }

  /** SL055: the tenant-less defaults serve {@link TenantId#DEFAULT} only. */
  private void requireDefaultTenant(TenantId tenant) {
    Objects.requireNonNull(tenant, "tenant");
    if (!TenantId.DEFAULT.equals(tenant)) {
      throw new UnsupportedOperationException(getClass().getName()
          + " does not know tenants; it serves only TenantId.DEFAULT (SL055)");
    }
  }
}
