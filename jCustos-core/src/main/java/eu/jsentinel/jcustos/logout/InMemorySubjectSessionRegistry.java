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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * In-memory {@link SubjectSessionRegistry} suitable for single-node
 * deployments and demos.
 * <p>
 * Thread-safe: every method runs under the monitor of the instance. Registrations of a
 * principal keep their insertion order, which is useful for diagnostics.
 *
 * <p><strong>Tenants (SL055, since 00.87.00).</strong> Registrations are kept per principal,
 * the pair of {@link TenantId} and {@link SubjectId}. The methods without a tenant address the
 * tenant the registry is bound to - {@link TenantId#DEFAULT} for
 * {@link #InMemorySubjectSessionRegistry()}, the given one for
 * {@link #InMemorySubjectSessionRegistry(TenantId)}. A registry that serves several tenants
 * registers and ends sessions through the overloads with a {@link TenantId}: until 00.87.00
 * the map was keyed by subject id alone, and a logout of all sessions of {@code admin} ended
 * those of {@code admin} in every tenant (CWE-668). A tenant-scoped
 * {@link #clearAll(TenantId, SubjectId) clearAll} or
 * {@link #sessionsOf(TenantId, SubjectId) sessionsOf} never reaches registrations under
 * another tenant. When it meets registrations of the same subject id under the bound tenant -
 * typically made without a tenant on behalf of the requested one - it logs the warning
 * {@value #REGISTERED_UNDER_BOUND_TENANT}, at most once per
 * {@link SafeAuditPublisher#WARNING_INTERVAL} and registry, with both tenants and without the
 * subject id; whether they are a mistake or another principal of the same name, the registry
 * cannot tell.
 *
 * <p><strong>Bounded (SL053, CWE-770, since 00.87.00).</strong> Until 00.87.00 the
 * registrations grew without limit. Now a principal keeps at most
 * {@code maxSessionsPerSubject} registrations ({@value #DEFAULT_MAX_SESSIONS_PER_SUBJECT} by
 * default) and the registry at most {@code maxEntries} in all
 * ({@link CapacityBound#DEFAULT_MAX_ENTRIES} by default). A registration is revocation state:
 * one the registry forgot is no longer reached by a logout of all sessions. Therefore, as for
 * the OIDC session registry (SC074):
 * <ul>
 *   <li>a registration beyond the bound of its principal forgets the oldest registration of
 *       that same principal - one account only ever displaces its own registrations. Every such
 *       eviction is counted ({@link #evictionCount()}) and logged as the warning
 *       {@value #EVICTED}; the session itself is not ended by the eviction;</li>
 *   <li>a registration beyond the total bound is refused (RF07, since 00.87.00):
 *       {@link #register(TenantId, SubjectId, String) register} throws an
 *       {@link IllegalStateException} carrying the code {@value #CAPACITY_EXCEEDED_CODE},
 *       the refusal is counted ({@link #refusalCount()}) and logged as a warning with that code.
 *       No registration of another principal is forgotten.</li>
 * </ul>
 * Each warning is logged at most once per {@link SafeAuditPublisher#WARNING_INTERVAL}, with the
 * bounds and a count, never with a subject or session id. Until RF07 a registration beyond the
 * total bound silently forgot the oldest registration of the registry, whatever its principal,
 * so a flood of registrations of one account hid the session of another from a logout of all
 * sessions. The total bound is fail-closed on purpose: it trades availability for a logout
 * that reaches every registered session, so the application calls
 * {@link #unregister(SubjectId, String) unregister} whenever a session ends and sizes
 * {@code maxEntries} above the peak of concurrent sessions.
 */
public final class InMemorySubjectSessionRegistry implements SubjectSessionRegistry {

  /**
   * Default bound of registrations per principal (SL053).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int DEFAULT_MAX_SESSIONS_PER_SUBJECT = 1_000;

  /**
   * Key of the warning logged when a registration is forgotten because a bound was reached
   * (SL053).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String EVICTED = "session-registry/evicted";

  /**
   * Code of the refusal of a registration beyond the total bound, carried by the
   * {@link IllegalStateException} and the warning:
   * {@code session-registry-capacity-exceeded} (RF07).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CAPACITY_EXCEEDED_CODE =
      "session-registry" + CapacityBound.CAPACITY_EXCEEDED_SUFFIX;

  /**
   * Key of the warning logged when a tenant-scoped query meets registrations of the same
   * subject id under the tenant the registry is bound to (SL055).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REGISTERED_UNDER_BOUND_TENANT =
      "session-registry/registered-under-bound-tenant";

  /** A subject id within its tenant. */
  private record Principal(TenantId tenant, SubjectId subject) {
  }

  /** One registration, for the registry-wide age order. */
  private record Registration(Principal principal, String sessionId) {
    /** SC058 (JS-SEC-117, CWE-532): the session id may be a live one; only its reference. */
    @Override
    public String toString() {
      return "Registration[principal=" + principal + ", sessionRef="
          + SessionRef.ofNullable(sessionId) + "]";
    }
  }

  private final TenantId boundTenant;
  private final int maxSessionsPerSubject;
  private final int maxEntries;
  /** Registrations per principal, oldest first; guarded by {@code this}. */
  private final Map<Principal, LinkedHashSet<String>> byPrincipal = new HashMap<>();
  /** Every registration, oldest first; guarded by {@code this}. */
  private final LinkedHashSet<Registration> byAge = new LinkedHashSet<>();
  private long evictions;
  private long refusals;
  private final RateLimitedWarning evictionWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  private final RateLimitedWarning refusalWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  private final BoundTenantMissWarning boundTenantWarning = new BoundTenantMissWarning();

  /**
   * A registry bound to {@link TenantId#DEFAULT} with the default bounds.
   */
  public InMemorySubjectSessionRegistry() {
    this(TenantId.DEFAULT);
  }

  /**
   * A registry bound to {@code tenant} with the default bounds (SL055).
   *
   * @param tenant the tenant the methods without a tenant address; {@code null} becomes
   *               {@link TenantId#DEFAULT}
   * @since 00.87.00
   */
  public InMemorySubjectSessionRegistry(TenantId tenant) {
    this(tenant, DEFAULT_MAX_SESSIONS_PER_SUBJECT, CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * A registry bound to {@code tenant} with explicit bounds (SL053, SL055).
   *
   * @param tenant                the tenant the methods without a tenant address;
   *                              {@code null} becomes {@link TenantId#DEFAULT}
   * @param maxSessionsPerSubject registrations kept per principal; positive
   * @param maxEntries            registrations kept in all; positive
   * @throws IllegalArgumentException when a bound is not positive
   * @since 00.87.00
   */
  public InMemorySubjectSessionRegistry(TenantId tenant, int maxSessionsPerSubject,
                                        int maxEntries) {
    this.boundTenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.maxSessionsPerSubject = CapacityBound.requirePositiveCapacity(maxSessionsPerSubject);
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
  }

  /**
   * The tenant the methods without a tenant address.
   *
   * @return the bound tenant
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public TenantId tenant() {
    return boundTenant;
  }

  /**
   * {@inheritDoc}
   *
   * @return the tenant given at construction, {@link TenantId#DEFAULT} for {@code null}; the
   *     same as {@link #tenant()}
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public TenantId boundTenant() {
    return boundTenant;
  }

  /**
   * The number of registrations forgotten so far because a principal reached its bound
   * (SL053). Since RF07 the total bound refuses instead of forgetting, see
   * {@link #refusalCount()}.
   *
   * @return the eviction count of this instance
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public synchronized long evictionCount() {
    return evictions;
  }

  /**
   * The number of registrations refused so far because the registry held {@code maxEntries}
   * registrations (RF07).
   *
   * @return the refusal count of this instance
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public synchronized long refusalCount() {
    return refusals;
  }

  /**
   * {@inheritDoc}
   *
   * <p>Beyond the bound of the principal the oldest registration of that principal is
   * forgotten; beyond the total bound the registration is refused (SL053, RF07).
   *
   * @throws IllegalStateException with the code {@value #CAPACITY_EXCEEDED_CODE} when the
   *     registry holds {@code maxEntries} registrations and the principal none to displace
   */
  @Override
  public void register(SubjectId subjectId, String sessionId) {
    register(boundTenant, subjectId, sessionId);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Beyond the bound of the principal the oldest registration of that principal is
   * forgotten; beyond the total bound the registration is refused, and no registration of
   * another principal is forgotten (SL053, RF07).
   *
   * @throws IllegalStateException with the code {@value #CAPACITY_EXCEEDED_CODE} when the
   *     registry holds {@code maxEntries} registrations and the principal none to displace
   */
  @Override
  @ExperimentalJCustosApi
  public void register(TenantId tenant, SubjectId subjectId, String sessionId) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(sessionId, "sessionId");
    Principal principal = new Principal(tenant, subjectId);
    boolean evicted = false;
    boolean refused;
    synchronized (this) {
      LinkedHashSet<String> current = byPrincipal.get(principal);
      if (current != null && current.contains(sessionId)) {
        return;
      }
      boolean displacesOwn = current != null && current.size() >= maxSessionsPerSubject;
      // RF07 (SC074 rule): the total bound refuses before anything is changed - a registration
      // of another principal is never forgotten to make room
      refused = !displacesOwn && byAge.size() >= maxEntries;
      if (refused) {
        refusals++;
      } else {
        if (displacesOwn) {
          forget(principal, current.iterator().next());
          evicted = true;
          evictions++;
        }
        // SL053: the eviction above may have emptied and dropped the set of this principal, so
        // it is looked up again - never written into a set the map no longer holds
        byPrincipal.computeIfAbsent(principal, key -> new LinkedHashSet<>()).add(sessionId);
        byAge.add(new Registration(principal, sessionId));
      }
    }
    if (refused) {
      // no subject id and no session id - personal data, and possibly a credential
      refusalWarnings.occurred(count -> HasLogger.staticLogger().warn("{}: the session registry"
              + " holds its bound of {} registrations in all; a new registration was refused so"
              + " that no registered session is hidden from a logout of all sessions ({}"
              + " refusal(s) so far)", CAPACITY_EXCEEDED_CODE, maxEntries, count));
      throw new IllegalStateException(CAPACITY_EXCEEDED_CODE + ": " + maxEntries);
    }
    if (evicted) {
      // no subject id and no session id - personal data, and possibly a credential
      evictionWarnings.occurred(count -> HasLogger.staticLogger().warn("{}: a subject reached"
              + " its bound of {} sessions; its oldest registration was forgotten and a logout"
              + " of all sessions no longer reaches it ({} eviction(s) so far)", EVICTED,
          maxSessionsPerSubject, count));
    }
  }

  @Override
  public void unregister(SubjectId subjectId, String sessionId) {
    if (subjectId == null || sessionId == null) {
      return;
    }
    unregister(boundTenant, subjectId, sessionId);
  }

  /** {@inheritDoc} */
  @Override
  @ExperimentalJCustosApi
  public void unregister(TenantId tenant, SubjectId subjectId, String sessionId) {
    Objects.requireNonNull(tenant, "tenant");
    if (subjectId == null || sessionId == null) {
      return;
    }
    synchronized (this) {
      forget(new Principal(tenant, subjectId), sessionId);
    }
  }

  @Override
  public Collection<String> sessionsOf(SubjectId subjectId) {
    if (subjectId == null) {
      return List.of();
    }
    return sessionsOf(boundTenant, subjectId);
  }

  /** {@inheritDoc} */
  @Override
  @ExperimentalJCustosApi
  public Collection<String> sessionsOf(TenantId tenant, SubjectId subjectId) {
    Objects.requireNonNull(tenant, "tenant");
    if (subjectId == null) {
      return List.of();
    }
    List<String> found;
    int left;
    synchronized (this) {
      Set<String> current = byPrincipal.get(new Principal(tenant, subjectId));
      found = current == null ? List.of() : List.copyOf(current);
      left = leftUnderBoundTenant(tenant, subjectId);
    }
    reportBoundTenant(tenant, found.size(), left);
    return found;
  }

  @Override
  public Collection<String> clearAll(SubjectId subjectId) {
    if (subjectId == null) {
      return List.of();
    }
    return clearAll(boundTenant, subjectId);
  }

  /** {@inheritDoc} */
  @Override
  @ExperimentalJCustosApi
  public Collection<String> clearAll(TenantId tenant, SubjectId subjectId) {
    Objects.requireNonNull(tenant, "tenant");
    if (subjectId == null) {
      return List.of();
    }
    Principal principal = new Principal(tenant, subjectId);
    List<String> removed;
    int left;
    synchronized (this) {
      Set<String> current = byPrincipal.remove(principal);
      if (current == null) {
        removed = List.of();
      } else {
        removed = List.copyOf(current);
        for (String sessionId : removed) {
          byAge.remove(new Registration(principal, sessionId));
        }
      }
      left = leftUnderBoundTenant(tenant, subjectId);
    }
    reportBoundTenant(tenant, removed.size(), left);
    return removed;
  }

  /** Removes one registration from both indexes; caller holds the monitor. */
  private void forget(Principal principal, String sessionId) {
    LinkedHashSet<String> current = byPrincipal.get(principal);
    if (current == null || !current.remove(sessionId)) {
      return;
    }
    if (current.isEmpty()) {
      byPrincipal.remove(principal);
    }
    byAge.remove(new Registration(principal, sessionId));
  }

  /**
   * SL055: the registrations of the subject id under the bound tenant, when the call addressed
   * another one; caller holds the monitor.
   */
  private int leftUnderBoundTenant(TenantId tenant, SubjectId subjectId) {
    if (boundTenant.equals(tenant)) {
      return 0;
    }
    Set<String> bound = byPrincipal.get(new Principal(boundTenant, subjectId));
    return bound == null ? 0 : bound.size();
  }

  private void reportBoundTenant(TenantId tenant, int found, int left) {
    if (left > 0) {
      boundTenantWarning.report(this, tenant, boundTenant, found, left);
    }
  }

  /** Test support: the number of registrations held in all. */
  synchronized int size() {
    return byAge.size();
  }

  /** Test support: the occurrences of the bound-tenant warning. */
  long boundTenantWarnings() {
    return boundTenantWarning.occurrences();
  }
}
