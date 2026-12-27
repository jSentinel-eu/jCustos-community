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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Eclipse-Store-backed {@link AuthenticationAssuranceStore} (00.86.00, S7) over
 * {@code Tables.authenticationAssurances}: one slot per session, so a proof writes a constant
 * amount (JS-SEC-125).
 *
 * <p>For deployments whose sessions survive a restart ({@code EclipseStoreSessionStore}): with
 * the in-memory store a restart drops every assurance, and the consumers then treat the live
 * sessions fail-closed - no proof, every requirement-bearing role withheld. With this store the
 * proofs and the withheld roles survive the restart together with the session.</p>
 *
 * <p>The table is keyed by a domain-separated SHA-256 of the session id, and the stored value
 * does not hold the id either, so a copy of the storage carries no session id in this table.
 * Every write runs under the storage's write lock and is stored in one transaction before the
 * lock is released, so each change is one atomic read-modify-write. Bounded by the storage's
 * bound of entries per store (CWE-770). {@link #purgeUpdatedBefore} and {@link #removeAllFor}
 * scan the table.</p>
 *
 * <p><strong>Age bound (RF02).</strong> A full table first drops the assurances that have not
 * changed within the store's maximum session lifetime, and refuses the new session only when it
 * is still full; an assurance within the lifetime is never displaced. Until the exit review of
 * 00.86.00 a full table refused every new session, and because the table is persisted, the
 * outage outlived a restart. The scan is not repeated before the oldest remaining assurance can
 * have aged out; that mark is working state of this view and starts afresh after a restart.</p>
 *
 * <p><strong>One view per storage.</strong> The mark belongs to the view, not to the table:
 * {@link EclipseStoreJCustosStorage#authenticationAssuranceStore()} returns a new view on every
 * call. Two views over the one table do not see each other's marks, and two views with
 * different lifetimes each drop by their own one - the view with the shorter lifetime then
 * drops assurances the other still counts as live. Both fail closed (a dropped session has to
 * prove its factor again), but an application obtains the view once and shares it.</p>
 */
final class EclipseStoreAuthenticationAssuranceStore implements AuthenticationAssuranceStore {

  /** Diagnostic namespace of the capacity code. */
  static final String CAPACITY_NAMESPACE = "persistence/assurance-store";

  /** Domain of the key digest, so that it is no digest of the session id used elsewhere. */
  private static final byte[] KEY_DOMAIN =
      "jcustos/assurance-session/v1\u0000".getBytes(StandardCharsets.UTF_8);

  private final EclipseStoreJCustosStorage storage;
  private final Duration maxSessionLifetime;
  /** No assurance can have aged out before this instant; {@code null} when unknown. */
  private Instant noStaleBefore;

  EclipseStoreAuthenticationAssuranceStore(EclipseStoreJCustosStorage storage,
                                           Duration maxSessionLifetime) {
    this.storage = storage;
    this.maxSessionLifetime = requirePositiveLifetime(maxSessionLifetime);
  }

  /**
   * Checks a maximum session lifetime - before the storage creates the table for a view, so an
   * invalid one leaves no trace in the storage.
   *
   * @param lifetime the lifetime
   * @return {@code lifetime}
   * @throws NullPointerException     when it is {@code null}
   * @throws IllegalArgumentException when it is zero or negative
   */
  static Duration requirePositiveLifetime(Duration lifetime) {
    requireNonNull(lifetime, "maxSessionLifetime must not be null");
    if (lifetime.isZero() || lifetime.isNegative()) {
      throw new IllegalArgumentException("maxSessionLifetime must be positive: " + lifetime);
    }
    return lifetime;
  }

  private StoredTable<String, StoredAuthenticationAssurance> table() {
    return storage.tables().authenticationAssurances;
  }

  /**
   * The key of a session in the table.
   *
   * @param sessionId the session; non-null
   * @return hex SHA-256 of the domain and the session id
   */
  static String keyOf(SessionId sessionId) {
    requireNonNull(sessionId, "sessionId must not be null");
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      digest.update(KEY_DOMAIN);
      return HexFormat.of().formatHex(
          digest.digest(sessionId.value().getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is a mandatory JDK algorithm", e);
    }
  }

  @Override
  public Optional<AuthenticationAssurance> find(SessionId sessionId) {
    String key = keyOf(sessionId);
    return storage.read(() -> Optional.ofNullable(table().get(key))
        .map(stored -> stored.toAssurance(sessionId)));
  }

  @Override
  public Result<AuthenticationAssurance, AssuranceStoreRefusal> recordProof(
      SessionId sessionId, TenantId tenant, SubjectId subject, AuthenticationProof proof,
      Instant now) {
    String key = keyOf(sessionId);
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subject, "subject must not be null");
    requireNonNull(proof, "proof must not be null");
    requireNonNull(now, "now must not be null");
    return storage.write(() -> {
      StoredAuthenticationAssurance stored = table().get(key);
      if (stored == null) {
        if (table().size() >= storage.maxEntries()) {
          dropStale(now);
        }
        if (table().size() >= storage.maxEntries()) {
          return Result.failure(new AssuranceStoreRefusal.CapacityExceeded(
              CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE)));
        }
        AuthenticationAssurance first =
            AuthenticationAssurance.first(sessionId, tenant, subject, proof, now);
        table().put(key, StoredAuthenticationAssurance.of(first));
        noteUpdated(first.updatedAt());
        return Result.success(first);
      }
      AuthenticationAssurance current = stored.toAssurance(sessionId);
      if (!current.belongsTo(tenant, subject) || !current.sameIssuerAs(proof)) {
        return Result.failure(new AssuranceStoreRefusal.SubjectMismatch());
      }
      AuthenticationAssurance next = current.withProof(proof, now);
      if (next != current) {
        table().put(key, StoredAuthenticationAssurance.of(next));
        noteUpdated(next.updatedAt());
      }
      return Result.success(next);
    });
  }

  @Override
  public Result<AuthenticationAssurance, AssuranceStoreRefusal> withholdRoles(
      SessionId sessionId, Set<RoleName> roles, Instant now) {
    String key = keyOf(sessionId);
    requireNonNull(roles, "roles must not be null");
    requireNonNull(now, "now must not be null");
    return storage.writeRestriction(() -> {
      StoredAuthenticationAssurance stored = table().get(key);
      if (stored == null) {
        return Result.failure(new AssuranceStoreRefusal.NotFound());
      }
      AuthenticationAssurance next =
          stored.toAssurance(sessionId).withWithheldRoles(roles, now);
      table().put(key, StoredAuthenticationAssurance.of(next));
      noteUpdated(next.updatedAt());
      return Result.success(next);
    });
  }

  @Override
  public Result<AuthenticationAssurance, AssuranceStoreRefusal> rekey(SessionId from,
                                                                      SessionId to) {
    String fromKey = keyOf(requireNonNull(from, "from must not be null"));
    String toKey = keyOf(requireNonNull(to, "to must not be null"));
    return storage.write(() -> {
      StoredAuthenticationAssurance stored = table().get(fromKey);
      if (stored == null) {
        return Result.failure(new AssuranceStoreRefusal.NotFound());
      }
      if (from.equals(to)) {
        return Result.success(stored.toAssurance(from));
      }
      if (table().containsKey(toKey)) {
        return Result.failure(new AssuranceStoreRefusal.TargetOccupied());
      }
      AuthenticationAssurance moved = stored.toAssurance(from).withSessionId(to);
      table().remove(fromKey);
      table().put(toKey, StoredAuthenticationAssurance.of(moved));
      return Result.success(moved);
    });
  }

  @Override
  public boolean remove(SessionId sessionId) {
    String key = keyOf(sessionId);
    return storage.writeRestriction(() -> table().remove(key) != null);
  }

  @Override
  public int removeAllFor(TenantId tenant, SubjectId subject) {
    String tenantValue = requireNonNull(tenant, "tenant must not be null").value();
    String subjectValue = requireNonNull(subject, "subject must not be null").value();
    return storage.writeRestriction(() -> table().removeIf(
        (key, stored) -> stored.belongsTo(tenantValue, subjectValue)));
  }

  @Override
  public int purgeUpdatedBefore(Instant cutoff) {
    requireNonNull(cutoff, "cutoff must not be null");
    return storage.writeRestriction(() -> table().removeIf(
        (key, stored) -> stored.updatedAt().isBefore(cutoff)));
  }

  /**
   * RF02: drops the assurances of a full table that have not changed within the maximum session
   * lifetime before {@code now}. Runs under the write lock of {@link #recordProof}; skipped while
   * the last scan showed that none can have aged out yet.
   */
  private void dropStale(Instant now) {
    if (noStaleBefore != null && now.isBefore(noStaleBefore)) {
      return;
    }
    Instant cutoff;
    try {
      cutoff = now.minus(maxSessionLifetime);
    } catch (DateTimeException | ArithmeticException outOfRange) {
      cutoff = Instant.MIN;
    }
    Instant threshold = cutoff;
    Instant[] oldestKept = {null};
    table().removeIf((key, stored) -> {
      Instant updatedAt = stored.updatedAt();
      if (updatedAt.isBefore(threshold)) {
        return true;
      }
      if (oldestKept[0] == null || updatedAt.isBefore(oldestKept[0])) {
        oldestKept[0] = updatedAt;
      }
      return false;
    });
    noStaleBefore = oldestKept[0] == null ? null : staleFrom(oldestKept[0]);
  }

  /** A change at {@code updatedAt} may age out before what the last scan noted. */
  private void noteUpdated(Instant updatedAt) {
    if (noStaleBefore != null) {
      Instant staleFrom = staleFrom(updatedAt);
      if (staleFrom.isBefore(noStaleBefore)) {
        noStaleBefore = staleFrom;
      }
    }
  }

  private Instant staleFrom(Instant updatedAt) {
    try {
      return updatedAt.plus(maxSessionLifetime);
    } catch (DateTimeException | ArithmeticException outOfRange) {
      return Instant.MAX;
    }
  }

  @Override
  public String toString() {
    return "EclipseStoreAuthenticationAssuranceStore[size=" + storage.read(() -> table().size())
        + "]";
  }
}
