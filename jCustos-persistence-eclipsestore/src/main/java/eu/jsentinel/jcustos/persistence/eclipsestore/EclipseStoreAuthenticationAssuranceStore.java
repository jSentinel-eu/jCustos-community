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
 * bound of entries per store; a full store refuses a new session and displaces nothing
 * (CWE-770). {@link #purgeUpdatedBefore} and {@link #removeAllFor} scan the table.</p>
 */
final class EclipseStoreAuthenticationAssuranceStore implements AuthenticationAssuranceStore {

  /** Diagnostic namespace of the capacity code. */
  static final String CAPACITY_NAMESPACE = "persistence/assurance-store";

  /** Domain of the key digest, so that it is no digest of the session id used elsewhere. */
  private static final byte[] KEY_DOMAIN =
      "jcustos/assurance-session/v1\u0000".getBytes(StandardCharsets.UTF_8);

  private final EclipseStoreJCustosStorage storage;

  EclipseStoreAuthenticationAssuranceStore(EclipseStoreJCustosStorage storage) {
    this.storage = storage;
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
          return Result.failure(new AssuranceStoreRefusal.CapacityExceeded(
              CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE)));
        }
        AuthenticationAssurance first =
            AuthenticationAssurance.first(sessionId, tenant, subject, proof, now);
        table().put(key, StoredAuthenticationAssurance.of(first));
        return Result.success(first);
      }
      AuthenticationAssurance current = stored.toAssurance(sessionId);
      if (!current.belongsTo(tenant, subject) || !current.sameIssuerAs(proof)) {
        return Result.failure(new AssuranceStoreRefusal.SubjectMismatch());
      }
      AuthenticationAssurance next = current.withProof(proof, now);
      if (next != current) {
        table().put(key, StoredAuthenticationAssurance.of(next));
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
    return storage.write(() -> {
      StoredAuthenticationAssurance stored = table().get(key);
      if (stored == null) {
        return Result.failure(new AssuranceStoreRefusal.NotFound());
      }
      AuthenticationAssurance next =
          stored.toAssurance(sessionId).withWithheldRoles(roles, now);
      table().put(key, StoredAuthenticationAssurance.of(next));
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
    return storage.write(() -> table().remove(key) != null);
  }

  @Override
  public int removeAllFor(TenantId tenant, SubjectId subject) {
    String tenantValue = requireNonNull(tenant, "tenant must not be null").value();
    String subjectValue = requireNonNull(subject, "subject must not be null").value();
    return storage.write(() -> table().removeIf(
        (key, stored) -> stored.belongsTo(tenantValue, subjectValue)));
  }

  @Override
  public int purgeUpdatedBefore(Instant cutoff) {
    requireNonNull(cutoff, "cutoff must not be null");
    return storage.write(() -> table().removeIf(
        (key, stored) -> stored.updatedAt().isBefore(cutoff)));
  }

  @Override
  public String toString() {
    return "EclipseStoreAuthenticationAssuranceStore[size=" + storage.read(() -> table().size())
        + "]";
  }
}
