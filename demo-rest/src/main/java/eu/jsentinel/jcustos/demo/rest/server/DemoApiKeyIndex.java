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
package eu.jsentinel.jcustos.demo.rest.server;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.ApiKeyIssued;
import eu.jsentinel.jcustos.audit.ApiKeyRevoked;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * What the demo knows about an API key beyond its {@link ApiKeyRecord} (SB32, CWE-613,
 * CWE-269).
 * <p>
 * {@link ApiKeyRecord} carries neither the security version of its subject at the time the
 * key was minted nor the administrator who minted it. Both are needed to end a key when
 * its account changes:
 * <ul>
 *   <li>The <strong>version snapshot</strong> lets {@link DemoSubjectResolver} hand the
 *       {@code RestJCustosVersionFilter} a version context for an {@code X-Api-Key}
 *       request, so every bump of the subject's version - a role change, a deletion, a
 *       disabled account - answers the key with {@code 401 SessionStale}, exactly as it
 *       answers a bearer token issued before the bump.</li>
 *   <li>The <strong>accountable accounts</strong> are the user who minted the key and,
 *       when that request itself came with an API key, everyone accountable for that key.
 *       When one of them is deleted or loses {@code admin:roles}, every key they are
 *       accountable for is revoked
 *       ({@link #revokeAccountableTo(String, Instant, String, ApiKeyRevoked.Reason)}).</li>
 * </ul>
 * The index lives in memory, like the demo's key store. Once the library's record offers an
 * issuer field, the accountable accounts move there.
 * <p>
 * SL073 (CWE-778, CWE-1053, since 00.87.00): the index also keeps the account that issued each
 * key, lists the keys it knows for {@code GET /api/admin/api-keys} ({@link #inventory}), and
 * every revocation through it publishes one {@link ApiKeyRevoked} per key that it actually
 * revoked, with the reason and the account behind it ({@link #auditRevoked}); the issue is
 * published as {@link ApiKeyIssued} ({@link #auditIssued}). The events carry the first
 * characters of the key hash only. A failing audit sink never stops a revocation
 * ({@link SafeAuditPublisher}).
 * <p>
 * An entry is registered <em>before</em> its key is saved (SB32), so a key the store does not
 * hold yet is no reason to drop its entry: the listing skips it and keeps the entry. Entries
 * leave the index only through {@link #purgeExpired(Instant)}, once the expiry recorded with
 * them has passed - the same rule by which the store purges the key itself. Dropping an entry
 * for want of a stored record would let a listing that runs between {@code register} and
 * {@code save} leave a key that is never listed and that the loss of its issuer's rights no
 * longer revokes.
 */
final class DemoApiKeyIndex {

  /** Guard of the API-key audit events: a failing sink is counted and logged, never thrown. */
  private static final SafeAuditPublisher AUDIT = new SafeAuditPublisher(DemoApiKeyIndex.class);

  /** Version snapshot, accountable accounts, issuer and expiry of one key. */
  private record Entry(JCustosVersion snapshot, Set<String> accountable, String issuedBy,
                       Instant expiresAt) {

    /** The rule of {@link ApiKeyRecord#isExpired(Instant)}; without an expiry never. */
    boolean expiredAt(Instant now) {
      return expiresAt != null && !now.isBefore(expiresAt);
    }
  }

  /**
   * One key as the inventory lists it (SL073).
   *
   * @param record   the stored record
   * @param issuedBy the account that issued the key; {@code null} when unknown
   */
  record InventoryEntry(ApiKeyRecord record, String issuedBy) {
  }

  private final ApiKeyStore store;
  private final TokenHasher hasher;
  private final Map<String, Entry> entries = new ConcurrentHashMap<>();

  /**
   * @param store  the store the keys are saved in; non-null
   * @param hasher the deterministic hasher the keys are stored under; non-null
   */
  DemoApiKeyIndex(ApiKeyStore store, TokenHasher hasher) {
    this.store = Objects.requireNonNull(store, "store");
    this.hasher = Objects.requireNonNull(hasher, "hasher");
  }

  /** @return the key store this index belongs to */
  ApiKeyStore store() {
    return store;
  }

  /** @return the hash the store keeps {@code plainKey} under */
  String hash(String plainKey) {
    return hasher.hash(plainKey.toCharArray());
  }

  /**
   * Records what a freshly minted key needs for its later checks, with the account that
   * issued it and its expiry (SL073). Called before the key is saved (SB32).
   *
   * @param keyHash     the stored hash of the key; non-null
   * @param snapshot    the subject's security version when the key was minted; non-null
   * @param accountable the accounts accountable for the key; non-null
   * @param issuedBy    the account that issued the key; {@code null} when unknown
   * @param expiresAt   the expiry of the key; {@code null} for a key without one, whose entry
   *                    is then never purged
   */
  void register(String keyHash, JCustosVersion snapshot, Set<String> accountable,
                String issuedBy, Instant expiresAt) {
    entries.put(Objects.requireNonNull(keyHash, "keyHash"),
        new Entry(Objects.requireNonNull(snapshot, "snapshot"), Set.copyOf(accountable),
            issuedBy, expiresAt));
  }

  /**
   * Drops the entries whose recorded expiry has passed at {@code now} (SL073) - the keys the
   * store purges by the same rule. An entry whose key is not saved yet stays.
   *
   * @param now the instant to compare against; non-null
   * @return the number of entries dropped
   */
  int purgeExpired(Instant now) {
    Objects.requireNonNull(now, "now");
    int dropped = 0;
    for (Map.Entry<String, Entry> entry : entries.entrySet()) {
      if (entry.getValue().expiredAt(now) && entries.remove(entry.getKey(), entry.getValue())) {
        dropped++;
      }
    }
    return dropped;
  }

  /** @return the account that issued the key; {@code null} for an unknown key */
  String issuedBy(String keyHash) {
    Entry entry = entries.get(keyHash);
    return entry == null ? null : entry.issuedBy();
  }

  /**
   * The keys of the default tenant this index knows - every key the demo minted - with their
   * stored records, oldest first (SL073). An entry whose key the store does not hold is
   * skipped but kept: it may belong to a key that is being minted right now, registered
   * before its save (SB32). Expired entries leave through {@link #purgeExpired(Instant)}.
   *
   * @return the inventory; never {@code null}
   */
  List<InventoryEntry> inventory() {
    List<InventoryEntry> listed = new ArrayList<>();
    for (Map.Entry<String, Entry> entry : entries.entrySet()) {
      Optional<ApiKeyRecord> record = store.findByHash(entry.getKey());
      if (record.isEmpty()) {
        // SB32: registered before the save - never drop an entry the save may still follow
        continue;
      }
      if (TenantId.DEFAULT.equals(record.get().tenant())) {
        listed.add(new InventoryEntry(record.get(), entry.getValue().issuedBy()));
      }
    }
    listed.sort(Comparator.comparing(e -> e.record().createdAt()));
    return listed;
  }

  /**
   * Publishes {@link ApiKeyIssued} for a stored key (SL073).
   *
   * @param record   the stored record; non-null
   * @param issuedBy the account that issued it; may be {@code null}
   */
  static void auditIssued(ApiKeyRecord record, String issuedBy) {
    AUDIT.publish(JCustosServiceResolver.securityAuditService(), () -> new ApiKeyIssued(
        Instant.now(Clock.systemUTC()), record.tenant().value(),
        record.subjectId().value(), issuedBy, ApiKeyIssued.hashPrefixOf(record.keyHash()),
        record.name(), scopesOf(record), record.expiresAt().orElse(null)));
  }

  /**
   * Publishes {@link ApiKeyRevoked} for a key a revocation just took effect on (SL073).
   *
   * @param record    the record as it was before the revocation; non-null
   * @param revokedBy the account that revoked it, or whose change caused the revocation; may
   *                  be {@code null}
   * @param reason    why; non-null
   */
  static void auditRevoked(ApiKeyRecord record, String revokedBy, ApiKeyRevoked.Reason reason) {
    AUDIT.publish(JCustosServiceResolver.securityAuditService(), () -> new ApiKeyRevoked(
        Instant.now(Clock.systemUTC()), record.tenant().value(),
        record.subjectId().value(), revokedBy, ApiKeyIssued.hashPrefixOf(record.keyHash()),
        record.name(), reason));
  }

  /** The scopes of a record, sorted and separated by a single space. */
  static String scopesOf(ApiKeyRecord record) {
    return record.scopes().stream().map(PermissionName::value).sorted()
        .collect(Collectors.joining(" "));
  }

  /**
   * @return the subject's security version when the key was minted;
   *     {@link JCustosVersion#INITIAL} for a key the demo did not mint itself, so that any
   *     bump of its subject's version ends it
   */
  JCustosVersion snapshot(String keyHash) {
    Entry entry = entries.get(keyHash);
    return entry == null ? JCustosVersion.INITIAL : entry.snapshot();
  }

  /** @return the accounts accountable for the key; empty for an unknown key */
  Set<String> accountable(String keyHash) {
    Entry entry = entries.get(keyHash);
    return entry == null ? Set.of() : entry.accountable();
  }

  /**
   * Looks the key up without publishing audit events or touching its last use: the
   * {@code ApiKeyUsed} / {@code ApiKeyDenied} events come from the subject resolution, this
   * lookup only mirrors its decision for the version context.
   *
   * @return the record when the key is known, of the default tenant, not revoked and not
   *     expired at {@code now}
   */
  Optional<ApiKeyRecord> findActive(String plainKey, Instant now) {
    if (plainKey == null || plainKey.isBlank()) {
      return Optional.empty();
    }
    return store.findByHash(hash(plainKey))
        .filter(record -> TenantId.DEFAULT.equals(record.tenant()))
        .filter(record -> record.isActive(now));
  }

  /**
   * Revokes every unrevoked key {@code subject} holds in {@code store} and publishes one
   * {@link ApiKeyRevoked} per key this call revoked (SL073).
   *
   * @param revokedBy the account whose change caused the revocation; may be {@code null}
   * @param reason    the reason the events carry; non-null
   * @return the number of keys revoked by this call
   */
  static int revokeHeldBy(ApiKeyStore store, SubjectId subject, Instant now, String revokedBy,
                          ApiKeyRevoked.Reason reason) {
    Objects.requireNonNull(reason, "reason");
    int revoked = 0;
    for (ApiKeyRecord record : store.listBySubject(TenantId.DEFAULT, subject)) {
      if (!record.isRevoked() && store.revoke(record.keyHash(), now)) {
        revoked++;
        auditRevoked(record, revokedBy, reason);
      }
    }
    return revoked;
  }

  /**
   * A {@link CredentialChangeListener} for the demo's account lifecycle: when an account is
   * disabled, locked or marked compromised, it revokes every key the account is accountable
   * for as issuer (SB32 follow-up to SB08). The keys the account holds itself are revoked by
   * the shipped {@code RevokingCredentialChangeListener} with {@code Builder.apiKeys(...)}
   * (SC007, since 00.87.00); it cannot reach the keys an account issued for other subjects,
   * which only this index knows. A password change or reset leaves the keys alone, as the
   * issuer keeps its rights.
   *
   * @return the listener; to be composed with the shipped one
   */
  CredentialChangeListener revokingOnAccountShutdown() {
    return (username, cause, at) -> {
      boolean shut = switch (cause) {
        case ACCOUNT_DISABLED, ACCOUNT_LOCKED, ACCOUNT_COMPROMISED -> true;
        default -> false;
      };
      if (!shut) {
        return;
      }
      int issued = revokeAccountableTo(username, at, username,
          ApiKeyRevoked.Reason.ACCOUNT_SHUT);
      HasLogger.staticLogger().info("Account {} shut ({}): {} issued API keys revoked",
          username, cause, issued);
    };
  }

  /**
   * Revokes every key {@code username} is accountable for - the keys they minted, and the
   * keys minted with one of those - and publishes one {@link ApiKeyRevoked} per key this call
   * revoked (SL073).
   *
   * @param revokedBy the account whose change caused the revocation; may be {@code null}
   * @param reason    the reason the events carry; non-null
   * @return the number of keys revoked by this call
   */
  int revokeAccountableTo(String username, Instant now, String revokedBy,
                          ApiKeyRevoked.Reason reason) {
    Objects.requireNonNull(reason, "reason");
    int revoked = 0;
    for (Map.Entry<String, Entry> entry : entries.entrySet()) {
      if (!entry.getValue().accountable().contains(username)) {
        continue;
      }
      Optional<ApiKeyRecord> before = store.findByHash(entry.getKey());
      if (store.revoke(entry.getKey(), now)) {
        revoked++;
        before.ifPresent(record -> auditRevoked(record, revokedBy, reason));
      }
    }
    return revoked;
  }
}
