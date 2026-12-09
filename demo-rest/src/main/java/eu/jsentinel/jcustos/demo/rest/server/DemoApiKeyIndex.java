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
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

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
 *       accountable for is revoked ({@link #revokeAccountableTo(String, Instant)}).</li>
 * </ul>
 * The index lives in memory, like the demo's key store. Once the library's record offers an
 * issuer field, the accountable accounts move there.
 */
final class DemoApiKeyIndex {

  /** Version snapshot and accountable accounts of one key. */
  private record Entry(JCustosVersion snapshot, Set<String> accountable) {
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
   * Records what a freshly minted key needs for its later checks.
   *
   * @param keyHash     the stored hash of the key; non-null
   * @param snapshot    the subject's security version when the key was minted; non-null
   * @param accountable the accounts accountable for the key; non-null
   */
  void register(String keyHash, JCustosVersion snapshot, Set<String> accountable) {
    entries.put(Objects.requireNonNull(keyHash, "keyHash"),
        new Entry(Objects.requireNonNull(snapshot, "snapshot"), Set.copyOf(accountable)));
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
   * Revokes every unrevoked key {@code subject} holds in {@code store}.
   *
   * @return the number of keys revoked by this call
   */
  static int revokeHeldBy(ApiKeyStore store, SubjectId subject, Instant now) {
    int revoked = 0;
    for (ApiKeyRecord record : store.listBySubject(TenantId.DEFAULT, subject)) {
      if (!record.isRevoked() && store.revoke(record.keyHash(), now)) {
        revoked++;
      }
    }
    return revoked;
  }

  /**
   * A {@link CredentialChangeListener} for the demo's account lifecycle: when an account is
   * disabled, locked or marked compromised, it revokes the keys the account holds and every
   * key it is accountable for as issuer (SB32 follow-up to SB08). The shipped
   * {@code RevokingCredentialChangeListener} bumps the account's version, which ends its own
   * keys through their snapshot, but cannot reach the keys it issued for other subjects.
   * A password change or reset leaves the keys alone, as the issuer keeps its rights.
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
      int held = revokeHeldBy(store, SubjectId.of(username), at);
      int issued = revokeAccountableTo(username, at);
      HasLogger.staticLogger().info("Account {} shut ({}): {} held and {} issued API keys revoked",
          username, cause, held, issued);
    };
  }

  /**
   * Revokes every key {@code username} is accountable for - the keys they minted, and the
   * keys minted with one of those.
   *
   * @return the number of keys revoked by this call
   */
  int revokeAccountableTo(String username, Instant now) {
    int revoked = 0;
    for (Map.Entry<String, Entry> entry : entries.entrySet()) {
      if (entry.getValue().accountable().contains(username)
          && store.revoke(entry.getKey(), now)) {
        revoked++;
      }
    }
    return revoked;
  }
}
