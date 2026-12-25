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
package eu.jsentinel.jcustos.replay.impl;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.replay.api.JtiStore;
import eu.jsentinel.jcustos.replay.api.ReplayError;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;

/**
 * In-memory {@link JtiStore} (V00.79): a sliding window of seen {@code jti}s, bounded by
 * a capacity (default {@link CapacityBound#DEFAULT_MAX_ENTRIES}, 100k). A {@code jti} seen
 * within its validity window is a replay; once a {@code jti}'s {@code expiresAt} has passed it
 * may be recorded again (its proof's window is over). When the capacity bound is hit, expired
 * entries are purged first and, if still full, the entry with the <strong>soonest expiry</strong>
 * (shortest remaining replay window) is evicted — never the least-recently-used one. This
 * <em>mitigates</em> the flood-evict-replay weakness of the old LRU policy (a flooding attacker
 * now evicts the entry closest to expiry, i.e. the one with the least remaining replay value) but
 * does <strong>not</strong> fully close it on a single JVM (JS-SEC-008): a sustained flood of
 * freshly-issued proofs can still evict a victim's still-live {@code jti} within its window.
 * A production DPoP resource server must therefore use a shared atomic {@code SET-NX + TTL}
 * store (Redis / JDBC) — that is the real replay defense. The naive
 * fail-closed-reject-on-full alternative is intentionally avoided: it turns the narrow
 * replay window into a trivial full DoS. For a single JVM only — a multi-node deployment
 * needs a shared store. Thread-safe (synchronised on the store instance).
 *
 * <p><strong>ER37 (CWE-407):</strong> next to the digest map the store keeps an index of its
 * entries ordered by expiry. Finding the soonest-to-expire entry and purging expired entries no
 * longer scans the whole store under the lock: recording a {@code jti} costs {@code O(log n)},
 * and every expired entry is purged exactly once, so the purge is amortised {@code O(log n)} per
 * entry. Until 00.87.00 every {@code record} on a full store scanned all entries twice while
 * holding the monitor, so a flood of fresh proofs throttled every DPoP check of the JVM to a few
 * hundred per second. The digest of the {@code jti} is computed before the lock is taken.
 *
 * <p><strong>JS-SEC-148 (CWE-770):</strong> the store keeps the SHA-256 digest of a {@code jti},
 * never the {@code jti} itself. The capacity bound counts entries, not bytes, so a caller-chosen
 * {@code jti} of several thousand characters used to turn 100 000 entries into several hundred
 * megabytes of heap. Every entry now has the same small size whatever the caller sends, and the
 * identifier is no longer held in clear text.
 */
@ExperimentalJCustosApi
public final class InMemoryJtiStore implements JtiStore {

  /**
   * Default capacity bound on retained {@code jti}s.
   *
   * @deprecated since 00.87.00, for removal: the bound of every attacker-keyed in-memory store
   *     lives in {@link CapacityBound#DEFAULT_MAX_ENTRIES}; this constant is an alias of it
   *     (ER37, decision ER37-D1).
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static final int DEFAULT_MAX_ENTRIES = CapacityBound.DEFAULT_MAX_ENTRIES;

  /** Orders the expiry index by expiry, then by digest so that equal expiries stay distinct. */
  private static final Comparator<Expiry> BY_EXPIRY =
      Comparator.comparing(Expiry::expiresAt).thenComparing(Expiry::key);

  private final int maxEntries;
  private final Supplier<Instant> clock;
  /** Keyed by the SHA-256 digest of the jti (JS-SEC-148) — never by the jti itself. */
  private final Map<String, Instant> seen = new HashMap<>();
  /** ER37: every entry of {@link #seen}, ordered by expiry; kept in step on every put and remove. */
  private final NavigableSet<Expiry> byExpiry = new TreeSet<>(BY_EXPIRY);

  /** Creates a store bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} on the system clock. */
  public InMemoryJtiStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES, Instant::now);
  }

  /**
   * Creates a store with its own capacity and clock.
   *
   * @param maxEntries the capacity bound on retained {@code jti}s
   * @param clock the time source deciding whether an entry has expired
   * @throws IllegalArgumentException if {@code maxEntries < 1} ({@link CapacityBound#requirePositiveCapacity})
   */
  public InMemoryJtiStore(int maxEntries, Supplier<Instant> clock) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  @Override
  public Result<Boolean, ReplayError> record(String jti, Instant expiresAt) {
    Objects.requireNonNull(jti, "jti");
    Objects.requireNonNull(expiresAt, "expiresAt");
    // JS-SEC-148 (CWE-770): constant entry size — record the digest, not the caller-chosen value.
    // ER37: hashing needs no shared state, so it runs before the lock is taken.
    String key = digestOf(jti);
    synchronized (this) {
      Instant now = clock.get();
      Instant existing = seen.get(key);
      if (existing != null && existing.isAfter(now)) {
        return Result.failure(ReplayError.replayDetected());
      }
      if (existing == null && seen.size() >= maxEntries) {
        evictOne(now);
      }
      if (existing != null) {
        // re-recording an expired jti: drop its old index entry before the new one is added
        byExpiry.remove(new Expiry(existing, key));
      }
      seen.put(key, expiresAt);
      byExpiry.add(new Expiry(expiresAt, key));
      return Result.success(Boolean.TRUE);
    }
  }

  /** Package-visible for tests: the keys the store retains (JS-SEC-148 — digests, 43 characters). */
  synchronized Set<String> trackedKeys() {
    return Set.copyOf(seen.keySet());
  }

  /** Package-visible for tests: the number of entries in the expiry index (ER37). */
  synchronized int indexSize() {
    return byExpiry.size();
  }

  private static String digestOf(String jti) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(jti.getBytes(StandardCharsets.UTF_8));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is required but unavailable", e);
    }
  }

  private void evictOne(Instant now) {
    // Purge everything already expired (free to drop — its replay window is over). The index is
    // ordered by expiry, so the expired entries are its head: each is removed exactly once.
    while (!byExpiry.isEmpty() && !byExpiry.first().expiresAt().isAfter(now)) {
      seen.remove(byExpiry.pollFirst().key());
    }
    if (seen.size() < maxEntries) {
      return;
    }
    // Still full: drop the entry with the smallest expiresAt (shortest remaining window).
    Expiry soonest = byExpiry.pollFirst();
    if (soonest != null) {
      seen.remove(soonest.key());
    }
  }

  /** An entry of the expiry index: when the digest {@code key} stops being a replay. */
  private record Expiry(Instant expiresAt, String key) {
  }
}
