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
package eu.jsentinel.jcustos.oauth2;

/*-
 * #%L
 * jCustos OAuth2 — RP flows (token endpoint, auth-code, refresh, device)
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * In-process {@link RefreshTokenFamilyStore} (V00.77). Holds the current
 * refresh-token <em>hash</em> per family. {@link #consumeAndRotate} is atomic
 * under {@code synchronized}: presenting the current hash rotates the family to
 * the new hash; presenting anything else (an already-rotated token being
 * replayed, or a revoked family) revokes the family and reports
 * {@link RotationResult#REUSE_DETECTED}.
 *
 * <p>Since 00.84.10 the store also keeps, per family, the hashes it rotated away —
 * the last {@link RefreshTokenFamilyStore#ISSUED_HASH_HISTORY} issued hashes, the
 * current one included — and overrides {@link #classify}. The earlier hashes are
 * kept as 64-bit fingerprints (the first eight bytes of the SHA-256 of the hash
 * string), so a family costs at most fifteen {@code long}s beside its current hash;
 * the chance that a made-up hash matches one of them is about 15 in 2<sup>64</sup>.
 * {@link #recordIssued} starts a family's history afresh, and a revoked or evicted
 * family takes its history with it: its hashes are
 * {@link RefreshTokenFamilyStore.PresentedHash#UNKNOWN}.
 * Being in memory, the history does not outlive the process — which is why it is
 * part of the store: a persistent store keeps it in its storage.
 *
 * <p>Since 00.84.20 (SB50) a family that has rotated away more hashes than the ring
 * holds no longer calls a hash outside its history {@code UNKNOWN}: the store cannot
 * tell a made-up hash from one that fell out of the ring, and a caller that refuses an
 * {@code UNKNOWN} hash without revoking would let a thief who rotated a stolen token
 * {@value RefreshTokenFamilyStore#ISSUED_HASH_HISTORY} times keep the family. Such a
 * hash is {@link RefreshTokenFamilyStore.PresentedHash#UNDETERMINED}, and the caller
 * falls back to {@link #detectReuse}, which revokes on any hash that is not current.
 *
 * @since 00.77.00
 */
public final class InMemoryRefreshTokenFamilyStore implements RefreshTokenFamilyStore {

  /** Default retention of a revoked family id before it is forgotten. */
  public static final Duration DEFAULT_REVOKED_RETENTION = Duration.ofDays(7);

  // Insertion-ordered so the family seen first is the eviction candidate (JS-SEC-078,
  // CWE-770: family ids arrive from clients and were never bounded before 00.84.00).
  private final LinkedHashMap<String, Family> families = new LinkedHashMap<>();
  /** revoked family id → instant it may be forgotten. */
  private final LinkedHashMap<String, Instant> revokedFamilies = new LinkedHashMap<>();
  private final int maxFamilies;
  private final Duration revokedRetention;
  private final Clock clock;

  /** Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} families, revoked ids kept for seven days. */
  public InMemoryRefreshTokenFamilyStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES, DEFAULT_REVOKED_RETENTION, Clock.systemUTC());
  }

  /**
   * @param maxFamilies      upper bound on tracked families (current and revoked each);
   *                         at the bound the family seen first is evicted
   * @param revokedRetention how long a revoked family id is remembered so a replay
   *                         is still answered with {@code REUSE_DETECTED}
   * @param clock            time source for the retention
   * @since 00.84.00
   */
  public InMemoryRefreshTokenFamilyStore(int maxFamilies, Duration revokedRetention, Clock clock) {
    this.maxFamilies = CapacityBound.requirePositiveCapacity(maxFamilies);
    this.revokedRetention = Objects.requireNonNull(revokedRetention, "revokedRetention");
    if (revokedRetention.isZero() || revokedRetention.isNegative()) {
      throw new IllegalArgumentException("revokedRetention must be strictly positive");
    }
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /** @return number of families with a current token (test and diagnostics hook). */
  public synchronized int trackedFamilyCount() {
    return families.size();
  }

  /** @return number of revoked family ids still remembered. */
  public synchronized int revokedFamilyCount() {
    expireRevoked();
    return revokedFamilies.size();
  }

  @Override
  public synchronized void recordIssued(String familyId, String tokenHash) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(tokenHash, "tokenHash");
    revokedFamilies.remove(familyId);
    if (!families.containsKey(familyId) && families.size() >= maxFamilies) {
      String oldest = families.keySet().iterator().next();
      families.remove(oldest);
    }
    families.put(familyId, new Family(tokenHash));
  }

  @Override
  public synchronized RotationResult consumeAndRotate(String familyId, String presentedHash, String newHash) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(presentedHash, "presentedHash");
    Objects.requireNonNull(newHash, "newHash");
    if (isRevokedNow(familyId)) {
      return RotationResult.REUSE_DETECTED;
    }
    Family family = families.get(familyId);
    if (family != null && sameHash(family.current, presentedHash)) {
      family.rotateTo(newHash);
      return RotationResult.ROTATED;
    }
    // an already-rotated or unknown token was replayed — theft signal (BCP 9700)
    revokeFamily(familyId);
    return RotationResult.REUSE_DETECTED;
  }

  @Override
  public synchronized RotationResult detectReuse(String familyId, String presentedHash) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(presentedHash, "presentedHash");
    if (isRevokedNow(familyId)) {
      return RotationResult.REUSE_DETECTED;
    }
    Family family = families.get(familyId);
    if (family != null && sameHash(family.current, presentedHash)) {
      return RotationResult.ROTATED; // current — safe to forward, no rotation yet
    }
    // an already-rotated or unknown token was replayed — revoke before the AS call
    revokeFamily(familyId);
    return RotationResult.REUSE_DETECTED;
  }

  @Override
  public synchronized void revokeFamily(String familyId) {
    Objects.requireNonNull(familyId, "familyId");
    families.remove(familyId);
    expireRevoked();
    if (!revokedFamilies.containsKey(familyId) && revokedFamilies.size() >= maxFamilies) {
      String oldest = revokedFamilies.keySet().iterator().next();
      revokedFamilies.remove(oldest);
    }
    revokedFamilies.put(familyId, clock.instant().plus(revokedRetention));
  }

  /**
   * Classifies a presented hash against the family's history without any side effect
   * (00.84.10, R9). A hash outside the history of a family that has rotated away more
   * hashes than the history holds is {@link PresentedHash#UNDETERMINED} (00.84.20, SB50).
   *
   * @since 00.84.10
   */
  @Override
  public synchronized PresentedHash classify(String familyId, String presentedHash) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(presentedHash, "presentedHash");
    // a revoked family was removed from the map, so it lands here as well
    Family family = families.get(familyId);
    if (family == null) {
      return PresentedHash.UNKNOWN;
    }
    if (sameHash(family.current, presentedHash)) {
      return PresentedHash.CURRENT;
    }
    if (family.rotatedAway(fingerprint(presentedHash))) {
      return PresentedHash.PREVIOUSLY_ISSUED;
    }
    // SB50: once the ring has overflowed, a hash outside it may be one the family issued.
    return family.historyComplete() ? PresentedHash.UNKNOWN : PresentedHash.UNDETERMINED;
  }

  /** @return whether {@code familyId} is revoked and still within its retention (test/diagnostic aid). */
  public synchronized boolean isRevoked(String familyId) {
    return isRevokedNow(familyId);
  }

  private boolean isRevokedNow(String familyId) {
    expireRevoked();
    return revokedFamilies.containsKey(familyId);
  }

  /** Forgets revoked ids whose retention has passed; insertion order makes this a prefix scan. */
  private void expireRevoked() {
    Instant now = clock.instant();
    Iterator<Map.Entry<String, Instant>> it = revokedFamilies.entrySet().iterator();
    while (it.hasNext()) {
      Map.Entry<String, Instant> entry = it.next();
      if (entry.getValue().isAfter(now)) {
        break;
      }
      it.remove();
    }
  }

  /**
   * Compares a presented hash with a stored one in time that depends on the lengths only, not
   * on the position of the first difference (SA44, CWE-208). Exact like {@link String#equals}:
   * every UTF-16 unit is compared, so no two different strings are taken for the same hash.
   */
  static boolean sameHash(String stored, String presented) {
    int difference = stored.length() ^ presented.length();
    int common = Math.min(stored.length(), presented.length());
    for (int i = 0; i < common; i++) {
      difference |= stored.charAt(i) ^ presented.charAt(i);
    }
    return difference == 0;
  }

  /** The first eight bytes of the SHA-256 of {@code hash}: what the history keeps of an earlier hash. */
  private static long fingerprint(String hash) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(hash.getBytes(StandardCharsets.UTF_8));
      return ByteBuffer.wrap(digest).getLong();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /** One family: its current hash and a ring of the fingerprints of the hashes rotated away. */
  private static final class Family {
    private final long[] earlier = new long[ISSUED_HASH_HISTORY - 1];
    private String current;
    private int size;
    private int next;
    /** Whether every hash the family rotated away is still in the ring (SB50). */
    private boolean complete = true;

    Family(String current) {
      this.current = current;
    }

    void rotateTo(String newHash) {
      if (sameHash(current, newHash)) {
        return; // the authorisation server kept the token; nothing was rotated away
      }
      if (size == earlier.length) {
        complete = false; // the oldest fingerprint is overwritten below
      }
      earlier[next] = fingerprint(current);
      next = (next + 1) % earlier.length;
      size = Math.min(size + 1, earlier.length);
      current = newHash;
    }

    boolean historyComplete() {
      return complete;
    }

    boolean rotatedAway(long fingerprint) {
      for (int i = 0; i < size; i++) {
        if (earlier[i] == fingerprint) {
          return true;
        }
      }
      return false;
    }
  }
}
