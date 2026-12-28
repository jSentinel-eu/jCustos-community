/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.propagation.oidc.cache;


import java.time.Clock;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeSet;

/**
 * In-process {@link TokenExchangeCache}. Soft-skew TTL — entries are
 * considered expired {@code skewSeconds} before their advertised
 * {@code expiresAt}.
 * <p>
 * Bounded (JS-SEC-015 / CWE-770): the map holds at most {@code maxEntries}
 * entries; a {@code put} of a new key at the bound first drops every expired
 * entry and then, if still at the bound, the entry that expires soonest, so a
 * high-churn / rotating-token workload cannot grow it without limit or keep
 * expired access tokens resident indefinitely. (Access tokens are
 * {@code String}s and cannot be zeroised; eviction drops the reference for GC.)
 * <p>
 * Thread-safe (SC075, CWE-367, since 00.87.00): check, sweep, eviction and
 * insertion are one critical section, and an expiry index keeps each of them
 * logarithmic, so {@code size()} never exceeds {@code maxEntries}, also under
 * concurrent {@code put} calls from request threads. Until 00.87.00 the steps
 * were separate operations on a concurrent map: simultaneous misses evicted
 * the same entry or none and all inserted, and the map grew far past the bound.
 * No call holds the lock during I/O - the token endpoint is called outside the
 * cache.
 *
 * @since 00.74.00
 */
public final class InMemoryTokenExchangeCache implements TokenExchangeCache {

  /** Default skew applied to {@code expiresAt} (30 seconds). */
  public static final long DEFAULT_SKEW_SECONDS = 30L;

  /** Default upper bound on cached entries (JS-SEC-015). */
  public static final int DEFAULT_MAX_ENTRIES = 10_000;

  /** Orders the expiry index: soonest expiry first, insertion order on a tie. */
  private static final Comparator<Slot> BY_EXPIRY =
      Comparator.comparing((Slot slot) -> slot.entry().expiresAt())
          .thenComparingLong(Slot::sequence);

  /** Guarded by {@code this}. */
  private final Map<String, Slot> entries = new HashMap<>();
  /** The slots of {@link #entries}, soonest expiry first; guarded by {@code this}. */
  private final TreeSet<Slot> byExpiry = new TreeSet<>(BY_EXPIRY);
  private final Clock clock;
  private final long skewSeconds;
  private final int maxEntries;
  /** Tie-breaker of the expiry index; guarded by {@code this}. */
  private long nextSequence;

  private record Slot(String key, CachedEntry entry, long sequence) {
  }

  public InMemoryTokenExchangeCache() {
    this(Clock.systemUTC(), DEFAULT_SKEW_SECONDS, DEFAULT_MAX_ENTRIES);
  }

  public InMemoryTokenExchangeCache(Clock clock, long skewSeconds) {
    this(clock, skewSeconds, DEFAULT_MAX_ENTRIES);
  }

  public InMemoryTokenExchangeCache(Clock clock, long skewSeconds, int maxEntries) {
    if (maxEntries < 1) {
      throw new IllegalArgumentException("maxEntries must be >= 1");
    }
    this.clock = clock;
    this.skewSeconds = skewSeconds;
    this.maxEntries = maxEntries;
  }

  @Override
  public synchronized Optional<CachedEntry> get(String key) {
    Slot slot = entries.get(key);
    if (slot == null) return Optional.empty();
    if (!nowSkewed().isBefore(slot.entry().expiresAt())) {
      remove(slot);
      return Optional.empty();
    }
    return Optional.of(slot.entry());
  }

  @Override
  public synchronized void put(String key, CachedEntry value) {
    Objects.requireNonNull(key, "key");
    Objects.requireNonNull(value, "value");
    Objects.requireNonNull(value.expiresAt(), "value.expiresAt");
    // JS-SEC-015 (CWE-770), SC075 (CWE-367): one critical section keeps the bound hard.
    Slot previous = entries.get(key);
    if (previous != null) {
      // overwriting a key never evicts another entry
      remove(previous);
    } else if (entries.size() >= maxEntries) {
      dropExpired(nowSkewed());
      if (entries.size() >= maxEntries) {
        remove(byExpiry.first());
      }
    }
    Slot slot = new Slot(key, value, nextSequence++);
    entries.put(key, slot);
    byExpiry.add(slot);
  }

  @Override
  public synchronized void clear() {
    entries.clear();
    byExpiry.clear();
  }

  /** @return the number of cached entries, for tests; never more than {@code maxEntries} */
  synchronized int size() {
    return entries.size();
  }

  private Instant nowSkewed() {
    return Instant.now(clock).plusSeconds(skewSeconds);
  }

  private void dropExpired(Instant nowSkewed) {
    while (!byExpiry.isEmpty() && !nowSkewed.isBefore(byExpiry.first().entry().expiresAt())) {
      remove(byExpiry.first());
    }
  }

  private void remove(Slot slot) {
    entries.remove(slot.key());
    byExpiry.remove(slot);
  }
}
