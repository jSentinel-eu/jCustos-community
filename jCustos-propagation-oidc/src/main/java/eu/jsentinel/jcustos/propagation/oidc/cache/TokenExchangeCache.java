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


import java.time.Instant;
import java.util.Optional;

/**
 * V00.74 cache for exchanged / minted tokens.
 *
 * <p>Keys are opaque strings. Since 00.87.00 (SL192, CWE-488) the strategies derive them from
 * every input that determines the minted token — the kind of strategy, the token endpoint, the
 * client id, the audience, the scope, the strategy name for client credentials and the SHA-256
 * digest of the subject token for a token exchange — in an unambiguous encoding, and no key
 * contains a token in clear text. One instance may therefore be shared by several strategies,
 * including strategies for different issuers or tenant realms with the same client id. An
 * implementation must treat a key as an exact-match identifier and must not derive anything from
 * its content. Entries written by a version before 00.87.00 under the old keys are not found
 * again; the strategies fetch new tokens once.
 *
 * <p>Implementations must be thread-safe (SC075, CWE-367): the strategies call {@link #get} and
 * {@link #put} concurrently from request threads, and a bound an implementation promises must
 * hold under concurrent calls, not only for one thread.
 *
 * <p>{@link #NONE} disables caching — every {@code resolve(...)} call
 * goes to the IDP. Useful for development; surfaces as
 * {@code propagation/cache-explicitly-disabled} INFO in the
 * diagnostics report.
 *
 * @since 00.74.00
 */
public interface TokenExchangeCache {

  /** No-op cache — every resolve goes to the IDP. */
  TokenExchangeCache NONE = new TokenExchangeCache() {
    @Override
    public Optional<CachedEntry> get(String key) {
      return Optional.empty();
    }

    @Override
    public void put(String key, CachedEntry value) {
    }

    @Override
    public void clear() {
    }
  };

  /** @return the cached value if present and not expired */
  Optional<CachedEntry> get(String key);

  /** Store {@code value} under {@code key}. */
  void put(String key, CachedEntry value);

  /** Drop all entries. */
  void clear();

  /** Cached token-endpoint response. */
  record CachedEntry(String accessToken, Instant expiresAt) {

    /**
     * Masks the access token (JS-SEC-127, CWE-532).
     *
     * @return a description with the expiry only
     */
    @Override
    public String toString() {
      return "CachedEntry[accessToken=***, expiresAt=" + expiresAt + "]";
    }
  }
}
