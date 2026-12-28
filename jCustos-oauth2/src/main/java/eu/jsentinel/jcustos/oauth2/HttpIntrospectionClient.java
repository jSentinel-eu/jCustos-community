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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.IntrospectionClient;
import eu.jsentinel.jcustos.oauth2.api.IntrospectionResult;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.api.TokenTypeHint;
import eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost;
import eu.jsentinel.jcustos.oauth2.internal.OAuth2Json;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * RFC 7662 token introspection over JDK {@link HttpClient} (V00.77). Caches each
 * decision keyed by the SHA-256 of the token, so a hot access token is not re-introspected on
 * every request while a revoked token still leaves the cache within the TTL. The raw token is
 * never used as a cache key and never logged.
 *
 * <p><strong>Cache and concurrency (SC073, CWE-400, CWE-770, since 00.87.00).</strong> Active
 * decisions are kept in a bounded least-recently-used map ({@link #DEFAULT_MAX_ENTRIES} entries
 * unless configured), each until {@code min(now + TTL, exp)} (JS-SEC-006). Inactive decisions are
 * kept in a separate, smaller map ({@link #DEFAULT_MAX_NEGATIVE_ENTRIES}) for at most
 * {@link #DEFAULT_NEGATIVE_TTL_MILLIS}, so the inactive results of unknown tokens a caller sends
 * cannot displace the active entries of real users. An expired entry is removed when it is read.
 * Concurrent look-ups of the same uncached token share one call to the endpoint; the waiting
 * callers receive its result, an endpoint error included, which is not cached. Up to 00.86.00 one
 * map in insertion order held both kinds - the oldest entry was evicted however often it was
 * read, and 4 096 unknown tokens pushed every active one out - and N concurrent look-ups of one
 * token made N calls. The number of concurrent introspections of different tokens is not limited
 * here (decision SC073-D1): a limit that refuses when exhausted would let unknown tokens refuse
 * the real users as well; throttle in front of the resource server instead.
 */
public final class HttpIntrospectionClient implements IntrospectionClient {

  /** Default TTL of an active decision in the cache. */
  public static final long DEFAULT_TTL_MILLIS = 60_000L;

  /**
   * The longest time an inactive decision is cached (SC073, concept V00.77 section 8.3); a
   * shorter TTL applies to it as well.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final long DEFAULT_NEGATIVE_TTL_MILLIS = 30_000L;

  /**
   * Default bound of the active entries.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int DEFAULT_MAX_ENTRIES = 4_096;

  /**
   * Default bound of the inactive entries (SC073).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int DEFAULT_MAX_NEGATIVE_ENTRIES = 1_024;

  private static final String CODE = "oauth2/introspection-endpoint";
  private static final String ABORTED = "introspection-aborted";
  private static final String INTERRUPTED = "introspection-interrupted";
  private static final String TIMED_OUT = "introspection-timeout";
  private static final float LOAD_FACTOR = 0.75f;
  private static final int INITIAL_CAPACITY = 64;

  private final HttpClient http;
  private final URI endpoint;
  private final ClientAuthentication clientAuthentication;
  private final long ttlMillis;
  private final long negativeTtlMillis;
  private final Map<String, CacheEntry> positiveCache;
  private final Map<String, CacheEntry> negativeCache;
  private final ConcurrentHashMap<String, CompletableFuture<Result<IntrospectionResult, OAuth2Error>>>
      inFlight = new ConcurrentHashMap<>();

  private record CacheEntry(IntrospectionResult result, long expiresAtMillis) {
  }

  public HttpIntrospectionClient(HttpClient http, URI endpoint,
      ClientAuthentication clientAuthentication) {
    this(http, endpoint, clientAuthentication, DEFAULT_TTL_MILLIS);
  }

  public HttpIntrospectionClient(HttpClient http, URI endpoint,
      ClientAuthentication clientAuthentication, long ttlMillis) {
    this(http, endpoint, clientAuthentication, ttlMillis, DEFAULT_MAX_ENTRIES,
        DEFAULT_MAX_NEGATIVE_ENTRIES);
  }

  /**
   * A client with its own cache bounds (SC073).
   *
   * @param http                 the HTTP client
   * @param endpoint             the introspection endpoint, {@code https}
   * @param clientAuthentication the client authentication at the endpoint
   * @param ttlMillis            the TTL of an active decision, not negative; an inactive one is
   *                             cached for at most {@link #DEFAULT_NEGATIVE_TTL_MILLIS}
   * @param maxEntries           the bound of the active entries, positive
   * @param maxNegativeEntries   the bound of the inactive entries, positive
   * @throws IllegalArgumentException for a negative TTL or a bound below one
   * @since 00.87.00
   */
  public HttpIntrospectionClient(HttpClient http, URI endpoint,
      ClientAuthentication clientAuthentication, long ttlMillis, int maxEntries,
      int maxNegativeEntries) {
    this.http = Objects.requireNonNull(http, "http");
    this.endpoint = EndpointSecurity.requireHttps(Objects.requireNonNull(endpoint, "endpoint"), CODE);
    this.clientAuthentication = Objects.requireNonNull(clientAuthentication, "clientAuthentication");
    if (ttlMillis < 0) {
      throw new IllegalArgumentException("ttlMillis must be >= 0");
    }
    if (maxEntries < 1 || maxNegativeEntries < 1) {
      throw new IllegalArgumentException("the cache bounds must be at least 1");
    }
    this.ttlMillis = ttlMillis;
    this.negativeTtlMillis = Math.min(ttlMillis, DEFAULT_NEGATIVE_TTL_MILLIS);
    this.positiveCache = bounded(maxEntries, true);
    this.negativeCache = bounded(maxNegativeEntries, false);
  }

  private static Map<String, CacheEntry> bounded(int maxEntries, boolean accessOrder) {
    return new LinkedHashMap<>(INITIAL_CAPACITY, LOAD_FACTOR, accessOrder) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> eldest) {
        return size() > maxEntries;
      }
    };
  }

  @Override
  public Result<IntrospectionResult, OAuth2Error> introspect(String token, TokenTypeHint hint) {
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(hint, "hint");
    String key = sha256(token);
    Optional<IntrospectionResult> cached = cached(key);
    if (cached.isPresent()) {
      return Result.success(cached.get());
    }
    // SC073: single flight - one call per token hash, the others wait for its result.
    CompletableFuture<Result<IntrospectionResult, OAuth2Error>> mine = new CompletableFuture<>();
    CompletableFuture<Result<IntrospectionResult, OAuth2Error>> running = inFlight.putIfAbsent(key, mine);
    if (running != null) {
      return await(running);
    }
    Result<IntrospectionResult, OAuth2Error> outcome =
        Result.failure(new OAuth2Error.NetworkError(ABORTED));
    try {
      // A call that finished between the look-up and putIfAbsent has stored its result.
      Optional<IntrospectionResult> again = cached(key);
      outcome = again.isPresent() ? Result.success(again.get()) : call(token, hint, key);
      return outcome;
    } finally {
      inFlight.remove(key, mine);
      mine.complete(outcome);
    }
  }

  /** A cached decision that has not expired; an expired one is removed (SC073). */
  private Optional<IntrospectionResult> cached(String key) {
    long now = System.currentTimeMillis();
    synchronized (positiveCache) {
      Optional<IntrospectionResult> hit = live(positiveCache, key, now);
      return hit.isPresent() ? hit : live(negativeCache, key, now);
    }
  }

  private static Optional<IntrospectionResult> live(Map<String, CacheEntry> cache, String key,
                                                    long now) {
    CacheEntry hit = cache.get(key);
    if (hit == null) {
      return Optional.empty();
    }
    if (hit.expiresAtMillis() > now) {
      return Optional.of(hit.result());
    }
    cache.remove(key);
    return Optional.empty();
  }

  private static Result<IntrospectionResult, OAuth2Error> await(
      CompletableFuture<Result<IntrospectionResult, OAuth2Error>> running) {
    try {
      // The leader's call is bounded by OAuth2FormPost.TIMEOUT; allow it that once more.
      return running.get(OAuth2FormPost.TIMEOUT.multipliedBy(2).toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return Result.failure(new OAuth2Error.NetworkError(INTERRUPTED));
    } catch (TimeoutException e) {
      return Result.failure(new OAuth2Error.NetworkError(TIMED_OUT));
    } catch (ExecutionException e) {
      return Result.failure(new OAuth2Error.NetworkError(ABORTED));
    }
  }

  private Result<IntrospectionResult, OAuth2Error> call(String token, TokenTypeHint hint,
                                                        String key) {
    long now = System.currentTimeMillis();
    Map<String, String> form = new LinkedHashMap<>();
    form.put("token", token);
    form.put("token_type_hint", hint.wire());
    Result<IntrospectionResult, OAuth2Error> result;
    try {
      result = OAuth2FormPost.post(http, endpoint, form, clientAuthentication).flatMap(outcome -> {
        if (outcome.status() < HttpStatus.OK.code()
            || outcome.status() >= HttpStatus.MULTIPLE_CHOICES.code()) {
          return Result.failure(new OAuth2Error.EndpointError(outcome.status()));
        }
        return Result.success(parse(outcome.body()));
      });
    } catch (ArithmeticException | DateTimeException e) {
      // SL191 (CWE-248): back-stop for the Result contract — parse() bounds every time value it
      // reads, so a future field that slips past that rule still ends in the error channel.
      return Result.failure(new OAuth2Error.MalformedResponse("introspection response has an unusable time value"));
    }
    result.toOptional().ifPresent(parsed -> store(key, parsed, now));
    return result;
  }

  private void store(String key, IntrospectionResult parsed, long now) {
    if (!parsed.active()) {
      // SC073: inactive decisions live in their own, smaller map with a shorter TTL.
      long expiry = saturatingAdd(now, negativeTtlMillis);
      if (expiry > now) {
        synchronized (positiveCache) {
          positiveCache.remove(key);
          negativeCache.put(key, new CacheEntry(parsed, expiry));
        }
      }
      return;
    }
    // JS-SEC-006 (CWE-613): cap the positive cache entry at the token's own
    // exp, so an opaque token is never reported active past its real expiry
    // — the RS has no other way to check exp for opaque tokens. SL191: saturating, so a far
    // exp or a large TTL never overflows the millisecond arithmetic.
    long ttlDeadline = saturatingAdd(now, ttlMillis);
    long expiry = parsed.expiresAt()
        .map(exp -> Math.min(ttlDeadline, toEpochMilliSaturating(exp)))
        .orElse(ttlDeadline);
    if (expiry <= now) {
      // SC073: an entry that is already expired would only take a place.
      return;
    }
    synchronized (positiveCache) {
      negativeCache.remove(key);
      positiveCache.put(key, new CacheEntry(parsed, expiry));
    }
  }

  /** {@code nowMillis + ttlMillis}, saturated at {@link Long#MAX_VALUE}; both are not negative. */
  private static long saturatingAdd(long nowMillis, long ttlMillis) {
    return ttlMillis > Long.MAX_VALUE - nowMillis ? Long.MAX_VALUE : nowMillis + ttlMillis;
  }

  private static long toEpochMilliSaturating(Instant instant) {
    try {
      return instant.toEpochMilli();
    } catch (ArithmeticException e) {
      return instant.isBefore(Instant.EPOCH) ? Long.MIN_VALUE : Long.MAX_VALUE;
    }
  }

  private static IntrospectionResult parse(String body) {
    // JS-SEC-098: read the body once; a body that is no well-formed JSON object is inactive.
    Map<String, Object> json = OAuth2Json.object(body).orElse(Map.of());
    boolean active = OAuth2Json.bool(json, "active").orElse(false);
    if (!active) {
      return IntrospectionResult.inactive();
    }
    // SL191 (CWE-190, CWE-248): exp and iat outside 1970..9999 used to throw out of introspect()
    // (Instant.ofEpochSecond, later toEpochMilli) — and, because nothing was cached, on every
    // call. Such a response is not usable and fails closed as inactive, like a body that is not
    // well-formed JSON (JS-SEC-098). An authorisation server that marks a token as never
    // expiring with exp = Long.MAX_VALUE is therefore refused; it omits exp instead.
    Result<Optional<Instant>, String> exp = OAuth2Json.epochSecond(json, "exp");
    Result<Optional<Instant>, String> iat = OAuth2Json.epochSecond(json, "iat");
    if (exp.isFailure() || iat.isFailure()) {
      return IntrospectionResult.inactive();
    }
    Set<String> scopes = OAuth2Json.string(json, "scope")
        .map(OAuth2Json::parseScopes)
        .orElse(Set.of());
    return new IntrospectionResult(true, scopes,
        OAuth2Json.string(json, "client_id"),
        OAuth2Json.string(json, "username"),
        exp.toOptional().flatMap(v -> v),
        iat.toOptional().flatMap(v -> v),
        OAuth2Json.string(json, "token_type"),
        OAuth2Json.stringOrArray(json, "aud"),
        OAuth2Json.string(json, "iss"),
        OAuth2Json.string(json, "jti"));
  }

  private static String sha256(String token) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      return HexFormat.of().formatHex(md.digest(token.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
