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

/**
 * RFC 7662 token introspection over JDK {@link HttpClient} (V00.77). Caches each
 * decision keyed by the SHA-256 of the token for {@link #DEFAULT_TTL_MILLIS} (a
 * bounded LRU map), so a hot access token is not re-introspected on every request
 * while a revoked token still leaves the cache within the TTL. The raw token is
 * never used as a cache key and never logged.
 */
public final class HttpIntrospectionClient implements IntrospectionClient {

  /** Default positive/negative cache TTL. */
  public static final long DEFAULT_TTL_MILLIS = 60_000L;
  private static final int MAX_CACHE_ENTRIES = 4_096;
  private static final String CODE = "oauth2/introspection-endpoint";

  private final HttpClient http;
  private final URI endpoint;
  private final ClientAuthentication clientAuthentication;
  private final long ttlMillis;
  private final Map<String, CacheEntry> cache;

  private record CacheEntry(IntrospectionResult result, long expiresAtMillis) {
  }

  public HttpIntrospectionClient(HttpClient http, URI endpoint,
      ClientAuthentication clientAuthentication) {
    this(http, endpoint, clientAuthentication, DEFAULT_TTL_MILLIS);
  }

  public HttpIntrospectionClient(HttpClient http, URI endpoint,
      ClientAuthentication clientAuthentication, long ttlMillis) {
    this.http = Objects.requireNonNull(http, "http");
    this.endpoint = EndpointSecurity.requireHttps(Objects.requireNonNull(endpoint, "endpoint"), CODE);
    this.clientAuthentication = Objects.requireNonNull(clientAuthentication, "clientAuthentication");
    if (ttlMillis < 0) {
      throw new IllegalArgumentException("ttlMillis must be >= 0");
    }
    this.ttlMillis = ttlMillis;
    this.cache = new LinkedHashMap<>(64, 0.75f, false) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> eldest) {
        return size() > MAX_CACHE_ENTRIES;
      }
    };
  }

  @Override
  public Result<IntrospectionResult, OAuth2Error> introspect(String token, TokenTypeHint hint) {
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(hint, "hint");
    String key = sha256(token);
    long now = System.currentTimeMillis();

    synchronized (cache) {
      CacheEntry hit = cache.get(key);
      if (hit != null && hit.expiresAtMillis() > now) {
        return Result.success(hit.result());
      }
    }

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
    result.toOptional().ifPresent(parsed -> {
      // JS-SEC-006 (CWE-613): cap the positive cache entry at the token's own
      // exp, so an opaque token is never reported active past its real expiry
      // — the RS has no other way to check exp for opaque tokens. SL191: saturating, so a far
      // exp or a large TTL never overflows the millisecond arithmetic.
      long ttlDeadline = saturatingAdd(now, ttlMillis);
      long expiry = parsed.expiresAt()
          .map(exp -> Math.min(ttlDeadline, toEpochMilliSaturating(exp)))
          .orElse(ttlDeadline);
      synchronized (cache) {
        cache.put(key, new CacheEntry(parsed, expiry));
      }
    });
    return result;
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
