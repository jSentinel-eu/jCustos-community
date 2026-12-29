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
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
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
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.util.BoundedHttpBody;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oidc.api.OidcDiscoveryClient;
import eu.jsentinel.jcustos.oidc.api.OidcProviderMetadata;
import eu.jsentinel.jcustos.util.json.BoundedJson;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Fetches OIDC provider metadata from {@code <issuer>/.well-known/openid-configuration}
 * over JDK {@link HttpClient} (OIDC Discovery 1.0 / RFC 8414, V00.78). HTTPS is
 * enforced (the V00.77 dev-loopback carve-out, see {@link EndpointSecurity}), the
 * response body is capped at 1 MiB and parsed with {@link BoundedJson}. The returned {@code issuer}
 * MUST exactly equal the requested issuer (Discovery §4.3 — defeats a rogue
 * metadata document claiming someone else's issuer). Results are TTL-cached.
 *
 * <p>ER32 (CWE-20, CWE-319, CWE-755, since 00.87.00): every endpoint the document names -
 * {@code authorization_endpoint}, {@code token_endpoint}, {@code jwks_uri} and the optional
 * {@code userinfo_endpoint}, {@code end_session_endpoint}, {@code introspection_endpoint},
 * {@code revocation_endpoint} and {@code device_authorization_endpoint} - must be a valid URI
 * that {@link EndpointSecurity#requireHttps(URI, String)} accepts, the same rule as for the
 * issuer. A value that is no valid URI, or that names a plain-{@code http} or relative endpoint,
 * makes {@link #discover(URI)} return {@link OAuth2Error.MalformedResponse} naming the member;
 * until 00.86.00 the former escaped as an {@link IllegalArgumentException} and the latter was
 * accepted. The failure message names the member only, never its value.
 *
 * <p>The client takes the {@code HttpClient} from its caller and sets no TLS protocol itself.
 * The FIPS profile admits TLS 1.3 only for this endpoint: pass a client from
 * {@code eu.jsentinel.jcustos.net.Tls13HttpClients} (or {@code MutualTls.httpClient(...)} for
 * mutual TLS), whose parameters forbid the TLS 1.2 fallback (SC176).
 */
public final class HttpOidcDiscoveryClient implements OidcDiscoveryClient {

  /** Default discovery-document cache TTL. */
  public static final long DEFAULT_TTL_MILLIS = Duration.ofHours(1).toMillis();
  private static final int MAX_BYTES = 1024 * 1024;
  private static final String CODE = "oauth2/discovery-endpoint";
  private static final String AUTHORIZATION_ENDPOINT = "authorization_endpoint";
  private static final String TOKEN_ENDPOINT = "token_endpoint";
  private static final String JWKS_URI = "jwks_uri";
  private static final String USERINFO_ENDPOINT = "userinfo_endpoint";
  private static final String END_SESSION_ENDPOINT = "end_session_endpoint";
  private static final String INTROSPECTION_ENDPOINT = "introspection_endpoint";
  private static final String REVOCATION_ENDPOINT = "revocation_endpoint";
  private static final String DEVICE_AUTHORIZATION_ENDPOINT = "device_authorization_endpoint";
  /** Every endpoint member of the document, mandatory and optional, in document order. */
  private static final List<String> ENDPOINT_MEMBERS = List.of(
      AUTHORIZATION_ENDPOINT, TOKEN_ENDPOINT, JWKS_URI, USERINFO_ENDPOINT, END_SESSION_ENDPOINT,
      INTROSPECTION_ENDPOINT, REVOCATION_ENDPOINT, DEVICE_AUTHORIZATION_ENDPOINT);
  private static final Duration TIMEOUT = Duration.ofSeconds(10);

  private final HttpClient http;
  private final long ttlMillis;
  private final Map<URI, Cached> cache = new LinkedHashMap<>();

  private record Cached(OidcProviderMetadata metadata, long expiresAtMillis) {
  }

  public HttpOidcDiscoveryClient(HttpClient http) {
    this(http, DEFAULT_TTL_MILLIS);
  }

  public HttpOidcDiscoveryClient(HttpClient http, long ttlMillis) {
    this.http = Objects.requireNonNull(http, "http");
    if (ttlMillis < 0) {
      throw new IllegalArgumentException("ttlMillis must be >= 0");
    }
    this.ttlMillis = ttlMillis;
  }

  @Override
  public Result<OidcProviderMetadata, OAuth2Error> discover(URI issuer) {
    Objects.requireNonNull(issuer, "issuer");
    EndpointSecurity.requireHttps(issuer, CODE);
    long now = System.currentTimeMillis();
    synchronized (cache) {
      Cached hit = cache.get(issuer);
      if (hit != null && hit.expiresAtMillis() > now) {
        return Result.success(hit.metadata());
      }
    }

    URI wellKnown = URI.create(
        issuer.toString().replaceAll("/+$", "") + "/.well-known/openid-configuration");
    HttpResponse<byte[]> response;
    try {
      response = http.send(HttpRequest.newBuilder(wellKnown).timeout(TIMEOUT)
          .header("Accept", MediaType.APPLICATION_JSON.mime()).GET().build(),
          BoundedHttpBody.ofByteArray(MAX_BYTES + 1));
    } catch (java.net.http.HttpTimeoutException e) {
      return Result.failure(new OAuth2Error.NetworkError("timeout"));
    } catch (IOException e) {
      return Result.failure(new OAuth2Error.NetworkError(e.getClass().getSimpleName()));
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return Result.failure(new OAuth2Error.NetworkError("interrupted"));
    }
    int status = response.statusCode();
    if (status < HttpStatus.OK.code() || status >= HttpStatus.MULTIPLE_CHOICES.code()) {
      return Result.failure(new OAuth2Error.EndpointError(status));
    }

    String body;
    byte[] bytes = response.body();
    if (bytes.length > MAX_BYTES) {
      return Result.failure(new OAuth2Error.MalformedResponse("discovery body exceeds the size cap"));
    }
    body = new String(bytes, StandardCharsets.UTF_8);

    Result<Map<String, Object>, String> parsed = BoundedJson.parseObject(body);
    if (parsed.isFailure()) {
      return Result.failure(new OAuth2Error.MalformedResponse("invalid discovery document"));
    }
    Map<String, Object> json = parsed.getOrThrow();

    String metaIssuer = str(json, "issuer");
    if (metaIssuer == null || !metaIssuer.equals(issuer.toString())) {
      // OIDC Discovery §4.3 / RFC 8414 §3.3: issuer mismatch is a substitution attack.
      return Result.failure(new OAuth2Error.MalformedResponse("issuer mismatch in discovery document"));
    }
    // ER32: every endpoint member, mandatory or optional, is a valid https URI or the document
    // is refused - before the mandatory check, so a present but invalid member is named as such
    Map<String, Optional<URI>> endpoints = new LinkedHashMap<>();
    for (String member : ENDPOINT_MEMBERS) {
      Result<Optional<URI>, OAuth2Error> endpoint = endpoint(json, member);
      if (endpoint.isFailure()) {
        return Result.failure(endpoint.fold(ignored -> null, error -> error));
      }
      endpoints.put(member, endpoint.getOrThrow());
    }
    URI authorization = endpoints.get(AUTHORIZATION_ENDPOINT).orElse(null);
    URI token = endpoints.get(TOKEN_ENDPOINT).orElse(null);
    URI jwks = endpoints.get(JWKS_URI).orElse(null);
    if (authorization == null || token == null || jwks == null) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          "discovery document missing a mandatory endpoint"));
    }

    OidcProviderMetadata metadata = new OidcProviderMetadata(
        metaIssuer, authorization, token, jwks,
        endpoints.get(USERINFO_ENDPOINT),
        endpoints.get(END_SESSION_ENDPOINT),
        endpoints.get(INTROSPECTION_ENDPOINT),
        endpoints.get(REVOCATION_ENDPOINT),
        endpoints.get(DEVICE_AUTHORIZATION_ENDPOINT),
        strSet(json, "scopes_supported"),
        strSet(json, "response_types_supported"),
        strSet(json, "id_token_signing_alg_values_supported"),
        // JS-SEC-150 (CWE-346, RFC 9207 §3): whether the issuer puts `iss` on every
        // authorisation response; absent means false.
        Boolean.TRUE.equals(json.get("authorization_response_iss_parameter_supported")));

    synchronized (cache) {
      cache.put(issuer, new Cached(metadata, now + ttlMillis));
    }
    return Result.success(metadata);
  }

  private static String str(Map<String, Object> json, String key) {
    return json.get(key) instanceof String s ? s : null;
  }

  /**
   * ER32: the endpoint member {@code key} - empty when absent, a failure when its value is no
   * valid URI or names an endpoint {@link EndpointSecurity#requireHttps(URI, String)} refuses.
   * The failure names the member, not the value: a misconfigured URI may carry a credential.
   */
  private static Result<Optional<URI>, OAuth2Error> endpoint(Map<String, Object> json,
                                                             String key) {
    String value = str(json, key);
    if (value == null) {
      return Result.success(Optional.empty());
    }
    URI uri;
    try {
      uri = new URI(value);
    } catch (URISyntaxException invalid) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          "invalid " + key + " in discovery document"));
    }
    try {
      EndpointSecurity.requireHttps(uri, CODE);
    } catch (IllegalArgumentException notHttps) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          "non-https " + key + " in discovery document"));
    }
    return Result.success(Optional.of(uri));
  }

  private static Set<String> strSet(Map<String, Object> json, String key) {
    if (json.get(key) instanceof List<?> list) {
      java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
      for (Object o : list) {
        if (o instanceof String s) {
          out.add(s);
        }
      }
      return out;
    }
    return Set.of();
  }
}
