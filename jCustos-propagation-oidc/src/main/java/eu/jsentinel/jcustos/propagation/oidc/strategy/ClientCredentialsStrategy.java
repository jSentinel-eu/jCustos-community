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
package eu.jsentinel.jcustos.propagation.oidc.strategy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.credential.propagation.OutboundTokenStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost;
import eu.jsentinel.jcustos.propagation.oidc.cache.InMemoryTokenExchangeCache;
import eu.jsentinel.jcustos.propagation.oidc.cache.TokenExchangeCache;
import com.svenruppert.dependencies.core.logger.HasLogger;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * RFC 6749 §4.4 Client Credentials strategy. Ignores the inbound
 * token — this is service-to-service authentication.
 *
 * <p>Same HTTPS discipline and hard-fail-on-non-2xx contract as
 * {@link TokenExchangeStrategy}. With a client id and a secret the client
 * authenticates with {@code client_secret_post}, with an id only as a public
 * client; since 00.84.00 the request goes through the shared
 * {@link OAuth2FormPost} of {@code jCustos-core} (JS-SEC-098).
 *
 * <p>Since 00.87.00 (SC077, CWE-20, CWE-522) a {@code token_type} other than {@code Bearer} in
 * the response - a {@code DPoP} or {@code N_A} token, or a value that is no JSON string such as
 * {@code null} - ends in a {@link JCustosPropagationException} with a fixed message before
 * anything is cached; a response without {@code token_type} is accepted, and a WARN line
 * {@code propagation/token-type-unconfirmed} is logged once per strategy.
 *
 * <p>Since 00.87.00 the client authentication is passed as a {@link ClientAuthentication}, so
 * the secret is a {@link SecretValue} from the start (ER54, CWE-316); the constructors that
 * take the secret as a {@code String} are deprecated. The convenience factory uses an HTTP
 * client with a connect timeout that follows no redirects.
 *
 * @since 00.74.00
 */
public final class ClientCredentialsStrategy implements OutboundTokenStrategy, HasLogger {

  private static final String AUTHORIZATION = "Authorization";

  /** Default lookup key. */
  public static final String NAME = "service";

  private static final String CODE = "propagation/endpoint-not-https";

  private final URI tokenEndpoint;
  private final String clientId;
  private final Optional<ClientAuthentication> clientAuth;
  private final HttpClient http;
  private final TokenExchangeCache cache;
  private final String name;
  /** SC077: whether the missing type field of a response has been logged. */
  private final AtomicBoolean typeWarningLogged = new AtomicBoolean();

  /**
   * A strategy with the default HTTP client (connect timeout, no redirects) and an in-memory
   * cache, registered under {@link #NAME}.
   *
   * <p>The default client negotiates TLS 1.3 or TLS 1.2 (the JDK default) and is therefore not
   * the client of the FIPS profile, which admits TLS 1.3 only for the token endpoint: there pass
   * {@code Tls13HttpClients.newClient()} (or {@code MutualTls.httpClient(...)}) to the
   * constructor that takes an {@code HttpClient} (SC176).
   *
   * @param tokenEndpoint        the token endpoint; https, or loopback http with
   *                             {@code -Djcustos.dev=true}
   * @param clientAuthentication how the service authenticates to the token endpoint, for
   *                             instance {@code client_secret_post} with a {@link SecretValue}
   * @return the strategy
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static ClientCredentialsStrategy forClient(URI tokenEndpoint,
                                                    ClientAuthentication clientAuthentication) {
    return new ClientCredentialsStrategy(tokenEndpoint, clientAuthentication,
        BoundedTokenHttp.defaultClient(), new InMemoryTokenExchangeCache(), NAME);
  }

  /**
   * A strategy with the default HTTP client (connect timeout, no redirects) and an in-memory
   * cache, registered under {@link #NAME}.
   *
   * @param tokenEndpoint the token endpoint
   * @param clientId      the client id
   * @param clientSecret  the client secret, {@code null} for a public client
   * @return the strategy
   * @deprecated since 00.87.00 (ER54, CWE-316): the secret arrives as a {@code String}, which
   *     cannot be zeroed. Use {@link #forClient(URI, ClientAuthentication)} with
   *     {@code new ClientAuthentication.ClientSecretPost(clientId, secret)}.
   */
  @Deprecated(since = "00.87.00")
  public static ClientCredentialsStrategy forClient(URI tokenEndpoint,
                                                    String clientId,
                                                    String clientSecret) {
    return new ClientCredentialsStrategy(tokenEndpoint, clientId,
        BoundedTokenHttp.clientAuthentication(clientId, clientSecret),
        BoundedTokenHttp.defaultClient(), new InMemoryTokenExchangeCache(), NAME);
  }

  /**
   * A strategy with its own HTTP client and cache.
   *
   * @param tokenEndpoint        the token endpoint; https, or loopback http with
   *                             {@code -Djcustos.dev=true}
   * @param clientAuthentication how the service authenticates to the token endpoint; any
   *                             {@link ClientAuthentication} that the shared
   *                             {@link OAuth2FormPost} applies
   * @param http                 the HTTP client
   * @param cache                the token cache
   * @param name                 the lookup key, {@link #NAME} when {@code null} or empty
   * @since 00.87.00, experimental ({@code @ExperimentalJCustosApi} does not apply to constructors)
   */
  public ClientCredentialsStrategy(URI tokenEndpoint, ClientAuthentication clientAuthentication,
                                   HttpClient http, TokenExchangeCache cache, String name) {
    this(tokenEndpoint, clientAuthentication == null ? null : clientAuthentication.clientId(),
        BoundedTokenHttp.required(clientAuthentication), http, cache, name);
  }

  /**
   * A strategy with its own HTTP client and cache.
   *
   * @param tokenEndpoint the token endpoint
   * @param clientId      the client id
   * @param clientSecret  the client secret, {@code null} for a public client
   * @param http          the HTTP client
   * @param cache         the token cache
   * @param name          the lookup key
   * @deprecated since 00.87.00 (ER54, CWE-316): the secret arrives as a {@code String}, which
   *     cannot be zeroed. Use
   *     {@link #ClientCredentialsStrategy(URI, ClientAuthentication, HttpClient, TokenExchangeCache, String)}.
   */
  @Deprecated(since = "00.87.00")
  public ClientCredentialsStrategy(URI tokenEndpoint, String clientId, String clientSecret,
                                   HttpClient http, TokenExchangeCache cache, String name) {
    this(tokenEndpoint, clientId, BoundedTokenHttp.clientAuthentication(clientId, clientSecret),
        http, cache, name);
  }

  private ClientCredentialsStrategy(URI tokenEndpoint, String clientId,
                                    Optional<ClientAuthentication> clientAuth,
                                    HttpClient http, TokenExchangeCache cache, String name) {
    if (tokenEndpoint == null) throw new IllegalArgumentException("tokenEndpoint");
    // JS-SEC-098: the one https rule of jCustos (loopback http only with -Djcustos.dev=true).
    this.tokenEndpoint = EndpointSecurity.requireHttps(tokenEndpoint, CODE);
    this.clientId = clientId;
    this.clientAuth = clientAuth;
    this.http = http;
    this.cache = cache;
    this.name = (name == null || name.isEmpty()) ? NAME : name;
  }

  /** SC077: whether this strategy has logged a response without a type field; for tests. */
  boolean typeUnconfirmedLogged() {
    return typeWarningLogged.get();
  }

  @Override
  public String name() {
    return name;
  }

  @Override
  public Optional<HeaderValue> resolve(OutboundCall call, Optional<TokenCredential> inbound) {
    // JS-SEC-014 (CWE-269): include the requested scope in the cache key so a
    // narrower-scope call never receives a broader-scope token minted earlier. SL192 (CWE-488):
    // and the token endpoint and the strategy name, in an unambiguous encoding, so strategies that
    // share one cache for two issuers or tenant realms never read each other's tokens.
    String key = CacheKeys.clientCredentials(tokenEndpoint, name, clientId,
        call.declaredAudience(), call.hints().getOrDefault("scope", ""));
    Optional<TokenExchangeCache.CachedEntry> cached = cache.get(key);
    if (cached.isPresent()) {
      return Optional.of(new HeaderValue(AUTHORIZATION, "Bearer " + cached.get().accessToken()));
    }
    // JS-SEC-036 (CWE-770), JS-SEC-098: the shared form-POST bounds the response body.
    OAuth2FormPost.Outcome response = BoundedTokenHttp.post(http, tokenEndpoint, form(call), clientAuth);
    if (!BoundedTokenHttp.isSuccess(response)) {
      // R010: never put the token-endpoint body in the exception message — OAuth
      // error bodies carry error_description and on a misconfig can echo grant
      // material, and this exception propagates into logs. The thrown message
      // carries only the status code; the body is logged truncated at DEBUG.
      logger().debug("Token endpoint returned HTTP {} (body truncated): {}",
          response.status(), truncateBody(response.body()));
      throw new JCustosPropagationException(response.status(),
          "Token endpoint returned HTTP " + response.status());
    }
    // SC077: only a Bearer token is cached and sent; client credentials know no issued_token_type
    BoundedTokenHttp.MintedToken minted = BoundedTokenHttp.mintedToken(response,
        BoundedTokenHttp.IssuedTypeRule.NOT_APPLICABLE);
    BoundedTokenHttp.warnOnceIfTypeUnconfirmed(minted, typeWarningLogged, logger(), tokenEndpoint);
    cache.put(key, new TokenExchangeCache.CachedEntry(
        minted.accessToken(), Instant.now().plusSeconds(minted.expiresInSeconds())));
    return Optional.of(new HeaderValue(AUTHORIZATION, "Bearer " + minted.accessToken()));
  }

  /** Caps a diagnostic body so a large/hostile error response can't flood the log. */
  private static String truncateBody(String body) {
    if (body == null) {
      return "";
    }
    return body.length() <= 256 ? body : body.substring(0, 256) + "…(truncated)";
  }

  /** The grant fields; the client authentication adds {@code client_id} / {@code client_secret}. */
  private static Map<String, String> form(OutboundCall call) {
    Map<String, String> form = new LinkedHashMap<>();
    form.put("grant_type", "client_credentials");
    if (!call.declaredAudience().isEmpty()) form.put("audience", call.declaredAudience());
    String scope = call.hints().getOrDefault("scope", "");
    if (!scope.isEmpty()) form.put("scope", scope);
    return form;
  }
}
