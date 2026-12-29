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
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * RFC 8693 OAuth 2.0 Token Exchange strategy. Exchanges the inbound
 * bearer token for a token minted for the downstream audience.
 *
 * <p>HTTPS-only by default; the constructor accepts plain {@code http} to a
 * loopback host when the system property {@code jcustos.dev=true} is set
 * (development carve-out, {@link EndpointSecurity}). With a client id and a
 * secret the client authenticates with {@code client_secret_post}, with an id
 * only as a public client; since 00.84.00 the request goes through the shared
 * {@link OAuth2FormPost} of {@code jCustos-core} (JS-SEC-098).
 *
 * <p>Hard-fails on 4xx / 5xx via {@link JCustosPropagationException}
 * — there is no silent fallback to the no-header path.
 *
 * <p>Since 00.87.00 (SC077, CWE-20, CWE-522) the request asks for an access token
 * ({@code requested_token_type}), and the response is checked before it is cached: a
 * {@code token_type} other than {@code Bearer} or an {@code issued_token_type} other than an
 * access token or a JWT - a refresh token, an ID token, an {@code N_A} or a {@code DPoP} token -
 * ends in a {@link JCustosPropagationException} with a fixed message, and nothing is cached. So
 * does a type field that is present but no JSON string ({@code null}, an array), and an issued
 * JWT without a {@code token_type} of {@code Bearer}. A response that leaves a field out is
 * accepted, and a WARN line {@code propagation/token-type-unconfirmed} is logged once per
 * strategy.
 *
 * <p>Since 00.87.00 (SL193, CWE-613) the expiry of the subject token is honoured: an inbound
 * credential whose {@link TokenCredential#expiresAt()} is known and has passed is not exchanged
 * and not served from the cache — {@code resolve} throws {@link JCustosPropagationException}
 * with the message {@value #SUBJECT_TOKEN_EXPIRED}, and the token endpoint is not called. A cache
 * entry never outlives the subject token it was minted for. A credential without a known expiry
 * (such as {@code new BearerToken(value)}) is not checked; bind credentials with their expiry,
 * for instance through {@code OidcAccessToken.fromValidated(...)}. The cache key covers the token
 * endpoint and the client (SL192), so one {@link TokenExchangeCache} may be shared safely.
 *
 * <p>Since 00.87.00 the client authentication is passed as a {@link ClientAuthentication}, so
 * the secret is a {@link SecretValue} from the start (ER54, CWE-316); the constructors that
 * take the secret as a {@code String} are deprecated. The convenience constructors use an HTTP
 * client with a connect timeout that follows no redirects.
 *
 * @since 00.74.00
 */
public final class TokenExchangeStrategy implements OutboundTokenStrategy, HasLogger {

  private static final String AUTHORIZATION = "Authorization";

  /** Stable lookup key. */
  public static final String NAME = "exchange";

  private static final String CODE = "propagation/endpoint-not-https";

  /**
   * Message of the {@link JCustosPropagationException} for an expired subject token (SL193); the
   * exception carries the status {@code 0}, since no request was sent.
   *
   * @since 00.87.00
   */
  public static final String SUBJECT_TOKEN_EXPIRED = "subject token expired";

  private final URI tokenEndpoint;
  private final Optional<ClientAuthentication> clientAuth;
  private final HttpClient http;
  private final TokenExchangeCache cache;
  private final Clock clock;
  /** SC077: whether the missing type field of a response has been logged. */
  private final AtomicBoolean typeWarningLogged = new AtomicBoolean();

  /**
   * Convenience: the default HTTP client (connect timeout, no redirects) and an
   * {@link InMemoryTokenExchangeCache}.
   *
   * <p>The default client negotiates TLS 1.3 or TLS 1.2 (the JDK default) and is therefore not
   * the client of the FIPS profile, which admits TLS 1.3 only for the token endpoint: there pass
   * {@code Tls13HttpClients.newClient()} (or {@code MutualTls.httpClient(...)}) to the
   * constructor that takes an {@code HttpClient} (SC176).
   *
   * @param tokenEndpoint        the token endpoint; https, or loopback http with
   *                             {@code -Djcustos.dev=true}
   * @param clientAuthentication how the client authenticates to the token endpoint, for
   *                             instance {@code client_secret_post} with a {@link SecretValue}
   * @since 00.87.00, experimental ({@code @ExperimentalJCustosApi} does not apply to constructors)
   */
  public TokenExchangeStrategy(URI tokenEndpoint, ClientAuthentication clientAuthentication) {
    this(tokenEndpoint, clientAuthentication, BoundedTokenHttp.defaultClient(),
        new InMemoryTokenExchangeCache());
  }

  /**
   * A strategy with its own HTTP client and cache.
   *
   * @param tokenEndpoint        the token endpoint; https, or loopback http with
   *                             {@code -Djcustos.dev=true}
   * @param clientAuthentication how the client authenticates to the token endpoint; any
   *                             {@link ClientAuthentication} that the shared
   *                             {@link OAuth2FormPost} applies
   * @param http                 the HTTP client
   * @param cache                the token cache
   * @since 00.87.00, experimental ({@code @ExperimentalJCustosApi} does not apply to constructors)
   */
  public TokenExchangeStrategy(URI tokenEndpoint, ClientAuthentication clientAuthentication,
                               HttpClient http, TokenExchangeCache cache) {
    this(tokenEndpoint, clientAuthentication, http, cache, Clock.systemUTC());
  }

  /**
   * A strategy with its own HTTP client, cache and clock (SL193). The clock decides whether the
   * subject token has expired and stamps the expiry of a cache entry; pass the clock of the
   * {@link InMemoryTokenExchangeCache} so that both read one time base.
   *
   * @param tokenEndpoint        the token endpoint; https, or loopback http with
   *                             {@code -Djcustos.dev=true}
   * @param clientAuthentication how the client authenticates to the token endpoint
   * @param http                 the HTTP client
   * @param cache                the token cache
   * @param clock                the clock, non-null
   * @since 00.87.00, experimental ({@code @ExperimentalJCustosApi} does not apply to constructors)
   */
  public TokenExchangeStrategy(URI tokenEndpoint, ClientAuthentication clientAuthentication,
                               HttpClient http, TokenExchangeCache cache, Clock clock) {
    this(tokenEndpoint, BoundedTokenHttp.required(clientAuthentication), http, cache, clock);
  }

  /**
   * Convenience: the default HTTP client (connect timeout, no redirects) and an
   * {@link InMemoryTokenExchangeCache}.
   *
   * @param tokenEndpoint the token endpoint
   * @param clientId      the client id, {@code null} for no client authentication
   * @param clientSecret  the client secret, {@code null} for a public client
   * @deprecated since 00.87.00 (ER54, CWE-316): the secret arrives as a {@code String}, which
   *     cannot be zeroed. Use {@link #TokenExchangeStrategy(URI, ClientAuthentication)} with
   *     {@code new ClientAuthentication.ClientSecretPost(clientId, secret)}.
   */
  @Deprecated(since = "00.87.00")
  public TokenExchangeStrategy(URI tokenEndpoint, String clientId, String clientSecret) {
    this(tokenEndpoint, BoundedTokenHttp.clientAuthentication(clientId, clientSecret),
        BoundedTokenHttp.defaultClient(), new InMemoryTokenExchangeCache(), Clock.systemUTC());
  }

  /**
   * A strategy with its own HTTP client and cache.
   *
   * @param tokenEndpoint the token endpoint
   * @param clientId      the client id, {@code null} for no client authentication
   * @param clientSecret  the client secret, {@code null} for a public client
   * @param http          the HTTP client
   * @param cache         the token cache
   * @deprecated since 00.87.00 (ER54, CWE-316): the secret arrives as a {@code String}, which
   *     cannot be zeroed. Use
   *     {@link #TokenExchangeStrategy(URI, ClientAuthentication, HttpClient, TokenExchangeCache)}.
   */
  @Deprecated(since = "00.87.00")
  public TokenExchangeStrategy(URI tokenEndpoint, String clientId, String clientSecret,
                               HttpClient http, TokenExchangeCache cache) {
    this(tokenEndpoint, BoundedTokenHttp.clientAuthentication(clientId, clientSecret), http, cache,
        Clock.systemUTC());
  }

  private TokenExchangeStrategy(URI tokenEndpoint, Optional<ClientAuthentication> clientAuth,
                                HttpClient http, TokenExchangeCache cache, Clock clock) {
    if (tokenEndpoint == null) throw new IllegalArgumentException("tokenEndpoint");
    // JS-SEC-098: the one https rule of jCustos (loopback http only with -Djcustos.dev=true).
    this.tokenEndpoint = EndpointSecurity.requireHttps(tokenEndpoint, CODE);
    this.clientAuth = clientAuth;
    this.http = http;
    this.cache = cache;
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /** SC077: whether this strategy has logged a response without a type field; for tests. */
  boolean typeUnconfirmedLogged() {
    return typeWarningLogged.get();
  }

  @Override
  public String name() {
    return NAME;
  }

  @Override
  public Optional<HeaderValue> resolve(OutboundCall call, Optional<TokenCredential> inbound) {
    // JS-SEC-044 (CWE-522): a Class-A RefreshToken / ApiKey must never be sent to the token endpoint
    // as an RFC 8693 subject_token — it would leak (mislabeled as an access_token) via the outbound
    // call. Defer to the single shared decision on TokenCredential, matching PassThroughStrategy.
    if (inbound.isEmpty() || !inbound.get().isForwardableAsSubjectToken()) {
      return Optional.empty();
    }
    // SL193 (CWE-613): a subject token whose expiry is known and has passed is neither exchanged
    // nor answered from the cache. Without the cache the token endpoint would refuse the exchange;
    // with it, the delegation used to live as long as the exchanged token.
    Instant now = clock.instant();
    Optional<Instant> subjectExpiry = inbound.get().expiresAt();
    if (subjectExpiry.isPresent() && !now.isBefore(subjectExpiry.get())) {
      throw new JCustosPropagationException(0, SUBJECT_TOKEN_EXPIRED);
    }
    String subject = inbound.get().value();
    // SL192 (CWE-488): the key covers the token endpoint and the client as well, so strategies
    // sharing one cache never read each other's exchanged tokens.
    String key = CacheKeys.tokenExchange(tokenEndpoint,
        clientAuth.map(ClientAuthentication::clientId).orElse(null), subject, call.declaredAudience());
    Optional<TokenExchangeCache.CachedEntry> cached = cache.get(key);
    if (cached.isPresent()) {
      return Optional.of(new HeaderValue(AUTHORIZATION, "Bearer " + cached.get().accessToken()));
    }
    // JS-SEC-036 (CWE-770), JS-SEC-098: the shared form-POST bounds the response body.
    OAuth2FormPost.Outcome response = BoundedTokenHttp.post(http, tokenEndpoint,
        form(subject, call.declaredAudience()), clientAuth);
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
    // SC077: only a Bearer access token (or JWT) is cached and sent
    BoundedTokenHttp.MintedToken minted = BoundedTokenHttp.mintedToken(response,
        BoundedTokenHttp.IssuedTypeRule.ACCESS_TOKEN);
    BoundedTokenHttp.warnOnceIfTypeUnconfirmed(minted, typeWarningLogged, logger(), tokenEndpoint);
    // SL193: the entry never outlives the subject token; the strategy's clock is the time base.
    Instant entryExpiry = clock.instant().plusSeconds(minted.expiresInSeconds());
    if (subjectExpiry.isPresent() && subjectExpiry.get().isBefore(entryExpiry)) {
      entryExpiry = subjectExpiry.get();
    }
    cache.put(key, new TokenExchangeCache.CachedEntry(minted.accessToken(), entryExpiry));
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
  private static Map<String, String> form(String subject, String audience) {
    Map<String, String> form = new LinkedHashMap<>();
    form.put("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
    form.put("subject_token", subject);
    form.put("subject_token_type", BoundedTokenHttp.ACCESS_TOKEN_TYPE);
    // SC077 (RFC 8693 §2.1): without it the server may issue any type it sees fit
    form.put("requested_token_type", BoundedTokenHttp.ACCESS_TOKEN_TYPE);
    if (!audience.isEmpty()) form.put("audience", audience);
    return form;
  }
}
