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
package eu.jsentinel.jcustos.propagation.oidc.strategy;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost;
import eu.jsentinel.jcustos.util.json.BoundedJson;

import org.slf4j.Logger;

import java.net.URI;
import java.net.http.HttpClient;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The token-endpoint exchange of the two propagation strategies.
 *
 * <p>JS-SEC-036 (CWE-770) bounded the response body here, in a copy of what the OAuth2 clients
 * did. Since 00.84.00 (JS-SEC-098, CWE-1041) the exchange is {@link OAuth2FormPost} of
 * {@code jCustos-core} — the client authentication, the time bound and the 1 MiB response cap of
 * every other OAuth2 client of jCustos — and the body is read with {@link BoundedJson}. What is
 * left here is the strategies' contract: every failure is a {@link JCustosPropagationException},
 * and the body of a refused request never reaches its message.
 *
 * <p>Since the exit review of 00.84.00 a minted token is checked before a strategy caches it:
 * {@link BoundedJson} decodes escapes, so {@code "abc\r\nX-Injected: 1"} arrived with a real
 * CR/LF, was cached for {@code expires_in} seconds and made every later call fail with the
 * {@code IllegalArgumentException} of {@code HeaderValue} (RF25). A negative {@code expires_in}
 * counts as absent, as it did before 00.84.00 (RF27).
 *
 * <p>Since 00.87.00 the type of the minted token is checked as well (SC077, CWE-20, CWE-522):
 * only a {@code token_type} of {@code Bearer} (any case, RFC 6749 §5.1 and §7.1, RFC 6750) is
 * accepted, and for a token exchange only an {@code issued_token_type} of an access token or a
 * JWT (RFC 8693 §2.2.1). A refresh token, an ID token, an {@code N_A} or a {@code DPoP} token is
 * refused with a fixed message before any strategy caches it. So is a type field that is present
 * but no JSON string ({@code null}, a number, an array, an object), and an issued JWT without a
 * {@code token_type}: a JWT is an access token only together with {@code Bearer}. A response
 * that leaves a field out entirely is accepted and flagged
 * ({@link MintedToken#unconfirmedTypeField()}), so the strategy can warn once; whether that
 * becomes an error later is decision SC077-D1.
 */
final class BoundedTokenHttp {

  /** Lifetime assumed for a minted token whose response names none, or a negative one. */
  static final long DEFAULT_EXPIRES_IN_SECONDS = 60L;

  /** RFC 8693 §3: the token type URN of an OAuth 2.0 access token. */
  static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

  /** RFC 8693 §3: the token type URN of a JWT. */
  static final String JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt";

  /** The only {@code token_type} a minted token may carry, compared without case (RFC 6750). */
  static final String BEARER = "Bearer";

  /** Response field naming the type of the minted token (RFC 6749 §5.1). */
  static final String TOKEN_TYPE_FIELD = "token_type";

  /** Response field naming the type of an exchanged token (RFC 8693 §2.2.1). */
  static final String ISSUED_TOKEN_TYPE_FIELD = "issued_token_type";

  /**
   * SC077: message of the exception for a {@code token_type} other than {@code Bearer}; it names
   * neither the token nor the received value.
   */
  static final String NOT_BEARER = "Token endpoint issued a token whose token_type is not Bearer";

  /**
   * SC077: message of the exception for an {@code issued_token_type} other than an access token
   * or a JWT; it names neither the token nor the received value.
   */
  static final String NOT_ACCESS_TOKEN =
      "Token endpoint issued a token whose issued_token_type is not an access token";

  /** SC077: which {@code issued_token_type} a strategy accepts. */
  enum IssuedTypeRule {
    /** Client credentials (RFC 6749 §4.4): the response has no {@code issued_token_type}. */
    NOT_APPLICABLE,
    /** Token exchange (RFC 8693): an access token or a JWT. */
    ACCESS_TOKEN
  }

  private BoundedTokenHttp() {
  }

  /**
   * The HTTP client of the strategies' convenience constructors (ER54). Up to 00.86.00 they used
   * {@code HttpClient.newHttpClient()}, which has no connect timeout: the request timeout of
   * {@link OAuth2FormPost} bounds the exchange, but a connection attempt to an unreachable token
   * endpoint was left to the operating system. This client gives up connecting after
   * {@link OAuth2FormPost#TIMEOUT} and never follows a redirect, so the client secret of a
   * {@code client_secret_post} form cannot be replayed to another host. It negotiates TLS 1.3 or
   * TLS 1.2; the FIPS profile needs a client from {@code Tls13HttpClients} instead (SC176).
   *
   * @return a new client with a connect timeout and redirects off
   */
  static HttpClient defaultClient() {
    return HttpClient.newBuilder()
        .connectTimeout(OAuth2FormPost.TIMEOUT)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();
  }

  /**
   * The client authentication of a strategy built with a {@link ClientAuthentication}.
   *
   * @param clientAuthentication the authentication, not {@code null}
   * @return the authentication
   * @throws IllegalArgumentException when {@code clientAuthentication} is {@code null}
   */
  static Optional<ClientAuthentication> required(ClientAuthentication clientAuthentication) {
    if (clientAuthentication == null) {
      throw new IllegalArgumentException("clientAuthentication");
    }
    return Optional.of(clientAuthentication);
  }

  /**
   * The client authentication the strategies' constructor arguments describe:
   * {@code client_secret_post} with id and secret, a public client with an id only, none
   * without an id.
   *
   * @param clientId     the client id, may be {@code null}
   * @param clientSecret the client secret, may be {@code null}
   * @return the authentication, empty without a client id
   */
  static Optional<ClientAuthentication> clientAuthentication(String clientId, String clientSecret) {
    if (clientId == null) {
      return Optional.empty();
    }
    return Optional.of(clientSecret == null
        ? new ClientAuthentication.NoneAuthentication(clientId)
        : new ClientAuthentication.ClientSecretPost(clientId, SecretValue.ofString(clientSecret)));
  }

  /**
   * POSTs {@code form} to the token endpoint.
   *
   * @return the completed exchange, whatever its status
   * @throws JCustosPropagationException with status {@code 0} when the endpoint could not be
   *                                     reached or the response exceeded the size cap
   */
  static OAuth2FormPost.Outcome post(HttpClient http, URI endpoint, Map<String, String> form,
      Optional<ClientAuthentication> auth) {
    Result<OAuth2FormPost.Outcome, OAuth2Error> result;
    try {
      result = auth
          .map(a -> OAuth2FormPost.post(http, endpoint, form, a))
          .orElseGet(() -> OAuth2FormPost.postWithoutClientAuthentication(http, endpoint, form));
    } catch (RuntimeException failure) {
      // RF25: OAuth2FormPost reports I/O failures as a result; a runtime exception of the HTTP
      // client (an IllegalArgumentException, an UncheckedIOException) still has to arrive as
      // the strategies' exception, as it did before 00.84.00. The class name only: the message
      // of a client exception is not ours to log.
      throw new JCustosPropagationException(0,
          "Token endpoint call failed: " + failure.getClass().getSimpleName(), failure);
    }
    if (result.isFailure()) {
      OAuth2Error error = result.fold(ok -> null, e -> e);
      throw new JCustosPropagationException(0, "Token endpoint call failed: " + error.message());
    }
    return result.getOrThrow();
  }

  /**
   * Whether {@code outcome} carries a 2xx status.
   *
   * @param outcome the exchange
   * @return {@code true} for a success status
   */
  static boolean isSuccess(OAuth2FormPost.Outcome outcome) {
    return outcome.status() >= HttpStatus.OK.code()
        && outcome.status() < HttpStatus.MULTIPLE_CHOICES.code();
  }

  /**
   * The minted token of a successful response.
   *
   * @param outcome a 2xx exchange
   * @param rule    which {@code issued_token_type} the strategy accepts
   * @return the token and its lifetime in seconds; {@value #DEFAULT_EXPIRES_IN_SECONDS} when
   *     {@code expires_in} is absent, no integer, negative or above
   *     {@link BoundedJson#MAX_LIFETIME_SECONDS}
   * @throws JCustosPropagationException when the body is no JSON object with a top-level string
   *                                     {@code access_token}, or that token is no valid bearer
   *                                     credential ({@link #isBearerCredential(String)}); when
   *                                     {@code token_type} is present and not the string
   *                                     {@code Bearer} ({@link #NOT_BEARER}); when {@code rule}
   *                                     is {@link IssuedTypeRule#ACCESS_TOKEN} and
   *                                     {@code issued_token_type} is present and not the string of
   *                                     an access token or a JWT ({@link #NOT_ACCESS_TOKEN}), or
   *                                     is a JWT without {@code token_type} ({@link #NOT_BEARER})
   *                                     - SC077
   */
  static MintedToken mintedToken(OAuth2FormPost.Outcome outcome, IssuedTypeRule rule) {
    Map<String, Object> json = BoundedJson.parseObject(outcome.body()).getOrElse(Map.of());
    // SC077 (RFC 6749 §7.1): a client must not use a token whose type it does not understand.
    // Checked before the token is read, so neither the value nor the type reaches a message.
    // Only an absent field takes the lenient path; a present one that is no JSON string (null, a
    // number, an array, an object) is an explicit value outside the accepted set and is refused.
    Optional<String> tokenType = typeField(json, TOKEN_TYPE_FIELD, outcome, NOT_BEARER);
    if (tokenType.isPresent() && !BEARER.equalsIgnoreCase(tokenType.get())) {
      throw new JCustosPropagationException(outcome.status(), NOT_BEARER);
    }
    Optional<String> unconfirmed = tokenType.isPresent()
        ? Optional.empty() : Optional.of(TOKEN_TYPE_FIELD);
    if (rule == IssuedTypeRule.ACCESS_TOKEN) {
      Optional<String> issuedType =
          typeField(json, ISSUED_TOKEN_TYPE_FIELD, outcome, NOT_ACCESS_TOKEN);
      if (issuedType.isPresent() && !ACCESS_TOKEN_TYPE.equals(issuedType.get())
          && !JWT_TOKEN_TYPE.equals(issuedType.get())) {
        throw new JCustosPropagationException(outcome.status(), NOT_ACCESS_TOKEN);
      }
      // A JWT is not necessarily an access token (RFC 8693 §3); only an explicit token_type of
      // Bearer makes it one, so a JWT without token_type is refused rather than flagged.
      if (issuedType.filter(JWT_TOKEN_TYPE::equals).isPresent() && tokenType.isEmpty()) {
        throw new JCustosPropagationException(outcome.status(), NOT_BEARER);
      }
      if (issuedType.isEmpty() && unconfirmed.isEmpty()) {
        unconfirmed = Optional.of(ISSUED_TOKEN_TYPE_FIELD);
      }
    }
    String accessToken = BoundedJson.string(json, "access_token")
        .orElseThrow(() -> new JCustosPropagationException(outcome.status(),
            "Token endpoint response missing access_token"));
    if (!isBearerCredential(accessToken)) {
      // RF25 (CWE-113): refused before any strategy caches it; the token stays out of the message.
      throw new JCustosPropagationException(outcome.status(),
          "Token endpoint response carries an access_token that cannot be sent as a bearer "
              + "credential (empty, or a character outside RFC 6749 VSCHAR without space)");
    }
    // SL191/SL193: an expires_in beyond BoundedJson.MAX_LIFETIME_SECONDS would overflow the
    // Instant arithmetic of the strategies; it falls back to the short default like a negative one.
    long expiresIn = BoundedJson.integer(json, "expires_in")
        .filter(seconds -> seconds >= 0 && seconds <= BoundedJson.MAX_LIFETIME_SECONDS)
        .orElse(DEFAULT_EXPIRES_IN_SECONDS);
    return new MintedToken(accessToken, expiresIn, unconfirmed);
  }

  /**
   * SC077: a type field of the response. Absent is empty, the lenient case of
   * {@link #mintedToken}; present but no JSON string ({@code null}, a number, an array, an
   * object) is refused with {@code refusal}, as {@link BoundedJson#string} alone would report it
   * as absent.
   *
   * @param json    the parsed response
   * @param field   the field name
   * @param outcome the exchange, for the status of the exception
   * @param refusal the fixed message of the refusal; it names neither the token nor the value
   * @return the string value, or empty when the field is absent
   * @throws JCustosPropagationException when the field is present and no string
   */
  private static Optional<String> typeField(Map<String, Object> json, String field,
                                            OAuth2FormPost.Outcome outcome, String refusal) {
    if (!json.containsKey(field)) {
      return Optional.empty();
    }
    return Optional.of(BoundedJson.string(json, field)
        .orElseThrow(() -> new JCustosPropagationException(outcome.status(), refusal)));
  }

  /**
   * SC077: logs once per strategy instance that the token endpoint left out a type field, so the
   * type of the minted token is not confirmed. The line names the host of the endpoint and the
   * field, never the token.
   *
   * @param minted   the minted token
   * @param warned   the strategy's flag, set on the first warning
   * @param log      the strategy's logger
   * @param endpoint the token endpoint
   */
  static void warnOnceIfTypeUnconfirmed(MintedToken minted, AtomicBoolean warned, Logger log,
                                        URI endpoint) {
    if (minted.unconfirmedTypeField().isPresent() && warned.compareAndSet(false, true)) {
      log.warn("{}: the token endpoint at {} left out {}; the minted token is used as a Bearer "
              + "access token without confirmation of its type (logged once per strategy)",
          TYPE_UNCONFIRMED_CODE, endpoint.getHost(), minted.unconfirmedTypeField().get());
    }
  }

  /** SC077: code of the WARN line for a response without a type field. */
  static final String TYPE_UNCONFIRMED_CODE = "propagation/token-type-unconfirmed";

  /**
   * Whether {@code token} can travel as {@code Authorization: Bearer <token>}: at least one
   * character, each of them printable ASCII other than space ({@code %x21-7E}). That is the
   * {@code access-token} grammar of RFC 6749 Appendix A.12 ({@code 1*VSCHAR}) without the space,
   * which would end the credential of RFC 6750 §2.1 - no control character, so no CR/LF that
   * splits the header (CWE-113), and nothing outside ASCII. The stricter {@code b64token} of
   * RFC 6750 is not required: providers issue tokens with other printable characters.
   *
   * @param token the minted token
   * @return {@code true} if it may be sent
   */
  static boolean isBearerCredential(String token) {
    if (token.isEmpty()) {
      return false;
    }
    for (int i = 0; i < token.length(); i++) {
      char c = token.charAt(i);
      if (c <= ' ' || c > '~') {
        return false;
      }
    }
    return true;
  }

  /**
   * A token the endpoint minted.
   *
   * @param accessToken          the token
   * @param expiresInSeconds     its lifetime
   * @param unconfirmedTypeField the type field the response left out ({@code token_type} or
   *                             {@code issued_token_type}), so the type is not confirmed; empty
   *                             when every field the strategy checks was present (SC077)
   */
  record MintedToken(String accessToken, long expiresInSeconds,
                     Optional<String> unconfirmedTypeField) {

    /**
     * A token whose type the response confirmed.
     *
     * @param accessToken      the token
     * @param expiresInSeconds its lifetime
     */
    MintedToken(String accessToken, long expiresInSeconds) {
      this(accessToken, expiresInSeconds, Optional.empty());
    }

    /**
     * Masks the token (JS-SEC-127, CWE-532).
     *
     * @return a description without the token
     */
    @Override
    public String toString() {
      return "MintedToken[accessToken=***, expiresInSeconds=" + expiresInSeconds
          + ", unconfirmedTypeField=" + unconfirmedTypeField + "]";
    }
  }
}
