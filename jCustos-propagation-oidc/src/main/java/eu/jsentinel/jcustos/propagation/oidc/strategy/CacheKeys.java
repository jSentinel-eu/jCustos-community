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

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * The cache keys of the OIDC propagation strategies (SL192, CWE-488, CWE-269).
 *
 * <p>A key is derived from every input that determines the token a strategy would mint: the kind
 * of strategy, the token endpoint, the client id, the audience, the scope and — for a token
 * exchange — the SHA-256 digest of the subject token. Up to 00.86.x the client-credentials key
 * was {@code clientId|audience|scope} and the token-exchange key {@code sha256(subject)|audience}:
 * two strategies sharing one {@code TokenExchangeCache} for two issuers or tenant realms with the
 * same client id read each other's entries, and an unescaped {@code |} let audience {@code a|b}
 * collide with audience {@code a} plus scope {@code b|}.
 *
 * <p>Encoding: each component is written as {@code <length>:<value>} ({@code -} for an absent
 * one, which no length prefix can start with), so the concatenation is unambiguous; the key is the
 * hex SHA-256 digest of it behind a {@code cc:} or {@code tx:} prefix. No component appears in
 * clear text, the subject token least of all (R023).
 */
final class CacheKeys {

  private static final String CLIENT_CREDENTIALS = "cc";
  private static final String TOKEN_EXCHANGE = "tx";
  private static final char SEPARATOR = ':';
  private static final String ABSENT = "-";

  private CacheKeys() {
  }

  /**
   * @param tokenEndpoint the token endpoint, non-null
   * @param strategyName  the name the strategy registers under
   * @param clientId      the client id, {@code null} for none
   * @param audience      the declared audience, may be empty
   * @param scope         the requested scope, may be empty
   * @return the opaque cache key of a client-credentials grant
   */
  static String clientCredentials(URI tokenEndpoint, String strategyName, String clientId,
                                  String audience, String scope) {
    return key(CLIENT_CREDENTIALS, tokenEndpoint.toString(), strategyName, clientId, audience, scope);
  }

  /**
   * @param tokenEndpoint the token endpoint, non-null
   * @param clientId      the client id, {@code null} for none
   * @param subjectToken  the inbound subject token, non-null; only its digest enters the key
   * @param audience      the declared audience, may be empty
   * @return the opaque cache key of a token exchange
   */
  static String tokenExchange(URI tokenEndpoint, String clientId, String subjectToken,
                              String audience) {
    return key(TOKEN_EXCHANGE, tokenEndpoint.toString(), clientId, sha256Hex(subjectToken), audience);
  }

  private static String key(String kind, String... components) {
    StringBuilder encoded = new StringBuilder(kind);
    for (String component : components) {
      encoded.append('|');
      if (component == null) {
        encoded.append(ABSENT);
      } else {
        encoded.append(component.length()).append(SEPARATOR).append(component);
      }
    }
    return kind + SEPARATOR + sha256Hex(encoded.toString());
  }

  static String sha256Hex(String value) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(value.getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(digest);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is required but unavailable", e);
    }
  }
}
