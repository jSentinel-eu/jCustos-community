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
package eu.jsentinel.jcustos.oauth2.api;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The result of a token introspection (RFC 7662 §2.2, V00.77). For an opaque
 * access token this is the RP's only way to learn its validity + metadata. The
 * only mandatory field is {@link #active()}; everything else is present only
 * when the introspection endpoint returns it.
 *
 * @since 00.77.00
 */
public record IntrospectionResult(
    boolean active,
    Set<String> scope,
    Optional<String> clientId,
    Optional<String> username,
    Optional<Instant> expiresAt,
    Optional<Instant> issuedAt,
    Optional<String> tokenType,
    Set<String> audience,
    Optional<String> issuer,
    Optional<String> jti) {

  public IntrospectionResult {
    scope = Set.copyOf(Objects.requireNonNull(scope, "scope"));
    Objects.requireNonNull(clientId, "clientId");
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(issuedAt, "issuedAt");
    Objects.requireNonNull(tokenType, "tokenType");
    // JS-SEC-043 (CWE-20): audience is a Set, not Optional<String> — RFC 7662 §2.2 permits `aud`
    // as a JSON string OR an array of strings (Keycloak/Auth0/Okta emit the array), which an
    // Optional<String> silently dropped. A consumer that enforces audience must treat an EMPTY
    // set as fail-closed for its own resource server, not accept-if-absent.
    audience = Set.copyOf(Objects.requireNonNull(audience, "audience"));
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(jti, "jti");
  }

  /**
   * Shows the validity and the metadata of the token, but neither user name nor client id nor
   * {@code jti} (SL194, CWE-359, CWE-532): the user name is personal data, and the three values
   * identify the holder and the token. They appear only as present or absent; scope and
   * audience appear as counts.
   *
   * @return a description without user name, client id and token id
   * @since 00.87.00
   */
  @Override
  public String toString() {
    return "IntrospectionResult[active=" + active
        + ", scopes=" + scope.size()
        + ", clientId=" + (clientId.isPresent() ? "***" : "<none>")
        + ", username=" + (username.isPresent() ? "***" : "<none>")
        + ", expiresAt=" + expiresAt.map(Instant::toString).orElse("<none>")
        + ", issuedAt=" + issuedAt.map(Instant::toString).orElse("<none>")
        + ", tokenType=" + tokenType.orElse("<none>")
        + ", audiences=" + audience.size()
        + ", issuer=" + issuer.orElse("<none>")
        + ", jti=" + (jti.isPresent() ? "***" : "<none>") + "]";
  }

  /** An inactive (rejected) introspection result. */
  public static IntrospectionResult inactive() {
    return new IntrospectionResult(false, Set.of(), Optional.empty(), Optional.empty(),
        Optional.empty(), Optional.empty(), Optional.empty(), Set.of(),
        Optional.empty(), Optional.empty());
  }
}
