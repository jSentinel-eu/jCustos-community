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
package eu.jsentinel.jcustos.oidc.api;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The facts of a federated (OIDC) login that an access decision may ask about: the issuer that
 * authenticated the subject, the authentication-context class ({@code acr}), the
 * authentication methods ({@code amr}) and the time of the authentication ({@code auth_time}).
 *
 * <p>SB82 (CWE-863): the adapters keep these facts with the session of the login and copy them
 * into the {@code AccessContext} under the {@code oidc.*} keys of this class - the only source
 * of those keys. {@code @OidcAuthenticated} grants access only when {@link #ISSUER_ATTRIBUTE}
 * is present, so a subject bound by a form login, an API key or any other
 * {@code AuthenticationService} no longer satisfies it, and {@code acrValues} becomes
 * satisfiable with the {@code acr} the identity provider asserted. Where the facts come from:
 * <ul>
 *   <li>Vaadin: {@code AbstractOAuth2CallbackView.recordFederatedLogin(ValidatedIdToken)} in
 *       {@code onTokens(...)}; the view stores them after the session id has rotated, and
 *       logout, a new login and every session teardown remove them again;</li>
 *   <li>REST: {@code RestSubjectResolver.resolveFederatedLoginFacts(RestRequest)}, answered from
 *       the application's own session or token store;</li>
 *   <li>method security ({@code JCustosEnforcer}, behind {@code SecuredProxy} and the generated
 *       {@code @Secured} wrappers):
 *       {@link eu.jsentinel.jcustos.authorization.api.SubjectStore#currentFederatedLogin()},
 *       which the Vaadin adapter's store answers from the session and every other store answers
 *       empty unless the application overrides it.</li>
 * </ul>
 * Attributes an adapter receives from anywhere else - static registration attributes, request
 * data - never carry the {@code oidc.*} keys: the context factories remove them first.
 *
 * @param issuer   the {@code iss} of the validated ID token; non-blank
 * @param acr      the {@code acr} claim, when the token carried one
 * @param amr      the {@code amr} claim; empty when absent
 * @param authTime the {@code auth_time} claim, when the token carried one
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public record FederatedLoginFacts(
    String issuer,
    Optional<String> acr,
    List<String> amr,
    Optional<Instant> authTime) {

  /** {@code AccessContext} attribute holding the issuer ({@code String}). */
  public static final String ISSUER_ATTRIBUTE = "oidc.issuer";

  /** {@code AccessContext} attribute holding the {@code acr} claim ({@code String}). */
  public static final String ACR_ATTRIBUTE = "oidc.acr";

  /** {@code AccessContext} attribute holding the {@code amr} claim ({@code List<String>}). */
  public static final String AMR_ATTRIBUTE = "oidc.amr";

  /** {@code AccessContext} attribute holding the {@code auth_time} claim ({@link Instant}). */
  public static final String AUTH_TIME_ATTRIBUTE = "oidc.auth_time";

  /**
   * Every attribute key this class owns. A context factory removes these keys from attributes
   * it did not take from the session, so no caller can plant a login fact.
   */
  public static final Set<String> ATTRIBUTE_KEYS =
      Set.of(ISSUER_ATTRIBUTE, ACR_ATTRIBUTE, AMR_ATTRIBUTE, AUTH_TIME_ATTRIBUTE);

  /**
   * Validates the components.
   *
   * @throws IllegalArgumentException when {@code issuer} is blank
   */
  public FederatedLoginFacts {
    Objects.requireNonNull(issuer, "issuer");
    if (issuer.isBlank()) {
      throw new IllegalArgumentException("issuer must not be blank");
    }
    Objects.requireNonNull(acr, "acr");
    amr = List.copyOf(Objects.requireNonNull(amr, "amr"));
    Objects.requireNonNull(authTime, "authTime");
  }

  /**
   * Takes the facts from an ID token that has passed validation (signature, {@code iss},
   * {@code aud}, {@code nonce}, expiry). Pass only a token returned by an
   * {@link IdTokenValidator}; the facts are trusted as they are.
   *
   * @param token the validated ID token; non-null
   * @return the facts, or a failure when the token carries no (or a blank) {@code iss} claim
   */
  public static Result<FederatedLoginFacts, String> from(ValidatedIdToken token) {
    Objects.requireNonNull(token, "token");
    Optional<String> issuer = token.issuer().filter(iss -> !iss.isBlank());
    if (issuer.isEmpty()) {
      return Result.failure("the validated ID token carries no iss claim");
    }
    return Result.success(new FederatedLoginFacts(
        issuer.get(), token.acr(), token.amr(), token.authTime()));
  }

  /**
   * The facts as {@code AccessContext} attributes: always {@link #ISSUER_ATTRIBUTE} and
   * {@link #AMR_ATTRIBUTE}, {@link #ACR_ATTRIBUTE} and {@link #AUTH_TIME_ATTRIBUTE} when
   * present.
   *
   * @return a new, unmodifiable map
   */
  public Map<String, Object> toAttributes() {
    Map<String, Object> attributes = new LinkedHashMap<>();
    attributes.put(ISSUER_ATTRIBUTE, issuer);
    acr.ifPresent(value -> attributes.put(ACR_ATTRIBUTE, value));
    attributes.put(AMR_ATTRIBUTE, amr);
    authTime.ifPresent(value -> attributes.put(AUTH_TIME_ATTRIBUTE, value));
    return Map.copyOf(attributes);
  }

  /**
   * Builds the attributes of an access context: {@code attributes} without any of the
   * {@link #ATTRIBUTE_KEYS}, then the attributes of {@code facts} when present. The adapters'
   * context factories call this, so the {@code oidc.*} keys can only come from the session.
   *
   * @param attributes the attributes collected so far, a modifiable map; non-null. The map is
   *                   modified in place
   * @param facts      the facts of the session's federated login, if any
   * @return {@code attributes}
   */
  public static Map<String, Object> applyTo(Map<String, Object> attributes,
                                            Optional<FederatedLoginFacts> facts) {
    Objects.requireNonNull(attributes, "attributes");
    attributes.keySet().removeAll(ATTRIBUTE_KEYS);
    Objects.requireNonNull(facts, "facts").ifPresent(f -> attributes.putAll(f.toAttributes()));
    return attributes;
  }
}
