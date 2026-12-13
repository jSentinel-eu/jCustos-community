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
package eu.jsentinel.jcustos.rest;

import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Creates neutral access contexts from REST requests.
 * <p>
 * SB82 (CWE-863): the {@code oidc.*} attributes of {@link FederatedLoginFacts} come only from
 * the facts passed to {@link #create(RestRequest, Optional, String, Map, Optional)} - the
 * {@link RestSubjectResolver}'s answer for the request's session. Keys of that name in the
 * attributes a caller hands in (static registration attributes, for example) are removed, so
 * nobody can plant an issuer or an {@code acr} that {@code @OidcAuthenticated} would trust.
 * <p>
 * 00.86.00 (S5a, CWE-384/CWE-863): for the same reason the key
 * {@link AuthenticationAssuranceLookups#ATTRIBUTE_KEY} is removed from the caller's attributes,
 * so the proofs a fresh-proof policy trusts come from the registered assurance lookup only.
 */
public final class RestAccessContextFactory {

  /**
   * Attribute key under which the resolved client address is recorded
   * (JS-SEC-061); absent when the transport exposes no peer address.
   *
   * @since 00.84.00
   */
  public static final String CLIENT_ADDRESS_ATTRIBUTE = "clientAddress";

  /**
   * Creates an access context from a REST request.
   *
   * @param request    request
   * @param subject    authenticated subject
   * @param operation  operation name
   * @param attributes additional attributes
   * @return access context
   */
  public AccessContext create(
      RestRequest request,
      Optional<JCustosSubject> subject,
      String operation,
      Map<String, Object> attributes) {
    return create(request, subject, operation, attributes, Optional.empty());
  }

  /**
   * Creates an access context from a REST request, with the facts of the federated login of
   * the request's session (SB82).
   *
   * @param request        request
   * @param subject        authenticated subject
   * @param operation      operation name
   * @param attributes     additional attributes; any {@code oidc.*} key of
   *                       {@link FederatedLoginFacts#ATTRIBUTE_KEYS} and
   *                       {@link AuthenticationAssuranceLookups#ATTRIBUTE_KEY} are dropped
   * @param federatedLogin the facts of the session's federated login; ignored when
   *                       {@code subject} is empty
   * @return access context
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public AccessContext create(
      RestRequest request,
      Optional<JCustosSubject> subject,
      String operation,
      Map<String, Object> attributes,
      Optional<FederatedLoginFacts> federatedLogin) {
    Map<String, Object> contextAttributes = new LinkedHashMap<>(
        attributes == null ? Map.of() : attributes);
    // SB82 (CWE-863): the login facts come from the session only, never from a caller's map
    FederatedLoginFacts.applyTo(contextAttributes,
        subject != null && subject.isPresent() && federatedLogin != null
            ? federatedLogin : Optional.empty());
    // S5a (CWE-384): a session's proofs come from the assurance lookup, never from a caller's map
    contextAttributes.remove(AuthenticationAssuranceLookups.ATTRIBUTE_KEY);
    // JS-SEC-031 (CWE-117): the request path is attacker-controlled and flows into the
    // audit route (and any consumer of resourceName). Neutralize CR/LF/control chars AND the
    // space delimiter at the adapter boundary (JS-SEC-045: the shared LogFieldScrubber, so this
    // adapter cannot drift from the audit sink) so it cannot forge a downstream log line or field.
    String safePath = LogFieldScrubber.scrub(request.path());
    contextAttributes.put("method", request.method());
    contextAttributes.put("path", safePath);
    contextAttributes.put("queryParameters", Map.copyOf(request.queryParameters()));
    // JS-SEC-061 (CWE-348): the client address comes from the registered ClientAddressResolver,
    // so behind a reverse proxy it is the trusted proxy's X-Forwarded-For entry and never a
    // header the client chose. Scrubbed like the path because it reaches audit lines.
    RestClientAddress.resolve(request)
        .ifPresent(address -> contextAttributes.put(
            CLIENT_ADDRESS_ATTRIBUTE, LogFieldScrubber.scrub(address)));
    return new AccessContext(
        subject,
        "rest-endpoint",
        safePath,
        operation,
        contextAttributes);
  }

}
