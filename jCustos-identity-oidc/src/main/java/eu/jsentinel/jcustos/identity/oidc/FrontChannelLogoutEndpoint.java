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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oidc.api.SessionRegistry;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Handles an OIDC Front-Channel Logout 1.0 request (V00.79): the OP renders the RP's
 * {@code frontchannel_logout_uri} in an iframe with {@code iss} + {@code sid} query
 * parameters. The RP compares {@code iss} with its trusted issuer and terminates the
 * session for {@code sid}. No token is parsed and no URL is dereferenced.
 *
 * <p><strong>The request is not authenticated (SL185).</strong> Front-Channel Logout 1.0
 * carries no signature and no token by design: whoever can make a browser or a server
 * send {@code GET ...?iss=...&sid=...} to this endpoint triggers it. The issuer is public
 * (discovery document, every authorisation request), so the comparison only discards
 * requests meant for another OP; it is no protection against a forced logout. The only
 * value that cannot be guessed is the {@code sid}, and it is no secret between this RP and
 * the OP: every RP of the same SSO session receives it, and front-channel URLs end up in
 * browser histories, proxy and access logs. <em>Anybody who knows a {@code sid} can end
 * the matching RP session</em> - repeatedly, for as long as the SSO session lasts. The
 * endpoint keeps no audit trail and applies no rate limit.</p>
 *
 * <p>Prefer Back-Channel Logout ({@link BackChannelLogoutReceiver}): the OP posts a signed
 * {@code logout_token} that is validated before any session ends, and it is the robust
 * default. Expose this endpoint only when the OP offers no back-channel logout, and
 * consider binding it to the browser session of the caller in your own handler.</p>
 *
 * @since 00.79.10
 */
@ExperimentalJCustosApi
public final class FrontChannelLogoutEndpoint {

  private final String trustedIssuer;
  private final SessionRegistry sessionRegistry;

  public FrontChannelLogoutEndpoint(String trustedIssuer, SessionRegistry sessionRegistry) {
    this.trustedIssuer = Objects.requireNonNull(trustedIssuer, "trustedIssuer");
    this.sessionRegistry = Objects.requireNonNull(sessionRegistry, "sessionRegistry");
  }

  /**
   * Terminates the RP sessions for ({@code iss}, {@code sid}); returns the terminated
   * session ids, or empty when {@code iss} does not match the trusted issuer (request
   * ignored — never an error that reveals session state).
   *
   * <p>Without a {@code sid} nothing is terminated and the result is empty: an OP sends
   * none unless {@code frontchannel_logout_session_required} is registered, and the request
   * names no session then. Since 00.87.00 (SL185) such a request is answered here and never
   * reaches the {@link SessionRegistry}, so an own registry that read an empty subject and an
   * empty {@code sid} as "every session of the issuer" cannot be driven by it.</p>
   *
   * <p>The call is not authenticated; see the class description.</p>
   */
  public Set<String> logout(String iss, Optional<String> sid) {
    Objects.requireNonNull(iss, "iss");
    Objects.requireNonNull(sid, "sid");
    if (!trustedIssuer.equals(iss) || sid.isEmpty()) {
      return Set.of();
    }
    return sessionRegistry.terminate(iss, Optional.empty(), sid);
  }
}
