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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;
import java.util.Optional;

/**
 * The successful outcome of {@link SessionRegistry#tryRegister(String, String, Optional, String)}
 * (SC074, CWE-613): the RP session is registered and a later Back-Channel or Front-Channel
 * Logout reaches it.
 *
 * <p>A bounded registry may make room for the new session by displacing an older session of
 * the <em>same</em> subject. It never forgets a session of another subject. The displaced id is
 * reported in {@link #displacedSessionId()}: an IdP-initiated logout no longer reaches that
 * session, so the application ends it (fail-closed) instead of letting it live on unreachable.
 *
 * @param displacedSessionId the RP session id the registry gave up to make room, if any
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record SessionRegistration(Optional<String> displacedSessionId) {

  private static final SessionRegistration NONE = new SessionRegistration(Optional.empty());

  /**
   * @param displacedSessionId the RP session id the registry gave up to make room, if any
   */
  public SessionRegistration {
    Objects.requireNonNull(displacedSessionId, "displacedSessionId");
  }

  /** @return a registration that displaced no other session */
  public static SessionRegistration registered() {
    return NONE;
  }

  /**
   * @param sessionId the RP session id displaced to make room
   * @return a registration that displaced {@code sessionId}
   */
  public static SessionRegistration displacing(String sessionId) {
    return new SessionRegistration(Optional.of(Objects.requireNonNull(sessionId, "sessionId")));
  }
}
