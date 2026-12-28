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
import eu.jsentinel.jcustos.util.CapacityBound;

import java.util.Objects;

/**
 * Why {@link SessionRegistry#tryRegister(String, String, java.util.Optional, String)} did not
 * register an RP session (SC074, CWE-613, CWE-770). A refused session is not known to the
 * registry, so no IdP-initiated logout can reach it: the application aborts the login or ends
 * the new session (fail-closed).
 *
 * @param errorCode stable diagnostic code, for example {@link #CAPACITY_EXCEEDED}
 * @param message   human-readable reason; never carries a session id or a subject
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record SessionRegistryRefusal(String errorCode, String message) {

  /**
   * The registry holds its maximum number of sessions, none of which it may forget:
   * {@code oidc/session-registry-capacity-exceeded}.
   */
  public static final String CAPACITY_EXCEEDED =
      CapacityBound.capacityExceededCode("oidc/session-registry");

  /**
   * @param errorCode stable diagnostic code
   * @param message   human-readable reason
   */
  public SessionRegistryRefusal {
    Objects.requireNonNull(errorCode, "errorCode");
    Objects.requireNonNull(message, "message");
  }

  /**
   * @param maxSessions the bound the registry has reached
   * @return the refusal of a full registry
   */
  public static SessionRegistryRefusal capacityExceeded(int maxSessions) {
    return new SessionRegistryRefusal(CAPACITY_EXCEEDED,
        "the session registry holds its maximum of " + maxSessions
            + " sessions; the new session is not registered");
  }
}
