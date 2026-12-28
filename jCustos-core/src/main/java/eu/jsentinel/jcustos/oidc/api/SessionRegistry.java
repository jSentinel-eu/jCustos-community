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

import java.util.Optional;
import java.util.Set;

/**
 * Maps an OIDC session — keyed by ({@code issuer}, {@code subject}, optional
 * {@code sid}) — to the relying party's own session identifiers, so a Back-Channel or
 * Front-Channel Logout can terminate exactly the right sessions (V00.79). Adapter
 * modules back this with the Vaadin / REST session registry. Implementations MUST be
 * thread-safe.
 *
 * <p>Capacity (SC074, CWE-613, since 00.87.00): a registry entry is revocation state, not a
 * cache entry - without it a logout for the session finds nothing and reports success. A
 * bounded implementation therefore never silently forgets the live session of another
 * subject to make room. It may displace an older session of the <em>same</em> subject, and it
 * reports that through {@link #tryRegister}; when it is full it refuses the new registration.
 * Login handlers call {@link #tryRegister} and end the displaced or refused session.
 *
 * @since 00.79.10
 */
@ExperimentalJCustosApi
public interface SessionRegistry {

  /**
   * Binds the RP's {@code sessionId} to the OP session ({@code issuer}, {@code subject},
   * {@code sid}).
   *
   * <p>A bounded implementation that cannot register the session without forgetting the live
   * session of another subject throws instead (SC074): an unregistered session would be
   * unreachable for every IdP-initiated logout. Prefer {@link #tryRegister}, which reports the
   * refusal and a displaced session of the same subject as values.
   *
   * @throws IllegalStateException if a bounded implementation refuses the registration; the
   *                               message starts with the refusal code, for example
   *                               {@link SessionRegistryRefusal#CAPACITY_EXCEEDED}
   */
  void register(String issuer, String subject, Optional<String> sid, String sessionId);

  /**
   * Binds the RP's {@code sessionId} like {@link #register} and reports the outcome (SC074,
   * CWE-613). On success the session is reachable for a Back-Channel or Front-Channel Logout;
   * {@link SessionRegistration#displacedSessionId()} names an older session of the same subject
   * the registry gave up to make room, which the caller ends. On failure the session is not
   * registered and the caller aborts the login or ends the session (fail-closed).
   *
   * <p>The default calls {@link #register} and reports a registration without a displaced
   * session, so implementations without a bound need not override it. A bounded
   * implementation overrides it and never silently forgets the live session of another
   * subject.
   *
   * @param issuer    the OP issuer
   * @param subject   the OP subject
   * @param sid       the OP session id, when the ID token carried one
   * @param sessionId the RP session id
   * @return the registration, or why it was refused
   * @since 00.87.00
   */
  default Result<SessionRegistration, SessionRegistryRefusal> tryRegister(
      String issuer, String subject, Optional<String> sid, String sessionId) {
    register(issuer, subject, sid, sessionId);
    return Result.success(SessionRegistration.registered());
  }

  /**
   * Terminates and returns the RP session ids matching ({@code issuer}, {@code subject}
   * / {@code sid}): by {@code sid} when present, otherwise every session of the subject.
   */
  Set<String> terminate(String issuer, Optional<String> subject, Optional<String> sid);

  /**
   * Forgets one RP session id, for example when the servlet container destroys
   * the session (JS-SEC-078, CWE-770): without it every registered session
   * stays in the registry until a logout for its subject or sid arrives, and
   * the registry grows with every login. The Vaadin adapter wires this through
   * {@code VaadinSessionRegistryCleanup}.
   *
   * @param sessionId the RP session id passed to {@link #register}
   * @since 00.84.00
   */
  void unregister(String sessionId);
}
