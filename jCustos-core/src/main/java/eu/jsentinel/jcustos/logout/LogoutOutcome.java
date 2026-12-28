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
package eu.jsentinel.jcustos.logout;

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.List;
import java.util.Objects;

/**
 * What a logout through {@link SubjectClearingLogoutService#logoutWithOutcome(SubjectId, LogoutScope)}
 * achieved (SL057, CWE-390, CWE-778).
 *
 * <p>A session is <em>ended</em> when every {@link LogoutListener} returned normally for it, and
 * <em>incomplete</em> when at least one threw. An incomplete session has been cleared from the
 * {@link SubjectSessionRegistry} all the same; the listener teardown, such as revoking a token
 * the application issued itself, is still outstanding, and the next logout of all sessions of
 * the subject through the same service notifies the listeners for it again.</p>
 *
 * <p>The lists carry the session ids the registry handed out, for the caller to act on. They
 * are credentials for some applications: do not log or audit them (JS-SEC-117, CWE-532).</p>
 *
 * @param endedSessions      session ids every listener handled; unmodifiable, never
 *                           {@code null}
 * @param incompleteSessions session ids at least one listener failed for; unmodifiable, never
 *                           {@code null}
 * @param listenerFailures   number of listener calls that threw, including those of a
 *                           notification without a session id; not negative
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record LogoutOutcome(
    List<String> endedSessions,
    List<String> incompleteSessions,
    int listenerFailures
) {

  /** Validates the components and copies the lists. */
  public LogoutOutcome {
    endedSessions = List.copyOf(Objects.requireNonNull(endedSessions, "endedSessions"));
    incompleteSessions = List.copyOf(
        Objects.requireNonNull(incompleteSessions, "incompleteSessions"));
    if (listenerFailures < 0) {
      throw new IllegalArgumentException("listenerFailures must not be negative");
    }
  }

  /**
   * Whether every listener returned normally for every notification of the logout.
   *
   * @return {@code true} when no listener threw
   */
  public boolean complete() {
    return listenerFailures == 0;
  }

  /**
   * The text form with the {@link SessionRef} of every session id (SC058, JS-SEC-117,
   * CWE-532): the ids are those the registry handed out and may be live session ids.
   *
   * @return {@code LogoutOutcome[endedSessionRefs=[...], incompleteSessionRefs=[...], ...]}
   * @since 00.87.00
   */
  @Override
  public String toString() {
    return "LogoutOutcome[endedSessionRefs=" + refs(endedSessions)
        + ", incompleteSessionRefs=" + refs(incompleteSessions)
        + ", listenerFailures=" + listenerFailures + "]";
  }

  private static List<String> refs(List<String> sessions) {
    return sessions.stream().map(SessionRef::ofNullable).toList();
  }
}
