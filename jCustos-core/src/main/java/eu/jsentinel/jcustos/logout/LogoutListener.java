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

/**
 * Consumer-side callback for {@link LogoutService} events.
 * <p>
 * Registered by the application. No adapter registers one (SB26): the Vaadin adapter
 * ({@code VaadinLogoutService}) ends sessions itself, and the REST adapter has no logout
 * service - see {@link LogoutService}. A listener is the place for what the framework does not
 * know about, such as revoking tokens an application issued itself. Listeners must not throw — the
 * {@link LogoutService} will swallow any exception so a misbehaving
 * listener cannot block the logout flow.
 *
 * <p>A listener that throws is not silent, though (ER33, SL057): {@link SubjectClearingLogoutService}
 * logs the warning {@value SubjectClearingLogoutService#LISTENER_FAILED}, audits the session as
 * {@link eu.jsentinel.jcustos.audit.LogoutIncomplete LogoutIncomplete} instead of
 * {@link eu.jsentinel.jcustos.audit.LogoutPerformed LogoutPerformed}, and notifies the listeners
 * for the session again on the next logout of all sessions of the subject. A listener may
 * therefore be called more than once for a session and should be idempotent.
 */
@FunctionalInterface
public interface LogoutListener {

  /**
   * Fired once per logged-out session. For
   * {@link LogoutScope#AllSessionsOfSubject AllSessionsOfSubject}, the
   * listener is invoked once per session id in the registry.
   *
   * @param subjectId subject being logged out
   * @param sessionId the session reference it was registered under (JS-SEC-117, SL056: a
   *                  non-secret reference such as {@code SessionRef.of(id)} or a token id; the
   *                  listener resolves the live session or token through it); may be
   *                  {@code null} when
   *                  the caller did not supply a current session id
   *                  (e.g. background-thread logout), and for
   *                  {@link LogoutScope#AllSessionsOfSubject AllSessionsOfSubject}
   *                  when the registry knows no session of the subject
   * @param scope     the requested scope
   */
  void onLogout(SubjectId subjectId, String sessionId, LogoutScope scope);
}
