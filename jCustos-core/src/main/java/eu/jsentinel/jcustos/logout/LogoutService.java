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
 * Bundles the logout flow so callers do not have to manually orchestrate
 * subject removal, session invalidation and navigation.
 * <p>
 * The {@link #logout(SubjectId, LogoutScope)} call has two pieces:
 * <ul>
 *   <li>{@link LogoutScope#CurrentSession CurrentSession} — log the
 *       subject out of the session associated with the caller.</li>
 *   <li>{@link LogoutScope#AllSessionsOfSubject AllSessionsOfSubject}
 *       — log the subject out of every active session, enumerated via
 *       the {@link SubjectSessionRegistry}.</li>
 * </ul>
 *
 * <p><strong>Who ends the sessions (SB26).</strong> The core implementation ends none itself;
 * it notifies the {@link LogoutListener}s an application registers via
 * {@link #addListener(LogoutListener)}. No adapter registers a listener. Instead:
 * <ul>
 *   <li>The Vaadin adapter ({@code VaadinLogoutService}) ends the current session for
 *       {@link LogoutScope#CurrentSession CurrentSession}. For
 *       {@link LogoutScope#AllSessionsOfSubject AllSessionsOfSubject} it ends every session of
 *       the subject on this node through {@code VaadinSessionRevocation.terminateAllOf} (needs a
 *       {@code SubjectIdResolver}) and marks every active record of the subject
 *       {@code REVOKED} in the session store registered with {@code VaadinSessionRevocation}, so
 *       every other node refuses them on their next request. Without either it throws
 *       {@link IllegalStateException}, unless a listener is registered.</li>
 *   <li>The REST adapter has no logout service: a bearer token is withdrawn through its token
 *       store, and a store-backed session through {@code RestSessionRevocation}. A logout of
 *       all sessions of a REST subject is the application's task - an open gap, not a promise
 *       of this interface. A {@link SubjectClearingLogoutService} with a
 *       {@link StoreBackedSubjectSessionRegistry} over the store {@code RestSessionRevocation}
 *       consults does end the sessions recorded there, because its
 *       {@link SubjectSessionRegistry#clearAll(SubjectId) clearAll} marks them
 *       {@code REVOKED}.</li>
 * </ul>
 *
 * <p>The core implementation
 * ({@link SubjectClearingLogoutService}) clears the subject from the
 * {@link eu.jsentinel.jcustos.authorization.api.SubjectStore},
 * consults the registry, and fans out the notification to every
 * registered listener. It does not know about Vaadin sessions, HTTP
 * sessions, or any specific transport.
 */
public interface LogoutService {

  /**
   * Performs the logout.
   *
   * @param subjectId subject to log out; non-{@code null}
   * @param scope     scope of the logout; non-{@code null}
   */
  void logout(SubjectId subjectId, LogoutScope scope);

  /**
   * Registers a listener that gets notified once per logged-out
   * session id. Idempotent — registering the same listener twice is a
   * no-op.
   *
   * @param listener non-{@code null}
   */
  void addListener(LogoutListener listener);

  /**
   * Removes a previously registered listener. No-op when the listener
   * was never registered.
   *
   * @param listener listener to remove
   */
  void removeListener(LogoutListener listener);
}
