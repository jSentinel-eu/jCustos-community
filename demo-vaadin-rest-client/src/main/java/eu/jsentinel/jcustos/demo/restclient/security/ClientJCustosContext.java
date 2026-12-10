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
package eu.jsentinel.jcustos.demo.restclient.security;

import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUser;
import com.vaadin.flow.server.VaadinSession;

import java.time.Instant;
import java.util.Optional;

/**
 * Vaadin-session-backed token + subject holder. The token is kept under a
 * private session attribute key; the {@link RemoteUser} is stored via the
 * existing {@link SubjectStores} so the framework's
 * {@code AuthorizationListener} can pick it up just like any other subject.
 * <p>
 * SB76 (CWE-613): the {@link RemoteUser} is a cache of what the backend said, not a grant
 * of its own. Next to the token the session keeps the instant the backend last confirmed
 * the snapshot ({@link #validatedAt()}); {@link BackendSnapshotRevalidator} asks the
 * backend again once that instant is older than its interval, and
 * {@link BackendSessionGuard} ends the session when the backend no longer accepts the
 * token.
 */
public final class ClientJCustosContext {

  private static final String TOKEN_KEY = ClientJCustosContext.class.getName() + ".token";

  /** SB76: when the backend last confirmed the cached {@link RemoteUser}. */
  private static final String VALIDATED_AT_KEY = ClientJCustosContext.class.getName() + ".validatedAt";

  private ClientJCustosContext() {
  }

  /**
   * Binds a token and the user the backend returned for it to the current session. The
   * snapshot counts as confirmed now ({@link #validatedAt()}).
   *
   * @param token the bearer token the backend issued
   * @param user  the user the backend returned with the token
   */
  public static void setActiveLogin(String token, RemoteUser user) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session != null) {
      session.setAttribute(TOKEN_KEY, token);
      session.setAttribute(VALIDATED_AT_KEY, Instant.now());
    }
    SubjectStores.subjectStore().setCurrentSubject(user, RemoteUser.class);
  }

  public static Optional<String> token() {
    return token(VaadinSession.getCurrent());
  }

  /**
   * The token bound to {@code session}; for code that holds a session other than the
   * current one, such as a session-destroy listener. The caller holds the session lock.
   *
   * @param session the session, or {@code null}
   * @return the token, or empty when none is bound
   * @since 00.85.00
   */
  static Optional<String> token(VaadinSession session) {
    if (session == null) return Optional.empty();
    Object value = session.getAttribute(TOKEN_KEY);
    return value instanceof String s && !s.isBlank() ? Optional.of(s) : Optional.empty();
  }

  /**
   * SB76: the instant the backend last confirmed the cached {@link RemoteUser} of the current
   * session - at login or at the last revalidation.
   *
   * @return the instant, or empty when no session is bound or nothing was confirmed yet
   * @since 00.85.00
   */
  public static Optional<Instant> validatedAt() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) return Optional.empty();
    return session.getAttribute(VALIDATED_AT_KEY) instanceof Instant at
        ? Optional.of(at)
        : Optional.empty();
  }

  /**
   * SB76: records that the backend has just confirmed the cached {@link RemoteUser} unchanged.
   *
   * @param at the instant of the confirmation
   */
  static void markValidated(Instant at) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session != null) session.setAttribute(VALIDATED_AT_KEY, at);
  }

  /**
   * SB76: removes the token from the current session but leaves the subject bound, so a
   * session end that follows still audits who it belonged to. A token the backend rejected
   * is never sent again - not even as the logout of the ending session.
   */
  static void forgetToken() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) return;
    session.setAttribute(TOKEN_KEY, null);
    session.setAttribute(VALIDATED_AT_KEY, null);
  }

  public static Optional<RemoteUser> user() {
    return SubjectStores.subjectStore().currentSubject(RemoteUser.class);
  }

  public static void clear() {
    forgetToken();
    SubjectStores.subjectStore().deleteCurrentSubject(RemoteUser.class);
  }
}
