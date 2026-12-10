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
package eu.jsentinel.jcustos.session;

/**
 * Pluggable session policy.
 * <p>
 * The call sequence inside the Vaadin and REST adapters:
 * <ol>
 *   <li>{@link #onLogin(SessionContext)} — after a successful login.
 *       Implementations may emit {@code SESSION_CREATED} audit events
 *       and signal "rotate session id now" via the return value.</li>
 *   <li>{@link #evaluate(SessionMetadata)} — the lifetime check. The
 *       Vaadin {@code SessionLifetimeListener} asks it on every request of a
 *       session with a bound subject, the REST authentication and
 *       authorisation filters on every authenticated request, and
 *       {@link SweepingSessionStore} for every {@code ACTIVE} record it
 *       reads (since 00.85.00 with the read instant as the last activity,
 *       so the sweep ends a record by the absolute lifetime only, SB71).
 *       A {@link SessionPolicyDecision} other than
 *       {@link SessionPolicyDecision.Active Active} ends the session
 *       (Vaadin: identity cleared and the session closed; REST: 401).
 *       <strong>A policy that enforces a lifetime must override this
 *       method.</strong></li>
 *   <li>{@link #onLogout(SessionContext)} — when the subject explicitly
 *       logs out. Implementations may emit {@code SESSION_INVALIDATED}
 *       audit events.</li>
 * </ol>
 *
 * <p><strong>{@link #beforeNavigation(SessionContext)} is currently not
 * called by any adapter</strong> (SB28). It is the interface's only abstract
 * method for historical reasons, so the compiler asks for it, but timeout
 * logic placed there alone has no effect: the inherited
 * {@link #evaluate(SessionMetadata)} answers
 * {@link SessionPolicyDecision#active()} for every session, and a registered
 * policy replaces the resolver's enforcing secure default (JS-SEC-065). The
 * bootstrap reports such a policy as {@code sessions/policy-without-evaluate}
 * (an error in {@code PRODUCTION} and {@code STRICT}), and the adapters log a
 * warning; see {@link SessionPolicies#inheritsDefaultEvaluate(SessionPolicy)}.
 *
 * <p>Since 00.84.00 the resolver default is the enforcing
 * {@link TimeoutSessionPolicy#secureDefault(String)}, which adds idle /
 * absolute timeouts and optional session-id rotation; extend it or delegate
 * to it rather than starting from scratch. {@link NoopSessionPolicy}
 * returns {@link SessionDecision.Continue#INSTANCE} for every event and is
 * the deliberate opt-out of lifetime enforcement.
 *
 * @param <U> the application's subject type
 */
public interface SessionPolicy<U> {

  /**
   * Called after a successful login.
   * <p>
   * The default returns {@link SessionDecision.Continue#INSTANCE}. Implementations
   * that want to rotate the session id after login should return
   * {@link SessionDecision.Invalidate} with a target route — the adapter
   * then closes the old session and the next request creates a fresh one.
   *
   * @param context session view at the moment of login
   * @return decision for the post-login navigation
   */
  default SessionDecision onLogin(SessionContext<U> context) {
    return SessionDecision.Continue.INSTANCE;
  }

  /**
   * Intended as a hook before each protected navigation.
   * <p>
   * <strong>No adapter calls this method at present</strong> (SB28): the
   * Vaadin and REST adapters and {@link SweepingSessionStore} ask only
   * {@link #evaluate(SessionMetadata)}. Idle and absolute timeouts belong in
   * {@link #evaluate(SessionMetadata)}; a {@link SessionDecision.RequireLogin}
   * or {@link SessionDecision.Invalidate} returned here is not acted upon.
   * Implementations that only need to satisfy the compiler return
   * {@link SessionDecision.Continue#INSTANCE}.
   *
   * @param context current session view
   * @return decision for the navigation
   */
  SessionDecision beforeNavigation(SessionContext<U> context);

  /**
   * Called when the subject explicitly logs out.
   * <p>
   * The default is a no-op; implementations that emit audit events for
   * logout should override or delegate.
   *
   * @param context session view at the moment of logout
   */
  default void onLogout(SessionContext<U> context) {
    // intentionally empty
  }

  /**
   * Pure-query lifetime check used by the Vaadin {@code SessionLifetimeListener}
   * and the REST authentication / authorization filters.
   * <p>
   * Distinct from {@link #beforeNavigation(SessionContext)} in two ways:
   * <ul>
   *   <li>Input is the minimal {@link SessionMetadata} record — {@code subjectId},
   *       {@code createdAt}, {@code lastActivityAt}. No subject reference, no
   *       attribute bag, no client address.</li>
   *   <li>Output is the minimal {@link SessionPolicyDecision} sealed type
   *       — {@link SessionPolicyDecision.Active Active},
   *       {@link SessionPolicyDecision.IdleTimeout IdleTimeout}, or
   *       {@link SessionPolicyDecision.AbsoluteLifetimeExceeded AbsoluteLifetimeExceeded}.
   *       The adapter decides what to do with each (Vaadin reroute, REST 401,
   *       …).</li>
   * </ul>
   *
   * <p>The default returns {@link SessionPolicyDecision#active()} so policies
   * that only care about the lifecycle hooks remain valid. Implementations
   * with timeout logic — {@link TimeoutSessionPolicy} — override this method;
   * this is the only lifetime check the adapters perform. A policy other than
   * {@link NoopSessionPolicy} that keeps the default is reported by the
   * bootstrap ({@code sessions/policy-without-evaluate}) and by the adapters
   * (SB28).
   *
   * @param metadata current session view
   * @return decision; never {@code null}
   */
  default SessionPolicyDecision evaluate(SessionMetadata metadata) {
    return SessionPolicyDecision.active();
  }
}
