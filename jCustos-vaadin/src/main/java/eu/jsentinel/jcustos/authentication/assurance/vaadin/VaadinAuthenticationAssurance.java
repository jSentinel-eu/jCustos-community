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
package eu.jsentinel.jcustos.authentication.assurance.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookup;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The {@link AuthenticationAssurance} of Vaadin sessions (00.86.00, S5a; Architecture 3.5, 4.3,
 * 6.10): records proofs for the current session, answers
 * {@code PolicyContext.authenticationAssurance()} and moves the assurance along when the
 * session id rotates after a login.
 *
 * <p><strong>Key.</strong> The assurance of a session is stored under
 * {@code SessionId.of(SessionRef.of(httpSessionId))} - the reference of the session cookie,
 * never the cookie itself (JS-SEC-117, CWE-522), as {@code VaadinSessionRevocation} expects of
 * session records.
 *
 * <p><strong>Subject.</strong> The tenant and subject of the assurance are those of the subject
 * bound to the session: {@link CurrentSubject#subjectIdOf(Object)} (the registered
 * {@link SubjectIdResolver}, otherwise the identity handle of the subject object) and
 * {@link SubjectIdResolver#tenantFor(Object)} (without a resolver {@link TenantId#DEFAULT}).
 * {@link #current()} answers only with an assurance of that subject (CWE-384).
 *
 * <p><strong>Rotation.</strong> {@code LoginSessionRotation.afterLogin(...)} calls
 * {@link #afterRotation(String, String, boolean)} as soon as the session id changed, before the
 * rotation hook runs: the assurance recorded under the old id - for example the password and
 * security-key proofs of a two-factor login - moves to the new id when it belongs to the
 * subject that is now bound ({@link AuthenticationAssuranceStore#rekey}). An assurance of
 * another subject, one whose target id is taken, one the store refuses to move or fails on, and
 * the assurance of a login whose id did not rotate are removed, never carried over or merged
 * (fail closed). Every login that runs
 * {@code afterLogin} - form login and OAuth2 callback alike - goes through this step.
 *
 * <p><strong>Logout boundary (RF02).</strong> {@link #forgetAtLogout()} removes the assurance at
 * logout and marks the session. The next rotation of a marked session removes whatever is still
 * stored under the old id instead of moving it ({@link RotationOutcome#DISCARDED_AFTER_LOGOUT}):
 * when the store failed at logout and the Vaadin and HTTP sessions stayed open, the next login of
 * the same subject on that session does not inherit the proofs of the login before the logout.
 * The login records its own proofs after the rotation, so the mark costs it nothing.
 *
 * <p><strong>Wiring.</strong> {@link #useStore(AuthenticationAssuranceStore)} publishes the
 * store and adds the lookup to {@link AuthenticationAssuranceLookups}, next to the lookup of a
 * REST adapter in the same JVM (RF03); without a store every method here is inert and a policy
 * sees no proof. {@link #install(VaadinService)} adds a session-destroy listener that removes
 * the assurance of an ended session; without it, the store's purge
 * ({@link AuthenticationAssuranceStore#purgeUpdatedBefore}) catches the leftovers.
 *
 * <p>Failures are logged with their exception class only, never with a session id
 * (CWE-532), and never break a login.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class VaadinAuthenticationAssurance {

  /**
   * The {@link VaadinSession} attribute that holds the key under which the session's
   * assurance is stored, so the session-destroy listener can remove it.
   */
  public static final String SESSION_ATTRIBUTE =
      VaadinAuthenticationAssurance.class.getName() + ".key";

  /**
   * RF02: the {@link VaadinSession} attribute that marks a logout of the session's login; the
   * next {@link #afterRotation} does not carry an assurance across it.
   */
  private static final String LOGGED_OUT_ATTRIBUTE =
      VaadinAuthenticationAssurance.class.getName() + ".loggedOut";

  /** Error code of {@link #recordProof} when no store is configured. */
  public static final String NO_STORE = "assurance/no-store";

  /** Error code of {@link #recordProof} when no Vaadin session (or no session id) is bound. */
  public static final String NO_SESSION = "assurance/no-session";

  /** Error code of {@link #recordProof} when no subject is bound to the session. */
  public static final String NO_SUBJECT = "assurance/no-subject";

  private static final AtomicReference<AuthenticationAssuranceStore> STORE =
      new AtomicReference<>();

  private static final AuthenticationAssuranceLookup LOOKUP = context -> current();

  private VaadinAuthenticationAssurance() {
    throw new AssertionError("no instances");
  }

  /**
   * What {@link #afterRotation(String, String, boolean)} did.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum RotationOutcome {
    /** No store is configured; nothing to do. */
    NO_STORE,
    /** Nothing was stored under the old id. */
    NOTHING_STORED,
    /** The assurance moved to the new id. */
    MOVED,
    /** The assurance belonged to another subject (or none is bound) and was removed. */
    DISCARDED_OTHER_SUBJECT,
    /** The new id already held an assurance; both were removed, nothing was merged. */
    DISCARDED_TARGET_OCCUPIED,
    /** The id did not rotate; the login is undone, and its assurance was removed. */
    DISCARDED_NOT_ROTATED,
    /**
     * RF02: the session was logged out ({@link #forgetAtLogout()}) since its last login; what was
     * still stored under the old id belonged to the login before the logout and was removed.
     *
     * @since 00.86.00
     */
    DISCARDED_AFTER_LOGOUT,
    /**
     * The store failed or refused the move for another reason than an occupied target; the
     * assurance under the old id was removed where possible.
     */
    FAILED
  }

  /**
   * The tenant and subject of the subject bound to the session.
   *
   * @param tenant  the tenant; non-null
   * @param subject the subject; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record BoundSubject(TenantId tenant, SubjectId subject) {
    /** Validates the components. */
    public BoundSubject {
      Objects.requireNonNull(tenant, "tenant must not be null");
      Objects.requireNonNull(subject, "subject must not be null");
    }
  }

  /**
   * Publishes the store and registers the lookup behind
   * {@code PolicyContext.authenticationAssurance()}. The lookup is added next to the lookups of
   * other adapters - a REST API in the same JVM keeps its own (RF03); it answers only for a
   * request with a current {@code VaadinSession}.
   *
   * @param store the store; non-null
   */
  public static void useStore(AuthenticationAssuranceStore store) {
    STORE.set(Objects.requireNonNull(store, "store must not be null"));
    AuthenticationAssuranceLookups.add(LOOKUP);
  }

  /**
   * The published store.
   *
   * @return the store, or empty when none is configured
   */
  public static Optional<AuthenticationAssuranceStore> store() {
    return Optional.ofNullable(STORE.get());
  }

  /**
   * Forgets the store and removes this class's lookup; the lookups of other adapters stay
   * registered (RF03). For tests.
   */
  public static void reset() {
    STORE.set(null);
    AuthenticationAssuranceLookups.remove(LOOKUP);
  }

  /**
   * Adds a session-destroy listener to {@code service} that removes the assurance of an ended
   * session. Call it once per service, from a {@code VaadinServiceInitListener}.
   *
   * @param service the service; non-null
   */
  public static void install(VaadinService service) {
    Objects.requireNonNull(service, "service must not be null");
    service.addSessionDestroyListener(event -> forget(event.getSession()));
  }

  /**
   * The key of a session's assurance: the reference of its HTTP session id.
   *
   * @param session the session; non-null
   * @return the key, or empty when the session has no id (any more)
   */
  public static Optional<SessionId> sessionIdOf(VaadinSession session) {
    Objects.requireNonNull(session, "session must not be null");
    return keyOf(httpSessionIdOf(session));
  }

  /**
   * The tenant and subject of the subject bound to the current session.
   *
   * @return them, or empty when no subject is bound or its tenant cannot be established
   */
  public static Optional<BoundSubject> boundSubject() {
    Optional<Object> subject = CurrentSubject.current();
    if (subject.isEmpty()) {
      return Optional.empty();
    }
    try {
      SubjectId subjectId = SubjectId.of(CurrentSubject.subjectIdOf(subject.get()));
      Optional<SubjectIdResolver<Object>> resolver = JCustosServiceResolver.findSubjectIdResolver();
      TenantId tenant = resolver.isPresent()
          ? resolver.get().tenantFor(subject.get())
          : TenantId.DEFAULT;
      return tenant == null ? Optional.empty() : Optional.of(new BoundSubject(tenant, subjectId));
    } catch (RuntimeException unresolvable) {
      HasLogger.staticLogger().warn("The subject of the session could not be established for its "
          + "assurance: {}", unresolvable.getClass().getName());
      return Optional.empty();
    }
  }

  /**
   * Records a verified proof for the current session and its bound subject.
   *
   * @param proof the verified proof; non-null
   * @param clock dates the record; non-null
   * @return the assurance after the change; on failure {@value #NO_STORE},
   *         {@value #NO_SESSION}, {@value #NO_SUBJECT} or the
   *         {@linkplain AssuranceStoreRefusal#code() code} of the store's refusal
   */
  public static Result<AuthenticationAssurance, String> recordProof(AuthenticationProof proof,
                                                                    Clock clock) {
    Objects.requireNonNull(proof, "proof must not be null");
    Objects.requireNonNull(clock, "clock must not be null");
    AuthenticationAssuranceStore store = STORE.get();
    if (store == null) {
      return Result.failure(NO_STORE);
    }
    VaadinSession session = VaadinSession.getCurrent();
    Optional<SessionId> key = session == null ? Optional.empty() : sessionIdOf(session);
    if (key.isEmpty()) {
      return Result.failure(NO_SESSION);
    }
    Optional<BoundSubject> bound = boundSubject();
    if (bound.isEmpty()) {
      return Result.failure(NO_SUBJECT);
    }
    Result<AuthenticationAssurance, AssuranceStoreRefusal> recorded = store.recordProof(
        key.get(), bound.get().tenant(), bound.get().subject(), proof, clock.instant());
    if (recorded.isSuccess()) {
      remember(session, key.get());
    }
    return recorded.mapError(AssuranceStoreRefusal::code);
  }

  /**
   * {@link #recordProof(AuthenticationProof, Clock)} with the UTC system clock.
   *
   * @param proof the verified proof; non-null
   * @return see {@link #recordProof(AuthenticationProof, Clock)}
   */
  public static Result<AuthenticationAssurance, String> recordProof(AuthenticationProof proof) {
    return recordProof(proof, Clock.systemUTC());
  }

  /**
   * The assurance of the current session, when it belongs to the subject bound to it.
   *
   * @return the assurance, or empty - no store, no session, no subject, an assurance of
   *         somebody else, or a failing store (fail closed)
   */
  public static Optional<AuthenticationAssurance> current() {
    AuthenticationAssuranceStore store = STORE.get();
    VaadinSession session = VaadinSession.getCurrent();
    if (store == null || session == null) {
      return Optional.empty();
    }
    Optional<SessionId> key = sessionIdOf(session);
    Optional<BoundSubject> bound = boundSubject();
    if (key.isEmpty() || bound.isEmpty()) {
      return Optional.empty();
    }
    try {
      return store.find(key.get())
          .filter(assurance -> assurance.belongsTo(bound.get().tenant(), bound.get().subject()));
    } catch (RuntimeException storeFailure) {
      HasLogger.staticLogger().warn("The assurance store failed; the session counts as holding no "
          + "proof: {}", storeFailure.getClass().getName());
      return Optional.empty();
    }
  }

  /**
   * Removes the assurance of the current session - at logout, or when a login is undone.
   *
   * @return {@code true} when an assurance was removed
   */
  public static boolean forgetCurrent() {
    VaadinSession session = VaadinSession.getCurrent();
    return session != null && forget(session);
  }

  /**
   * Removes the assurance of the current session at logout, and marks the session so that the
   * next login on it does not inherit an assurance that is still stored - because the store
   * failed here - through the rotation (RF02, CWE-613). Called by {@code VaadinLogoutService}
   * before the subject is cleared. Never throws.
   *
   * @return {@code true} when an assurance was removed
   * @since 00.86.00
   */
  public static boolean forgetAtLogout() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return false;
    }
    if (STORE.get() != null) {
      setLoggedOut(session, Boolean.TRUE);
    }
    return forget(session);
  }

  /**
   * Moves the assurance along with a rotated session id; called by
   * {@code LoginSessionRotation.afterLogin(...)} as soon as the rotation was attempted, with the
   * subject of the login bound. See the class comment for the rules. Never throws.
   *
   * @param previousSessionId the live id before the rotation; may be {@code null}
   * @param currentSessionId  the live id after the rotation; may be {@code null}
   * @param rotated           whether the id changed
   * @return what was done
   */
  public static RotationOutcome afterRotation(String previousSessionId, String currentSessionId,
                                              boolean rotated) {
    AuthenticationAssuranceStore store = STORE.get();
    if (store == null) {
      return RotationOutcome.NO_STORE;
    }
    boolean afterLogout = takeLoggedOutMark();
    Optional<SessionId> from = keyOf(previousSessionId);
    if (from.isEmpty()) {
      return RotationOutcome.NOTHING_STORED;
    }
    try {
      if (afterLogout) {
        // RF02 (CWE-613): proofs of the login before a logout never pass to the next login
        return store.remove(from.get())
            ? RotationOutcome.DISCARDED_AFTER_LOGOUT
            : RotationOutcome.NOTHING_STORED;
      }
      Optional<SessionId> to = keyOf(currentSessionId);
      if (!rotated || to.isEmpty() || to.get().equals(from.get())) {
        // JS-SEC-146 (CWE-384): the caller undoes this login; its proofs do not survive it
        return store.remove(from.get())
            ? RotationOutcome.DISCARDED_NOT_ROTATED
            : RotationOutcome.NOTHING_STORED;
      }
      Optional<AuthenticationAssurance> stored = store.find(from.get());
      if (stored.isEmpty()) {
        return RotationOutcome.NOTHING_STORED;
      }
      Optional<BoundSubject> bound = boundSubject();
      if (bound.isEmpty()
          || !stored.get().belongsTo(bound.get().tenant(), bound.get().subject())) {
        // CWE-384: the proofs of somebody else never pass to the subject of this login
        store.remove(from.get());
        return RotationOutcome.DISCARDED_OTHER_SUBJECT;
      }
      Result<AuthenticationAssurance, AssuranceStoreRefusal> moved =
          store.rekey(from.get(), to.get());
      if (moved.isSuccess()) {
        VaadinSession session = VaadinSession.getCurrent();
        if (session != null) {
          remember(session, to.get());
        }
        return RotationOutcome.MOVED;
      }
      AssuranceStoreRefusal refusal = moved.fold(ignored -> null, r -> r);
      if (refusal instanceof AssuranceStoreRefusal.TargetOccupied) {
        // never merged; neither the carried nor the planted assurance is trusted
        store.remove(from.get());
        store.remove(to.get());
        return RotationOutcome.DISCARDED_TARGET_OCCUPIED;
      }
      // any other refusal: the assurance must not linger under the retired id
      HasLogger.staticLogger().warn("The assurance store refused to move the assurance after the "
          + "session id rotation ({}); it is removed", refusalKindOf(refusal));
      store.remove(from.get());
      return RotationOutcome.FAILED;
    } catch (RuntimeException storeFailure) {
      HasLogger.staticLogger().warn("Moving the assurance after the session id rotation failed: {}",
          storeFailure.getClass().getName());
      try {
        store.remove(from.get());
      } catch (RuntimeException removeFailure) {
        HasLogger.staticLogger().warn("Removing the assurance of the retired session id failed: {}",
            removeFailure.getClass().getName());
      }
      return RotationOutcome.FAILED;
    }
  }

  private static String refusalKindOf(AssuranceStoreRefusal refusal) {
    return refusal == null ? "no refusal" : refusal.getClass().getSimpleName();
  }

  private static boolean forget(VaadinSession session) {
    AuthenticationAssuranceStore store = STORE.get();
    if (store == null) {
      return false;
    }
    try {
      Optional<SessionId> key = rememberedKeyOf(session).or(() -> sessionIdOf(session));
      return key.isPresent() && store.remove(key.get());
    } catch (RuntimeException storeFailure) {
      HasLogger.staticLogger().warn("Removing the assurance of an ended session failed: {}",
          storeFailure.getClass().getName());
      return false;
    }
  }

  private static Optional<SessionId> keyOf(String httpSessionId) {
    return httpSessionId == null || httpSessionId.isBlank()
        ? Optional.empty()
        : Optional.of(SessionId.of(SessionRef.of(httpSessionId)));
  }

  private static String httpSessionIdOf(VaadinSession session) {
    try {
      WrappedSession wrapped = session.getSession();
      return wrapped == null ? null : wrapped.getId();
    } catch (RuntimeException invalidated) {
      return null;
    }
  }

  private static void remember(VaadinSession session, SessionId key) {
    session.lock();
    try {
      session.setAttribute(SESSION_ATTRIBUTE, key.value());
    } catch (RuntimeException attributeFailure) {
      HasLogger.staticLogger().warn("The assurance key could not be kept in the session: {}",
          attributeFailure.getClass().getName());
    } finally {
      session.unlock();
    }
  }

  /** Sets or clears the logout mark; a session that refuses the attribute is logged. */
  private static void setLoggedOut(VaadinSession session, Boolean value) {
    session.lock();
    try {
      session.setAttribute(LOGGED_OUT_ATTRIBUTE, value);
    } catch (RuntimeException attributeFailure) {
      HasLogger.staticLogger().warn("The logout mark could not be kept in the session: {}",
          attributeFailure.getClass().getName());
    } finally {
      session.unlock();
    }
  }

  /** Reads and clears the logout mark of the current session. */
  private static boolean takeLoggedOutMark() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return false;
    }
    Object value;
    session.lock();
    try {
      value = session.getAttribute(LOGGED_OUT_ATTRIBUTE);
      if (value != null) {
        session.setAttribute(LOGGED_OUT_ATTRIBUTE, null);
      }
    } catch (RuntimeException attributeFailure) {
      HasLogger.staticLogger().warn("The logout mark could not be read from the session: {}",
          attributeFailure.getClass().getName());
      return false;
    } finally {
      session.unlock();
    }
    return Boolean.TRUE.equals(value);
  }

  private static Optional<SessionId> rememberedKeyOf(VaadinSession session) {
    Object value;
    session.lock();
    try {
      value = session.getAttribute(SESSION_ATTRIBUTE);
    } finally {
      session.unlock();
    }
    return value instanceof String key && !key.isBlank()
        ? Optional.of(SessionId.of(key))
        : Optional.empty();
  }
}
