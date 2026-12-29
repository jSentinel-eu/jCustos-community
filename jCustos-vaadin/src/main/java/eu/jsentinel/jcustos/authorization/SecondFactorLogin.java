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
package eu.jsentinel.jcustos.authorization;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;

import java.io.Serial;
import java.io.Serializable;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Keeps a login between its password and its second factor in the {@link VaadinSession}
 * (00.86.00, S4a; Architecture-WebAuthn 5.2, 6.10, 7.1).
 *
 * <p><strong>Begin.</strong> {@link LoginView} calls {@link #begin(String, Set, Duration)} when
 * {@link LoginView#afterCredentialsVerified()} answers
 * {@link LoginContinuation.SecondFactorRequired}: the subject the credential check bound - and a
 * token credential it bound - are moved out of the subject store into the pending state, and
 * the session is anonymous again. No session id is rotated, no {@code SessionPolicy} observes
 * a login, no security-version snapshot is taken and no proof is recorded. The security version
 * the account has at this moment <em>is</em> read and held with the pending login (SC020, since
 * 00.87.00), when a {@code JCustosVersionStore} and a {@code SubjectIdResolver} are registered;
 * a store that cannot be read refuses the login with {@value #VERSION_UNAVAILABLE}. A form that
 * does not extend {@code LoginView} calls the method the same way, with the subject still bound.
 *
 * <p><strong>Complete.</strong> The factor adapters (security key, TOTP, recovery code) verify
 * the factor against the account of the {@link PendingSecondFactor} they were handed and call
 * {@link #complete(PendingSecondFactor, AuthenticationProof, LoginSessionRotation.RotationHook)}
 * with that same state: the state is taken (it is single-use), it must be the login the factor
 * was verified for, the security version of the account must still be the one held since the
 * password step, the subject and the token credential are bound again,
 * and {@link LoginSessionRotation#afterLogin(LoginSessionRotation.RotationHook, JCustosVersion)}
 * runs the post-login sequence with the held version as the session's snapshot - the session id
 * rotation and everything after it happen only now. A
 * session id that cannot be rotated ends the session, as for a login without a second factor
 * (XR09-2, CWE-384). After the rotation the proofs {@link ProofMethod#PASSWORD} (dated when the
 * password was verified) and the second factor are recorded with
 * {@link VaadinAuthenticationAssurance}, which does nothing without a configured store.
 *
 * <p><strong>Changes while the second factor is pending (SC020, CWE-367, CWE-613).</strong> A
 * password change or reset, a lockout, a deactivation or a revoked role raises the security
 * version of the account. When that happens between the password step and the second factor,
 * {@code complete} binds nothing and answers {@value #CREDENTIAL_CHANGED}; the attempt is
 * audited as {@link SecondFactorFailedAfterPassword} with that code. Until 00.86.00 the snapshot
 * was read only at completion, so the new session started on the raised version and survived the
 * change it was meant to end. A version that cannot be read at completion, or a pending login
 * without a held version while drift detection is configured (one deserialised from before
 * 00.87.00), answers {@value #VERSION_UNAVAILABLE}, without binding either.
 *
 * <p><strong>One login per proof (CWE-287, CWE-367).</strong> A session holds at most one
 * pending login; a second {@code begin} - another tab of the same session signing in with
 * other credentials - replaces the first. Each pending login carries a random
 * {@link PendingSecondFactor#loginId()}, and {@code complete} and {@code recordFailure} take the
 * state the caller verified the factor for. When it is not the state the session holds now -
 * another login replaced it meanwhile - the call is refused with {@value #PENDING_MISMATCH},
 * the pending login of the session is dropped and nothing is bound: a factor proved for one
 * account never completes the login of another. A ceremony that spans requests (a WebAuthn
 * challenge and its assertion) therefore binds its challenge to the state it started with and
 * passes that state on. An adapter whose check has lasting or audited side effects - it uses the
 * factor up (a recovery code, a TOTP time step), advances a security key's sign count or audits
 * a successful key sign-in (SC098) - first asks {@link #stillPending(PendingSecondFactor)}, so
 * that an expired or replaced login does not consume, change or audit anything; a replaced one
 * is dropped there as well.
 *
 * <p><strong>Failed attempts.</strong>
 * {@link #recordFailure(PendingSecondFactor, ProofMethod, String)} counts a failed factor and
 * publishes {@link SecondFactorFailedAfterPassword} (Architecture 5.2, 6.9) - the adapters do not
 * publish that event themselves. The count of {@link #MAX_FAILURES} belongs to one pending
 * login and starts again with every correct password; it is no per-account bound. The bound
 * that holds across logins is the login-attempt policy of the factor's sign-in path
 * ({@code SignInPathPolicies}, Architecture 5.9, 6.6; TOTP concept A.5), which every factor
 * adapter consults before it verifies a factor and informs after each attempt.
 *
 * <p><strong>Lifetime.</strong> The state is valid
 * <ul>
 *   <li>until it expires - {@link #DEFAULT_TIMEOUT} (two minutes, the challenge lifetime of
 *       open point 6), at most {@link #MAX_TIMEOUT};</li>
 *   <li>only under the session id it was created with: it records the reference of that id
 *       ({@link SessionRef}, never the id itself), and a session whose id changed in between
 *       holds no pending login any more (CWE-384);</li>
 *   <li>for at most {@link #MAX_FAILURES} failed attempts
 *       ({@link #recordFailure(PendingSecondFactor, ProofMethod, String)}); the factor paths
 *       count their own failures across logins ({@code SignInPathPolicies});</li>
 *   <li>until a login completes by any route - {@code LoginSessionRotation.afterLogin(...)}
 *       removes it, the OAuth2 callback included - or the session's identity is torn down
 *       ({@code undoLogin}, logout, idle timeout, revocation);</li>
 *   <li>only in the session object it was created in: the subject and the token credential it
 *       holds are not serialised, so a pending login that the container persisted or
 *       replicated with the session is dropped on its next read and the user signs in again
 *       (SC184, since 00.87.00).</li>
 * </ul>
 * An invalid state found on a read is removed.
 *
 * <p>Failures are returned as stable codes ({@link Result}); the methods never throw for a
 * missing session or state. Logs name exception classes only (CWE-532).
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SecondFactorLogin {

  /** The {@link VaadinSession} attribute that holds the pending login. */
  public static final String SESSION_ATTRIBUTE = SecondFactorLogin.class.getName() + ".pending";

  /** How long a pending login waits for its second factor unless the view says otherwise. */
  public static final Duration DEFAULT_TIMEOUT = Duration.ofMinutes(2);

  /** The longest a pending login may wait. */
  public static final Duration MAX_TIMEOUT = Duration.ofMinutes(10);

  /** Failed second-factor attempts after which the pending login is dropped. */
  public static final int MAX_FAILURES = 5;

  /** Failure code: no {@link VaadinSession} is bound to the thread. */
  public static final String NO_SESSION = "second-factor/no-session";

  /** Failure code of {@link #begin}: no subject is bound, or its id cannot be established. */
  public static final String NO_SUBJECT = "second-factor/no-subject";

  /** Failure code of {@link #begin}: the subject could not be taken out of the subject store. */
  public static final String SUBJECT_NOT_CLEARED = "second-factor/subject-not-cleared";

  /**
   * Failure code of {@link #begin}: the token credential could not be taken out of the token
   * credential store.
   */
  public static final String CREDENTIAL_NOT_CLEARED = "second-factor/credential-not-cleared";

  /** Failure code: there is no valid pending login (none, expired, another session id). */
  public static final String NOT_PENDING = "second-factor/not-pending";

  /**
   * Failure code of {@link #complete} and {@link #recordFailure}: the session's pending login is
   * not the one the caller verified the factor for - another login replaced it meanwhile. The
   * pending login is dropped and nothing is bound.
   */
  public static final String PENDING_MISMATCH = "second-factor/pending-mismatch";

  /** Failure code of {@link #complete}: the proof's method is not offered; the login is dropped. */
  public static final String FACTOR_NOT_OFFERED = "second-factor/factor-not-offered";

  /** Failure code of {@link #complete}: the subject could not be bound again. */
  public static final String BINDING_FAILED = "second-factor/binding-failed";

  /** Failure code of {@link #complete}: the session id did not rotate; the session is ended. */
  public static final String ROTATION_FAILED = "second-factor/rotation-failed";

  /**
   * Failure code of {@link #complete}: the security-version snapshot could not be captured
   * while drift detection is configured; the session is ended (SL212, CWE-636).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SNAPSHOT_CAPTURE_FAILED = "second-factor/snapshot-capture-failed";

  /**
   * Failure code of {@link #begin} and {@link #complete}: the security version of the account
   * could not be read, or a pending login holds none although drift detection is configured
   * (SC020). Nothing is pending or bound then.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String VERSION_UNAVAILABLE = "second-factor/version-unavailable";

  /**
   * Failure code of {@link #complete}: the security version of the account changed after its
   * password was verified - a password change or reset, a lockout, a revoked role (SC020,
   * CWE-367). Nothing is bound; the user signs in again.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CREDENTIAL_CHANGED = "second-factor/credential-changed";

  /** Failure code of {@link #recordFailure}: {@link #MAX_FAILURES} reached; the login is dropped. */
  public static final String TOO_MANY_FAILURES = "second-factor/too-many-failures";

  /** Bytes of randomness in a {@link PendingSecondFactor#loginId()}. */
  private static final int LOGIN_ID_BYTES = 16;

  private static final SecureRandom RANDOM = new SecureRandom();

  private SecondFactorLogin() {
    throw new AssertionError("no instances");
  }

  /**
   * Moves the login of the subject bound right now into a pending state; see the class
   * comment.
   *
   * @param username the user name as entered; non-null, may be empty
   * @param factors  the methods that may complete the login; see
   *                 {@link LoginContinuation.SecondFactorRequired}
   * @param timeout  how long the state lives; positive, at most {@link #MAX_TIMEOUT}
   * @return the pending state; on failure {@value #NO_SESSION}, {@value #NO_SUBJECT},
   *         {@value #VERSION_UNAVAILABLE}, {@value #SUBJECT_NOT_CLEARED} or
   *         {@value #CREDENTIAL_NOT_CLEARED} - nothing is pending then, and the caller undoes
   *         the login
   */
  public static Result<PendingSecondFactor, String> begin(String username,
                                                          Set<ProofMethod> factors,
                                                          Duration timeout) {
    return begin(username, factors, timeout, false, Clock.systemUTC().instant());
  }

  /**
   * As {@link #begin(String, Set, Duration)}, and carries the user's wish to be remembered into
   * the pending login (ER44). The wish is kept next to the subject, outside the
   * {@link PendingSecondFactor} record; {@link SecondFactorView} reads it when the second factor
   * completes the login and only then calls {@link SecondFactorView#onRememberMe}. A login that
   * expires, is replaced or fails its second factor is never remembered.
   *
   * @param username   the user name as entered; non-null, may be empty
   * @param factors    the methods that may complete the login; see
   *                   {@link LoginContinuation.SecondFactorRequired}
   * @param timeout    how long the state lives; positive, at most {@link #MAX_TIMEOUT}
   * @param rememberMe {@code true} when the user asked to be remembered
   *                   ({@link LoginView#rememberMe()})
   * @return the pending state; failures as for {@link #begin(String, Set, Duration)}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Result<PendingSecondFactor, String> begin(String username,
                                                          Set<ProofMethod> factors,
                                                          Duration timeout,
                                                          boolean rememberMe) {
    return begin(username, factors, timeout, rememberMe, Clock.systemUTC().instant());
  }

  static Result<PendingSecondFactor, String> begin(String username, Set<ProofMethod> factors,
                                                   Duration timeout, Instant now) {
    return begin(username, factors, timeout, false, now);
  }

  static Result<PendingSecondFactor, String> begin(String username, Set<ProofMethod> factors,
                                                   Duration timeout, boolean rememberMe,
                                                   Instant now) {
    return begin(username, factors, timeout, rememberMe, null, now);
  }

  /**
   * SC020: as {@link #begin(String, Set, Duration, boolean)}, with the security version
   * {@link LoginView} read right after the credential check.
   *
   * @param verified the reading of the credential check; {@code null} reads it now
   */
  static Result<PendingSecondFactor, String> begin(String username, Set<ProofMethod> factors,
                                                   Duration timeout, boolean rememberMe,
                                                   Optional<LoginSessionRotation.VersionReading> verified) {
    Objects.requireNonNull(verified, "verified must not be null");
    return begin(username, factors, timeout, rememberMe, verified, Clock.systemUTC().instant());
  }

  private static Result<PendingSecondFactor, String> begin(
      String username, Set<ProofMethod> factors, Duration timeout, boolean rememberMe,
      Optional<LoginSessionRotation.VersionReading> verified, Instant now) {
    Objects.requireNonNull(username, "username must not be null");
    Set<ProofMethod> offered = LoginContinuation.secondFactorsOf(factors);
    Objects.requireNonNull(timeout, "timeout must not be null");
    Objects.requireNonNull(now, "now must not be null");
    if (timeout.isNegative() || timeout.isZero() || timeout.compareTo(MAX_TIMEOUT) > 0) {
      throw new IllegalArgumentException("timeout must be positive and at most " + MAX_TIMEOUT
          + ", was " + timeout);
    }
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Result.failure(NO_SESSION);
    }
    Optional<Object> subject = CurrentSubject.current();
    Optional<VaadinAuthenticationAssurance.BoundSubject> bound =
        VaadinAuthenticationAssurance.boundSubject();
    if (subject.isEmpty() || bound.isEmpty()) {
      return Result.failure(NO_SUBJECT);
    }
    // SC020 (CWE-367): the version the account has now, when its password was verified -
    // under the resolver's key, as the snapshot will use it
    Result<Optional<LoginSessionRotation.VersionReading>, String> reading = verified != null
        ? Result.success(verified)
        : LoginSessionRotation.readVersionOf(subject.get());
    if (reading.isFailure()) {
      // fail closed: nothing is pending yet, the subject is still bound and the caller undoes it
      return Result.failure(VERSION_UNAVAILABLE);
    }
    PendingSecondFactor state = new PendingSecondFactor(newLoginId(), bound.get().tenant(),
        bound.get().subject(), username, offered, now, now.plus(timeout), 0);
    Held held = new Held(state, subject.get(), currentTokenCredential().orElse(null),
        sessionRefOf(session), rememberMe,
        reading.fold(value -> value.orElse(null), failure -> null));
    // a pending login of another tab is replaced; its adapters are refused with
    // PENDING_MISMATCH because they hold the replaced state
    store(session, held);
    // the session is anonymous again until the second factor completes the login
    CurrentSubject.clear();
    boolean credentialCleared = clearTokenCredential();
    if (CurrentSubject.current().isPresent()) {
      clear(session);
      HasLogger.staticLogger().warn("The subject of a login that waits for its second factor "
          + "could not be removed from the subject store; the login is refused");
      return Result.failure(SUBJECT_NOT_CLEARED);
    }
    if (!credentialCleared) {
      // fail closed: the token credential would stay usable in the anonymous session
      clear(session);
      HasLogger.staticLogger().warn("The token credential of a login that waits for its second "
          + "factor could not be removed; the login is refused");
      return Result.failure(CREDENTIAL_NOT_CLEARED);
    }
    return Result.success(state);
  }

  /**
   * The pending login of the current session.
   *
   * @return the state, or empty - no session, nothing pending, expired, or created under
   *         another session id (then removed)
   */
  public static Optional<PendingSecondFactor> pending() {
    return pending(Clock.systemUTC().instant());
  }

  static Optional<PendingSecondFactor> pending(Instant now) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Optional.empty();
    }
    session.lock();
    try {
      return validHeld(session, now).map(Held::state);
    } finally {
      session.unlock();
    }
  }

  /**
   * Answers whether {@code expected} is still the live pending login of the current session -
   * present, not expired, under the session id it was created with, and not replaced by another
   * login. A factor adapter asks this before it checks a factor whose check has lasting or
   * audited side effects - a recovery code or a TOTP time step that is used up, a security key
   * whose sign count advances and whose sign-in is audited - so that a login which can no
   * longer complete consumes, changes and audits nothing (RF06 of 00.86.00; the security key
   * since 00.87.00, SC098). No failure is counted and nothing is audited. When another
   * login replaced {@code expected}, the session's pending login is dropped, exactly as
   * {@link #complete} and {@link #recordFailure} drop it (fail closed); an invalid state found
   * on the read is removed, as on every read.
   *
   * <p>The answer holds for the moment of the call; {@link #complete} checks again and stays
   * the binding check.</p>
   *
   * @param expected the pending login the adapter was handed; non-null
   * @return the session's current state of that login (with its failure count);
   *         {@value #NO_SESSION}, {@value #NOT_PENDING} when nothing valid is pending (none,
   *         expired, another session id), {@value #PENDING_MISMATCH} when another login
   *         replaced {@code expected} (dropped)
   * @since 00.86.00
   */
  public static Result<PendingSecondFactor, String> stillPending(PendingSecondFactor expected) {
    return stillPending(expected, Clock.systemUTC().instant());
  }

  static Result<PendingSecondFactor, String> stillPending(PendingSecondFactor expected,
                                                          Instant now) {
    Objects.requireNonNull(expected, "expected must not be null");
    Objects.requireNonNull(now, "now must not be null");
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Result.failure(NO_SESSION);
    }
    session.lock();
    try {
      Optional<Held> held = validHeld(session, now);
      if (held.isEmpty()) {
        return Result.failure(NOT_PENDING);
      }
      PendingSecondFactor current = held.get().state();
      if (!current.isSameLoginAs(expected)) {
        clear(session);
        HasLogger.staticLogger().warn("A second factor was about to be checked for a login that "
            + "is no longer pending in this session; the pending login is dropped");
        return Result.failure(PENDING_MISMATCH);
      }
      return Result.success(current);
    } finally {
      session.unlock();
    }
  }

  /**
   * Counts a failed second-factor attempt against the pending login {@code expected} and
   * publishes {@link SecondFactorFailedAfterPassword}; the {@value #MAX_FAILURES}th failure
   * drops the login. The count belongs to this pending login only - see the class comment for
   * the bound across logins.
   *
   * @param expected    the pending login the factor was tried for, as the caller was handed
   *                    it; non-null
   * @param factor      the factor that failed; non-null, one of
   *                    {@link LoginContinuation#SECOND_FACTORS}
   * @param failureCode the stable code of the refusal, such as
   *                    {@code webauthn/signature-invalid}; non-null
   * @return the state with the failure counted; {@value #NO_SESSION}, {@value #NOT_PENDING}
   *         when nothing valid is pending, {@value #PENDING_MISMATCH} when another login
   *         replaced {@code expected} (dropped), {@value #TOO_MANY_FAILURES} when the login was
   *         dropped
   * @throws IllegalArgumentException when {@code factor} is no second factor or
   *                                  {@code failureCode} is no stable code
   */
  public static Result<PendingSecondFactor, String> recordFailure(PendingSecondFactor expected,
                                                                  ProofMethod factor,
                                                                  String failureCode) {
    return recordFailure(expected, factor, failureCode, Clock.systemUTC().instant());
  }

  static Result<PendingSecondFactor, String> recordFailure(PendingSecondFactor expected,
                                                           ProofMethod factor,
                                                           String failureCode,
                                                           Instant now) {
    Objects.requireNonNull(expected, "expected must not be null");
    Objects.requireNonNull(now, "now must not be null");
    // validates factor and code before anything changes
    SecondFactorFailedAfterPassword event = new SecondFactorFailedAfterPassword(now,
        expected.subject().value(), factor, failureCode,
        VaadinClientAddress.current().orElse(null), null);
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Result.failure(NO_SESSION);
    }
    Result<PendingSecondFactor, String> outcome;
    String sessionRef;
    session.lock();
    try {
      Optional<Held> held = validHeld(session, now);
      if (held.isEmpty()) {
        return Result.failure(NOT_PENDING);
      }
      if (!held.get().state().isSameLoginAs(expected)) {
        clear(session);
        HasLogger.staticLogger().warn("A failed second factor was reported for a login that is "
            + "no longer pending in this session; the pending login is dropped");
        return Result.failure(PENDING_MISMATCH);
      }
      sessionRef = held.get().sessionRef();
      PendingSecondFactor counted = held.get().state().withFailure();
      if (counted.failures() >= MAX_FAILURES) {
        clear(session);
        outcome = Result.failure(TOO_MANY_FAILURES);
      } else {
        session.setAttribute(SESSION_ATTRIBUTE, held.get().withState(counted));
        outcome = Result.success(counted);
      }
    } finally {
      session.unlock();
    }
    publish(expected.tenant(), new SecondFactorFailedAfterPassword(event.timestamp(),
        event.subjectId(), event.factor(), event.failureCode(), event.clientAddress(),
        sessionRef));
    return outcome;
  }

  /**
   * Completes the pending login with a verified second factor; see the class comment. The
   * pending state is used up by every call that finds one, whatever the outcome.
   *
   * @param expected the pending login the factor was verified for, as the caller was handed it;
   *                 non-null. When the session holds another login now, nothing is bound
   * @param proof    the verified proof of the second factor; non-null, its method offered by
   *                 the pending login
   * @param hook     receives the old and the new session id after the rotation; may be
   *                 {@code null}
   * @return the completed state; on failure {@value #NO_SESSION}, {@value #NOT_PENDING},
   *         {@value #PENDING_MISMATCH}, {@value #FACTOR_NOT_OFFERED},
   *         {@value #CREDENTIAL_CHANGED}, {@value #VERSION_UNAVAILABLE}, {@value #BINDING_FAILED},
   *         {@value #ROTATION_FAILED} or {@value #SNAPSHOT_CAPTURE_FAILED} - no subject is bound
   *         then
   */
  public static Result<PendingSecondFactor, String> complete(
      PendingSecondFactor expected, AuthenticationProof proof,
      LoginSessionRotation.RotationHook hook) {
    return complete(expected, proof, hook, Clock.systemUTC().instant());
  }

  static Result<PendingSecondFactor, String> complete(PendingSecondFactor expected,
                                                      AuthenticationProof proof,
                                                      LoginSessionRotation.RotationHook hook,
                                                      Instant now) {
    Objects.requireNonNull(expected, "expected must not be null");
    Objects.requireNonNull(proof, "proof must not be null");
    Objects.requireNonNull(now, "now must not be null");
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Result.failure(NO_SESSION);
    }
    Optional<Held> taken;
    session.lock();
    try {
      // single use: whatever happens below, this state is gone
      taken = validHeld(session, now);
      clear(session);
    } finally {
      session.unlock();
    }
    if (taken.isEmpty()) {
      return Result.failure(NOT_PENDING);
    }
    Held held = taken.get();
    if (!held.state().isSameLoginAs(expected)) {
      // CWE-287 / CWE-367: the factor was verified for another login than the one pending now
      HasLogger.staticLogger().warn("A second factor was presented for a login that is no longer "
          + "pending in this session; the pending login is dropped");
      return Result.failure(PENDING_MISMATCH);
    }
    if (!held.state().offers(proof.method())) {
      HasLogger.staticLogger().warn("A second factor that the pending login does not offer was "
          + "presented ({}); the pending login is dropped", proof.method());
      return Result.failure(FACTOR_NOT_OFFERED);
    }
    // SC020 (CWE-367, CWE-613): a change of the account since its password was verified ends
    // this login before anything is bound
    String versionRefusal = versionRefusal(held);
    if (versionRefusal != null) {
      clearBoundIdentity();
      publish(held.state().tenant(), new SecondFactorFailedAfterPassword(now,
          held.state().subject().value(), proof.method(), versionRefusal,
          VaadinClientAddress.current().orElse(null), held.sessionRef()));
      return Result.failure(versionRefusal);
    }
    if (!bind(held)) {
      clearBoundIdentity();
      return Result.failure(BINDING_FAILED);
    }
    LoginSessionRotation.Outcome rotation = LoginSessionRotation.afterLogin(hook,
        held.passwordVersion() == null ? null : held.passwordVersion().version());
    if (rotation.snapshotCaptureFailed()) {
      // SL212 (CWE-636): afterLogin has ended the session
      HasLogger.staticLogger().warn("Login refused after the second factor: the security-version "
          + "snapshot could not be captured.");
      return Result.failure(SNAPSHOT_CAPTURE_FAILED);
    }
    if (rotation.previousSessionId() != null && !rotation.rotated()) {
      // XR09-2 (CWE-384): as for a login without a second factor - fail closed
      HasLogger.staticLogger().warn("Login refused after the second factor: the session id could "
          + "not be rotated.");
      VaadinSessionRevocation.endCurrentSession(LoginSessionRotation.REASON_ROTATION_FAILED);
      return Result.failure(ROTATION_FAILED);
    }
    recordProof(AuthenticationProof.password(held.state().passwordVerifiedAt()));
    recordProof(proof);
    return Result.success(held.state());
  }

  /**
   * Drops the pending login of the current session, for instance when the user cancels.
   *
   * @return {@code true} when a pending login was dropped
   */
  public static boolean abandon() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return false;
    }
    session.lock();
    try {
      boolean present = session.getAttribute(SESSION_ATTRIBUTE) instanceof Held;
      clear(session);
      return present;
    } finally {
      session.unlock();
    }
  }

  /**
   * Whether the user asked to be remembered when {@code expected} began (ER44). Read by
   * {@link SecondFactorView} right before it completes the login; the answer counts only when
   * {@link #complete} then succeeds for the same state.
   *
   * @param expected the pending login the caller is about to complete; non-null
   * @return {@code true} only when the session holds a valid pending login that is
   *         {@code expected} and carries the wish
   */
  static boolean rememberMeRequested(PendingSecondFactor expected) {
    return rememberMeRequested(expected, Clock.systemUTC().instant());
  }

  static boolean rememberMeRequested(PendingSecondFactor expected, Instant now) {
    Objects.requireNonNull(expected, "expected must not be null");
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return false;
    }
    session.lock();
    try {
      return validHeld(session, now)
          .filter(held -> held.state().isSameLoginAs(expected))
          .map(Held::rememberMe)
          .orElse(false);
    } finally {
      session.unlock();
    }
  }

  /**
   * Removes the pending login from {@code session}. Never throws.
   *
   * @param session the session; {@code null} is a no-op
   */
  public static void clear(VaadinSession session) {
    if (session == null) {
      return;
    }
    try {
      session.lock();
      try {
        session.setAttribute(SESSION_ATTRIBUTE, null);
      } finally {
        session.unlock();
      }
    } catch (RuntimeException closedOrInvalidated) {
      // nothing left to remove from
    }
  }

  /** Removes the pending login from {@link VaadinSession#getCurrent()}. Never throws. */
  public static void clear() {
    clear(VaadinSession.getCurrent());
  }

  // ── internals ──

  /**
   * SC020: compares the version held since the password step with the version the store holds
   * now, under the same key.
   *
   * @return {@code null} when the login may complete; {@value #CREDENTIAL_CHANGED} or
   *         {@value #VERSION_UNAVAILABLE} otherwise
   */
  private static String versionRefusal(Held held) {
    Result<Optional<LoginSessionRotation.VersionReading>, String> now =
        LoginSessionRotation.readVersionOf(held.subject());
    if (now.isFailure()) {
      return VERSION_UNAVAILABLE;
    }
    Optional<LoginSessionRotation.VersionReading> current = now.getOrThrow();
    LoginSessionRotation.VersionReading atPassword = held.passwordVersion();
    if (atPassword == null) {
      // drift detection configured, but the pending login holds no version - a state from
      // before 00.87.00, or one begun before the store was registered: fail closed
      return current.isPresent() ? VERSION_UNAVAILABLE : null;
    }
    if (current.isEmpty()) {
      // the version was read at the password step and cannot be compared now
      return VERSION_UNAVAILABLE;
    }
    if (!current.get().key().equals(atPassword.key())
        || !current.get().version().equals(atPassword.version())) {
      HasLogger.staticLogger().warn("The security version of an account changed while its login "
          + "waited for the second factor; the login is refused");
      return CREDENTIAL_CHANGED;
    }
    return null;
  }

  /** The held state when it is still valid; an invalid one is removed. Lock held by caller. */
  private static Optional<Held> validHeld(VaadinSession session, Instant now) {
    Object value;
    try {
      value = session.getAttribute(SESSION_ATTRIBUTE);
    } catch (RuntimeException closedOrInvalidated) {
      return Optional.empty();
    }
    if (!(value instanceof Held held)) {
      return Optional.empty();
    }
    if (held.state().isExpiredAt(now)
        || !Objects.equals(held.sessionRef(), sessionRefOf(session))
        || held.subject() == null) {
      // CWE-384 / CWE-613: an expired state, or one from before a change of the session id;
      // SC184: a state read back from a serialised session lost its transient subject
      clear(session);
      return Optional.empty();
    }
    return Optional.of(held);
  }

  private static void store(VaadinSession session, Held held) {
    session.lock();
    try {
      session.setAttribute(SESSION_ATTRIBUTE, held);
    } finally {
      session.unlock();
    }
  }

  /** Binds the subject and the token credential again; {@code false} when that failed. */
  private static boolean bind(Held held) {
    try {
      Optional<Class<?>> type = CurrentSubject.subjectType();
      Optional<SubjectStore> store = SubjectStores.findSubjectStore();
      if (type.isEmpty() || store.isEmpty() || !type.get().isInstance(held.subject())) {
        return false;
      }
      @SuppressWarnings("unchecked")
      Class<Object> subjectType = (Class<Object>) type.get();
      store.get().setCurrentSubject(held.subject(), subjectType);
      if (held.tokenCredential() != null) {
        JCustosServiceResolver.findTokenCredentialStore()
            .ifPresent(tokens -> tokens.bind(held.tokenCredential()));
      }
      return CurrentSubject.current().isPresent();
    } catch (RuntimeException bindingFailure) {
      HasLogger.staticLogger().warn("The subject of a login could not be bound after its second "
          + "factor: {}", bindingFailure.getClass().getName());
      return false;
    }
  }

  private static void clearBoundIdentity() {
    CurrentSubject.clear();
    clearTokenCredential();
  }

  private static Optional<TokenCredential> currentTokenCredential() {
    try {
      return JCustosServiceResolver.findTokenCredentialStore()
          .flatMap(TokenCredentialStore::current);
    } catch (RuntimeException unreadable) {
      HasLogger.staticLogger().warn("The token credential of a login that waits for its second "
          + "factor could not be read: {}", unreadable.getClass().getName());
      return Optional.empty();
    }
  }

  /** Clears the token credential; {@code false} when the store failed to. */
  private static boolean clearTokenCredential() {
    try {
      JCustosServiceResolver.findTokenCredentialStore().ifPresent(TokenCredentialStore::clear);
      return true;
    } catch (RuntimeException clearFailure) {
      HasLogger.staticLogger().warn("The token credential could not be cleared: {}",
          clearFailure.getClass().getName());
      return false;
    }
  }

  private static String newLoginId() {
    byte[] bytes = new byte[LOGIN_ID_BYTES];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /**
   * Publishes an audit event inside the audit tenant scope of the account's tenant (SC022); a
   * failing sink never changes the outcome.
   */
  private static void publish(TenantId tenant, SecondFactorFailedAfterPassword event) {
    try {
      AuditTenant.run(tenant, () -> JCustosServiceResolver.securityAuditService().publish(event));
    } catch (RuntimeException auditFailure) {
      HasLogger.staticLogger().warn("The failed second factor could not be audited: {}",
          auditFailure.getClass().getName());
    }
  }

  private static void recordProof(AuthenticationProof proof) {
    Result<?, String> recorded = VaadinAuthenticationAssurance.recordProof(proof);
    String failure = recorded.fold(ignored -> null, code -> code);
    if (failure != null && !VaadinAuthenticationAssurance.NO_STORE.equals(failure)) {
      // the session simply holds no proof of the method: step-up and role withholding read
      // that as "not proved" (fail closed), so the login stands
      HasLogger.staticLogger().warn("The {} proof of a login could not be recorded: {}",
          proof.method(), failure);
    }
  }

  /** The reference of the session's HTTP id; {@code null} when it has none. */
  private static String sessionRefOf(VaadinSession session) {
    try {
      WrappedSession wrapped = session.getSession();
      return wrapped == null ? null : SessionRef.ofNullable(wrapped.getId());
    } catch (RuntimeException invalidated) {
      return null;
    }
  }

  /**
   * What the session holds: the public state plus the subject object, the token credential
   * and the reference of the session id the state was created under. Serializable because
   * Vaadin requires it of session attributes, but the subject and the token credential are
   * {@code transient} (SC184, decision SC184-D1, option a): no authentication state and no
   * token enters the byte stream when the container persists or replicates the session. A
   * state read back from such a stream has no subject; {@link #validHeld(VaadinSession, Instant)}
   * treats it like an expired one and removes it, and the user signs in again (fail closed).
   * Until 00.86.00 both fields were serialised: a session with a token credential failed with
   * {@code NotSerializableException}, and without one a serialisable subject went into the
   * stream.
   */
  private static final class Held implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String loginId;
    private final String tenant;
    private final String subjectId;
    private final String username;
    private final EnumSet<ProofMethod> factors;
    private final Instant passwordVerifiedAt;
    private final Instant expiresAt;
    private final int failures;
    // SC184: never serialised; null after deserialisation, which validHeld() refuses
    private final transient Object subject;
    private final transient TokenCredential tokenCredential;
    private final String sessionRef;
    // ER44: absent in a state serialised before 00.87.00, which reads as false
    private final boolean rememberMe;
    // SC020: the key and the security version at the password step; absent (null) without
    // drift detection and in a state serialised before 00.87.00, which complete() refuses
    // while drift detection is configured. The serialVersionUID stays 1L: a pending login of a
    // persisted session is refused, the session itself still deserialises.
    private final String versionTenant;
    private final String versionSubject;
    private final Long passwordVersion;

    Held(PendingSecondFactor state, Object subject, TokenCredential tokenCredential,
         String sessionRef, boolean rememberMe, LoginSessionRotation.VersionReading version) {
      this.loginId = state.loginId();
      this.tenant = state.tenant().value();
      this.subjectId = state.subject().value();
      this.username = state.username();
      this.factors = EnumSet.copyOf(state.factors());
      this.passwordVerifiedAt = state.passwordVerifiedAt();
      this.expiresAt = state.expiresAt();
      this.failures = state.failures();
      this.subject = Objects.requireNonNull(subject, "subject must not be null");
      this.tokenCredential = tokenCredential;
      this.sessionRef = sessionRef;
      this.rememberMe = rememberMe;
      this.versionTenant = version == null ? null : version.key().tenant().value();
      this.versionSubject = version == null ? null : version.key().subjectId().value();
      this.passwordVersion = version == null ? null : version.version().value();
    }

    PendingSecondFactor state() {
      return new PendingSecondFactor(loginId, new TenantId(tenant), SubjectId.of(subjectId),
          username, factors, passwordVerifiedAt, expiresAt, failures);
    }

    Held withState(PendingSecondFactor state) {
      return new Held(state, subject, tokenCredential, sessionRef, rememberMe, passwordVersion());
    }

    /** SC020: the key and the version at the password step; {@code null} when none was held. */
    LoginSessionRotation.VersionReading passwordVersion() {
      if (passwordVersion == null || versionTenant == null || versionSubject == null) {
        return null;
      }
      return new LoginSessionRotation.VersionReading(
          new JCustosVersionKey(new TenantId(versionTenant), SubjectId.of(versionSubject)),
          new JCustosVersion(passwordVersion));
    }

    Object subject() {
      return subject;
    }

    TokenCredential tokenCredential() {
      return tokenCredential;
    }

    String sessionRef() {
      return sessionRef;
    }

    boolean rememberMe() {
      return rememberMe;
    }

    @Override
    public String toString() {
      return "SecondFactorLogin.Held[factors=" + factors + ", expiresAt=" + expiresAt + "]";
    }
  }
}
