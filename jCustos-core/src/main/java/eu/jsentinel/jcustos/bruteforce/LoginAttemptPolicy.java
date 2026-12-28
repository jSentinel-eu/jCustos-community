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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Policy that throttles repeated failed login attempts.
 * <p>
 * The expected call sequence inside an authentication flow is:
 * <ol>
 *   <li>{@link #beforeAttempt(LoginAttemptContext)} — before the
 *       password check. If the decision is not
 *       {@link LoginAttemptDecision#allowed() allowed}, skip the
 *       check and return the user a generic "try again later" error.</li>
 *   <li>Exactly one report for every allowed attempt:
 *       <ul>
 *         <li>{@link #confirmSuccess(LoginAttemptContext)} (or the older
 *             {@link #recordSuccess(LoginAttemptContext)}) — the check
 *             succeeded;</li>
 *         <li>{@link #recordFailure(LoginAttemptContext)} — the check
 *             rejected the credentials;</li>
 *         <li>{@link #abandonAttempt(LoginAttemptContext)} — the check
 *             could not be carried out (load shedding, an outage, an
 *             exception) and says nothing about the credentials.</li>
 *       </ul></li>
 * </ol>
 *
 * <p><strong>An allowed attempt is a reservation</strong> (JS-SEC-123,
 * CWE-367). The shipped policies count the attempt as "in flight" when
 * they allow it and release it with the report, so that requests arriving
 * in parallel see each other: with a threshold of five, the sixth
 * concurrent request is denied although none of the first five has failed
 * yet. A reservation that is never reported lapses after a short time, so
 * a caller that forgets the report degrades the throttle for a moment
 * instead of locking the key for good.
 *
 * <p>Implementations decide which key to track by — typically a
 * combination of {@code username} and {@code clientAddress}. The default
 * {@link InMemoryLoginAttemptPolicy} tracks the combined key plus the
 * user name alone so an attacker cannot cycle clients to escape the
 * counter; with {@link LoginAttemptLimits#perAddress()} it also counts
 * the failures of a client address across all accounts (JS-SEC-062).
 * Between {@link #beforeAttempt} and the check, the
 * {@link #credentialCheckGate() gate} bounds how many checks run at once
 * (JS-SEC-063).
 *
 * <p><strong>Tenant (SC008, CWE-307, CWE-639, since 00.87.00).</strong> An
 * implementation must take {@link LoginAttemptContext#tenant()} into its
 * account and (account, address) keys: two accounts of the same name in two
 * tenants must neither clear nor lock each other's counters. A counter of the
 * address alone may stay shared by all tenants. With {@link
 * eu.jsentinel.jcustos.authorization.api.tenant.TenantId#DEFAULT} - every
 * context built without a tenant - the behaviour is the one before 00.87.00.
 */
public interface LoginAttemptPolicy {

  /**
   * Decides whether the attempt described by {@code context} may proceed.
   * The failure counter is not touched here — that happens in
   * {@link #recordFailure(LoginAttemptContext)} after the actual check —
   * but an implementation may reserve the attempt, see the type
   * description.
   *
   * <p><strong>Audit of refusals</strong> (SL018, CWE-778, since 00.87.00). The shipped
   * policies audit the attempts they refuse here themselves: a refusal because of a lockout or
   * because the attempts in flight have used up the threshold as
   * {@link eu.jsentinel.jcustos.audit.RateLimitExceeded} with the scope {@link #AUDIT_SCOPE_LOCKOUT},
   * a refusal because the throttle's table is full with the scope
   * {@link #AUDIT_SCOPE_CAPACITY} - at most one event per locked key (or per policy for the
   * capacity) and second, carrying the number of refusals it stands for in
   * {@code eventsInWindow}. Since 00.87.00 (SL012) the in-memory throttles also refuse an attempt
   * that would create a new counter key once its client address has used up its budget of new
   * keys for the window, audited with the scope {@link #AUDIT_SCOPE_NEW_KEY_BUDGET}. A caller - {@code LoginView}, {@code StandaloneLoginFlow}, the REST
   * adapters - publishes no event of its own for such a refusal. Until 00.87.00 a refusal left no
   * audit event, so an attack that went on during a lockout was invisible in the audit trail.
   *
   * @param context attempt context
   * @return decision; never {@code null}
   */
  LoginAttemptDecision beforeAttempt(LoginAttemptContext context);

  /**
   * The {@link eu.jsentinel.jcustos.audit.RateLimitExceeded#scope()} under which the shipped
   * policies audit the attempts {@link #beforeAttempt} refuses for a lockout or a used-up
   * threshold: {@value} (SL018). The event's {@code subjectId} is the canonical user name -
   * for an attempt without one, and for the address counter, the address bucket -, its
   * {@code limit} the failure threshold and its {@code window} the failure window of the
   * counter that refused, its {@code eventsInWindow} the refusals it stands for.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  String AUDIT_SCOPE_LOCKOUT = "login:lockout";

  /**
   * The {@link eu.jsentinel.jcustos.audit.RateLimitExceeded#scope()} under which
   * {@link InMemoryLoginAttemptPolicy} audits the attempts on new keys it refuses because its
   * tables are full of lockouts and attempts in flight: {@value} (SL018). The event names no
   * subject; its {@code limit} is the table bound, its {@code eventsInWindow} the refusals it
   * stands for. The WARN line {@code bruteforce/capacity-exhausted} stays.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  String AUDIT_SCOPE_CAPACITY = "login:capacity";

  /**
   * The {@link eu.jsentinel.jcustos.audit.RateLimitExceeded#scope()} under which
   * {@link InMemoryLoginAttemptPolicy} and {@link InMemoryLoginAttemptStore} audit failed
   * logins they could not count because their table was full: {@value} (SL018). The event
   * names no subject; its {@code eventsInWindow} is the number of such failures it stands for.
   * The WARN line {@code bruteforce/failure-not-recorded} stays.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  String AUDIT_SCOPE_FAILURE_NOT_RECORDED = "login:failure-not-recorded";

  /**
   * Audit scope under which {@link InMemoryLoginAttemptPolicy} and
   * {@link InMemoryLoginAttemptStore} audit the attempts they refuse because the client address
   * has used up its budget of new counter keys for the window: {@value} (SL012, CWE-307,
   * CWE-770). The event's {@code subjectId} is the address bucket, its {@code limit} the budget,
   * its {@code window} the failure window and its {@code eventsInWindow} the refusals it stands
   * for.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  String AUDIT_SCOPE_NEW_KEY_BUDGET = "login:new-key-budget";

  /**
   * Audit scope under which {@link InMemoryLoginAttemptPolicy} and
   * {@link InMemoryLoginAttemptStore} audit counters their bound evicted while they still held
   * failures or a lockout level: {@value} (SL012). The event names no subject; its
   * {@code limit} is the table bound, its {@code eventsInWindow} the number of such evictions it
   * stands for. The WARN line {@code bruteforce/counter-evicted} is logged at most once a minute
   * alongside.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  String AUDIT_SCOPE_COUNTER_EVICTED = "login:counter-evicted";

  /**
   * Reports whether {@code context} is locked out right now, without
   * starting an attempt.
   * <p>
   * For a user interface that wants to show "locked for another 12
   * minutes" outside a login. Since 00.84.00 {@link #beforeAttempt} reserves
   * the attempt it allows, so calling it merely to look leaves a
   * reservation behind until that lapses. The default asks
   * {@code beforeAttempt} and gives an allowed attempt straight back; the
   * shipped policies answer from their state without reserving anything.
   *
   * @param context attempt context
   * @return the lockout in force, or {@link LoginAttemptDecision#allowed()};
   *         never {@code null}
   * @since 00.84.00
   */
  default LoginAttemptDecision peek(LoginAttemptContext context) {
    LoginAttemptDecision decision = beforeAttempt(context);
    if (decision instanceof LoginAttemptDecision.Allowed) {
      abandonAttempt(context);
    }
    return decision;
  }

  /**
   * Records a successful attempt. Implementations typically reset the
   * per-key failure counter. A lockout that is in force is
   * <strong>not</strong> lifted (JS-SEC-123): callers that must know
   * whether the login may complete use
   * {@link #confirmSuccess(LoginAttemptContext)} instead.
   *
   * @param context attempt context
   */
  void recordSuccess(LoginAttemptContext context);

  /**
   * The reason {@link #recordFailure(LoginAttemptContext)} records in the
   * {@code LoginFailed} event.
   *
   * @since 00.84.00
   */
  String REASON_CREDENTIALS_REJECTED = "Credentials rejected";

  /**
   * Records a failed attempt. Implementations typically increment a
   * per-key counter and may escalate the throttling decision.
   * <p>
   * <strong>The audit point of a rejected login.</strong> The shipped
   * policies - {@link InMemoryLoginAttemptPolicy},
   * {@link StoreBackedLoginAttemptPolicy} and {@link NoopLoginAttemptPolicy} -
   * publish exactly one {@code LoginFailed} event per call, with the user
   * name and client address of {@code context}. Code that reports a rejected
   * login here therefore publishes no {@code LoginFailed} of its own; until
   * 00.84.00 {@code StandaloneLoginFlow} did, and a rejected standalone login
   * was audited twice. A policy written by an application publishes the event
   * as well, or rejected logins behind it go unaudited.
   *
   * @param context attempt context
   */
  void recordFailure(LoginAttemptContext context);

  /**
   * Records a failed attempt with the reason the {@code LoginFailed} event
   * carries, for a caller that knows more than "the credentials were
   * rejected" - for example that the credentials were accepted but no
   * subject could be loaded. The default ignores the reason and delegates to
   * {@link #recordFailure(LoginAttemptContext)}; the shipped policies record
   * it.
   *
   * @param context attempt context
   * @param reason  reason for the audit event; {@code null} or blank means
   *                {@link #REASON_CREDENTIALS_REJECTED}
   * @since 00.84.00
   */
  default void recordFailure(LoginAttemptContext context, String reason) {
    recordFailure(context);
  }

  /**
   * Records a successful attempt and says whether the login may complete.
   * <p>
   * JS-SEC-123 (CWE-367, CWE-307): the key can have been locked while this
   * attempt was being checked — by failures reported in the meantime, or
   * because the report arrives after its reservation lapsed. A correct
   * password must not buy its way past that lockout, and it must not
   * remove it either. In that case the policy keeps the lockout and
   * returns {@link LoginAttemptDecision.LockedOut}; the caller treats the
   * attempt as denied and does <strong>not</strong> establish a session.
   * <p>
   * The default delegates to {@link #recordSuccess(LoginAttemptContext)}
   * and allows, which is the behaviour of every policy written before this
   * method existed.
   *
   * @param context attempt context
   * @return {@link LoginAttemptDecision#allowed()} when the login may
   *         complete, {@link LoginAttemptDecision.LockedOut} when it must
   *         be denied; never {@code null}
   * @since 00.84.00
   */
  default LoginAttemptDecision confirmSuccess(LoginAttemptContext context) {
    recordSuccess(context);
    return LoginAttemptDecision.allowed();
  }

  /**
   * Gives back an allowed attempt whose check produced neither a success
   * nor a failure.
   * <p>
   * JS-SEC-126 (CWE-703): "could not verify" is not "wrong". When the
   * credential check was shed under load or failed with an exception, the
   * caller reports that here: the reservation is released and the failure
   * counter stays where it was. The default does nothing, which is correct
   * for a policy that reserves nothing.
   *
   * @param context attempt context
   * @since 00.84.00
   */
  default void abandonAttempt(LoginAttemptContext context) {
    // nothing reserved, nothing to release
  }

  /**
   * The gate that bounds how many credential checks behind this policy run at the same time
   * (JS-SEC-063, CWE-770).
   * <p>
   * A login enters it after {@link #beforeAttempt} allowed the attempt and leaves it when the
   * credential check has returned. When the gate defers the attempt, the caller does not run
   * the check, reports {@link #abandonAttempt} and answers "try again" with the deferral's
   * retry-after - see {@link CredentialCheckGate}. The library {@code LoginView} and
   * {@code StandaloneLoginFlow} do this for the registered policy.
   * <p>
   * The default is {@link CredentialCheckGate#unbounded()}. The shipped policies return the
   * gate of their {@link LoginAttemptLimits}, which is unbounded as well unless
   * {@link LoginAttemptLimits#maxConcurrentCredentialChecks()} is set. A policy must return the
   * same instance on every call: the permits live in it.
   *
   * @return the gate; never {@code null}
   * @since 00.84.00
   */
  default CredentialCheckGate credentialCheckGate() {
    return CredentialCheckGate.unbounded();
  }
}
