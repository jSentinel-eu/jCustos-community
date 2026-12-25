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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Lets an operator see and lift the lockouts of a {@link LoginAttemptPolicy} (SB07, CWE-645).
 *
 * <p>Both shipped policies count every failure on the user name alone as well, from whatever
 * address it comes (JS-SEC-166). That is deliberate - distributed credential stuffing locks the
 * account - and it means that whoever knows a user name can lock that account, and keep it
 * locked with a handful of requests per lockout. A successful login never lifts a lockout in
 * force (JS-SEC-123), so until 00.84.30 the rightful user, an administrator included, could only
 * wait or have the JVM restarted. This interface is the remedy during operation:
 * {@link #lockoutOf} and {@link #lockouts} show the lockouts, {@link #unlock} and
 * {@link #unlockAddress} lift them.
 *
 * <p>The interface is separate from {@link LoginAttemptPolicy}, so the SPI stays unchanged.
 * {@link InMemoryLoginAttemptPolicy} and {@link StoreBackedLoginAttemptPolicy} implement it;
 * {@link #of(LoginAttemptPolicy)} finds it on the policy an application resolved.
 *
 * <p><strong>Canonical user names.</strong> Every method passes the user name through the
 * policy's {@link eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer} first, as a login does, so
 * {@code unlock(tenant, "Admin", ...)} lifts the lockout that failures of {@code "admin"} caused.
 *
 * <p><strong>Attempts in flight.</strong> An unlock resets failures, lockout and lockout level,
 * but keeps the reservations of attempts that are being checked at that moment (JS-SEC-122,
 * JS-SEC-123): the reports that follow them count as they would have without the unlock, and
 * parallel attempts still cannot exceed the threshold.
 *
 * <p><strong>Audit.</strong> Every successful unlock publishes one {@link RoleRevoked} event -
 * {@code subjectId} the canonical user name (or the address bucket),
 * {@code role} {@link #AUDIT_ROLE_ACCOUNT_LOCKOUT} (or {@link #AUDIT_ROLE_ADDRESS_LOCKOUT}),
 * {@code revokedBy} the acting subject - and one INFO line {@code bruteforce/lockout-lifted} with
 * tenant, actor and the number of counters reset. The audit hierarchy is sealed and stable; the
 * reuse of {@code RoleRevoked} is decision {@code b780bf50} of 00.84.30. An audit sink that fails
 * does not undo the unlock; the failure is counted and logged as
 * {@code bruteforce/audit-sink-failed}.
 *
 * <p><strong>Sign-in paths (since 00.86.00, WebAuthn-6).</strong> A single policy counts one
 * {@link SignInPath}: {@link SignInPath#PASSWORD}, unless {@link SignInPathPolicies} bound it to
 * another path. {@link SignInPathPolicies#administration()} combines the policies of every path
 * into one administration whose {@link LockoutInfo#path()} names the path of each lockout; the
 * methods that take a {@link SignInPath} address one path, the others every path the
 * administration counts. The defaults below keep a single-path implementation - including one
 * written by an application before 00.86.00 - working unchanged: it reports
 * {@link #signInPaths()} {@code {PASSWORD}}, and a path it does not count has no lockouts and
 * refuses an unlock with {@link UnlockError.InvalidTarget}. The shipped policies
 * ({@link InMemoryLoginAttemptPolicy}, {@link StoreBackedLoginAttemptPolicy}) audit an unlock on
 * another path than {@link SignInPath#PASSWORD} with the role of
 * {@link SignInPath#accountLockoutAuditRole()} or {@link SignInPath#addressLockoutAuditRole()},
 * for example {@code jcustos:login-lockout:totp}. A policy written by an application knows
 * nothing of the path {@link SignInPathPolicies} placed it on: the combined administration names
 * the path in the {@link LockoutInfo} and {@link UnlockOutcome} it hands out, but the audit event
 * is the policy's own - with the password role, unless the policy writes the role of its path
 * itself.
 *
 * <p><strong>Authorisation.</strong> The interface does not check who calls it. An adapter that
 * offers it - a view, a REST route - guards it with {@link #PERMISSION} and passes the subject
 * id of the caller as {@code actor}. {@link #PERMISSION} names no tenant: in a multi-tenant
 * application where an administrator of one tenant holds it, the adapter must in addition keep
 * the caller to the caller's own tenant (SC013, CWE-639) - list with
 * {@link #lockouts(TenantId, int)}, and lift only a lockout of that tenant. The shipped adapters
 * {@code RestLockoutAdministrationHandler} and {@code LockoutManagementView} do so unless they
 * are built explicitly for every tenant.
 *
 * <p><strong>Tenants (since 00.87.00, SC013).</strong> {@link #lockouts(TenantId, int)} lists the
 * lockouts of one tenant; the limit counts that tenant's lockouts alone. {@link #separatesTenants()}
 * tells an adapter whether every {@link LockoutInfo} names the tenant whose counter is locked -
 * the shipped policies do since SC008. An address counter belongs to the tenant it is reported
 * under: the {@link InMemoryLoginAttemptPolicy} shares it among all tenants and reports it under
 * {@link TenantId#DEFAULT}, a {@link StoreBackedLoginAttemptPolicy} under the tenant of its
 * constructor.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public interface LoginAttemptAdministration {

  /**
   * The permission an adapter requires before it offers the lockout list or an unlock:
   * {@value}.
   */
  String PERMISSION = "admin:lockouts";

  /** {@link RoleRevoked#role()} of the audit event of {@link #unlock}: {@value}. */
  String AUDIT_ROLE_ACCOUNT_LOCKOUT = "jcustos:login-lockout";

  /** {@link RoleRevoked#role()} of the audit event of {@link #unlockAddress}: {@value}. */
  String AUDIT_ROLE_ADDRESS_LOCKOUT = "jcustos:address-lockout";

  /**
   * The lockout of the account key - the counter across all addresses that refuses the user
   * everywhere.
   *
   * @param tenant   tenant of the account; {@code null} means {@link TenantId#DEFAULT}
   * @param userName user name as a client would type it; it is canonicalised
   * @return the lockout in force, or empty when the account is not locked, the name is blank
   *         or the policy counts for another tenant
   */
  Optional<LockoutInfo> lockoutOf(TenantId tenant, String userName);

  /**
   * The lockouts in force - account keys, (account, address) keys and address keys - ordered by
   * the end of the lockout, soonest first where the policy can tell.
   *
   * @param limit the most entries to return; at least 1
   * @return at most {@code limit} lockouts; never {@code null}
   * @throws IllegalArgumentException when {@code limit} is below 1
   */
  List<LockoutInfo> lockouts(int limit);

  /**
   * The lockouts in force in one tenant, as {@link #lockouts(int)} lists them for every tenant
   * (SC013, CWE-639): only entries whose {@link LockoutInfo#tenant()} is {@code tenant}.
   *
   * <p>The default filters {@link #lockouts(int)}, so lockouts of other tenants may take up part
   * of the limit. The shipped policies and the combined administration of
   * {@link SignInPathPolicies} override it and apply the limit to the tenant's lockouts alone.
   *
   * @param tenant the tenant; {@code null} means {@link TenantId#DEFAULT}
   * @param limit  the most entries to return; at least 1
   * @return at most {@code limit} lockouts of {@code tenant}; never {@code null}
   * @throws IllegalArgumentException when {@code limit} is below 1
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default List<LockoutInfo> lockouts(TenantId tenant, int limit) {
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    TenantId wanted = LockoutAdministrationSupport.tenantOrDefault(tenant);
    return lockouts(limit).stream().filter(info -> info.tenant().equals(wanted)).toList();
  }

  /**
   * The lockouts in force in one tenant on one sign-in path; the limit applies to that tenant
   * and path alone.
   *
   * <p>The default answers {@link #lockouts(TenantId, int)}, tagged with {@code path}, for a
   * path of {@link #signInPaths()} and an empty list for any other path.
   *
   * @param path   the sign-in path; non-null
   * @param tenant the tenant; {@code null} means {@link TenantId#DEFAULT}
   * @param limit  the most entries to return; at least 1
   * @return at most {@code limit} lockouts of {@code tenant} on {@code path}; never {@code null}
   * @throws IllegalArgumentException when {@code limit} is below 1
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default List<LockoutInfo> lockouts(SignInPath path, TenantId tenant, int limit) {
    Objects.requireNonNull(path, "path");
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    return signInPaths().contains(path)
        ? lockouts(tenant, limit).stream().map(info -> info.withPath(path)).toList()
        : List.of();
  }

  /**
   * Whether every {@link LockoutInfo} this administration hands out names the tenant whose
   * counter is locked, and every unlock acts on the counters of the tenant it is given alone
   * (SC013). An adapter limited to the caller's tenant shows an administration that answers
   * {@code false} only to an administrator of {@link TenantId#DEFAULT}.
   *
   * <p>The default is {@code false}: an administration written by an application before 00.87.00
   * may keep one counter for all tenants. The shipped policies answer {@code true} (SC008), the
   * combined administration of {@link SignInPathPolicies} when every path's administration does.
   *
   * @return {@code true} when the counters and their reports are kept per tenant
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean separatesTenants() {
    return false;
  }

  /**
   * Lifts the lockout of an account: the account key and every (account, address) key of that
   * user name lose their failures, their lockout and their lockout level. The next threshold
   * breach locks the account for the initial lockout again, not for a doubled one. The address
   * counters are not touched; see {@link #unlockAddress}.
   *
   * @param tenant   tenant of the account; {@code null} means {@link TenantId#DEFAULT}
   * @param userName user name as a client would type it; it is canonicalised
   * @param actor    subject id of whoever lifts the lockout; goes into the audit event
   * @return what was reset - also when nothing was locked -, or why nothing was reset
   */
  Result<UnlockOutcome, UnlockError> unlock(TenantId tenant, String userName, String actor);

  /**
   * Lifts the lockout of a client address (JS-SEC-062): the address counter of the address's
   * bucket - the exact IPv4 address or the IPv6 prefix - loses its failures, lockout and level.
   * Without an address limit the policy keeps no address counter and resets nothing.
   *
   * @param tenant  tenant of the counter; {@code null} means {@link TenantId#DEFAULT}
   * @param address client address, or an address of the bucket to lift
   * @param actor   subject id of whoever lifts the lockout; goes into the audit event
   * @return what was reset, or why nothing was reset
   */
  Result<UnlockOutcome, UnlockError> unlockAddress(TenantId tenant, String address, String actor);

  /**
   * The sign-in paths whose counters this administration shows and lifts.
   *
   * <p>The default is {@link SignInPath#PASSWORD} alone - the one path a policy counted before
   * 00.86.00. The shipped policies report the path {@link SignInPathPolicies} bound them to, the
   * combined administration of {@link SignInPathPolicies} every path it holds an administration
   * for.
   *
   * @return the paths, never empty; never {@code null}
   * @since 00.86.00
   */
  default Set<SignInPath> signInPaths() {
    return Set.of(SignInPath.PASSWORD);
  }

  /**
   * The account lockouts of a user name on every path this administration counts - one entry per
   * locked path, in the order of {@link SignInPath}.
   *
   * <p>The default is {@link #lockoutOf(TenantId, String)} as a list, which is right for an
   * administration of one path.
   *
   * @param tenant   tenant of the account; {@code null} means {@link TenantId#DEFAULT}
   * @param userName user name as a client would type it; it is canonicalised
   * @return the lockouts in force; empty when the account is not locked on any path
   * @since 00.86.00
   */
  default List<LockoutInfo> lockoutsOf(TenantId tenant, String userName) {
    return lockoutOf(tenant, userName).stream().toList();
  }

  /**
   * The lockout of the account key on one sign-in path.
   *
   * <p>The default answers {@link #lockoutOf(TenantId, String)} for a path of
   * {@link #signInPaths()} and empty for any other path.
   *
   * @param path     the sign-in path; non-null
   * @param tenant   tenant of the account; {@code null} means {@link TenantId#DEFAULT}
   * @param userName user name as a client would type it; it is canonicalised
   * @return the lockout in force on {@code path}, or empty
   * @since 00.86.00
   */
  default Optional<LockoutInfo> lockoutOf(SignInPath path, TenantId tenant, String userName) {
    Objects.requireNonNull(path, "path");
    return signInPaths().contains(path)
        ? lockoutOf(tenant, userName).map(info -> info.withPath(path))
        : Optional.empty();
  }

  /**
   * The lockouts in force on one sign-in path, as {@link #lockouts(int)} lists them for every
   * path. The limit applies to that path alone: lockouts of other paths never crowd out the
   * lockouts of {@code path}.
   *
   * <p>The default answers {@link #lockouts(int)}, tagged with {@code path}, for a path of
   * {@link #signInPaths()} and an empty list for any other path - right for an administration of
   * one path.
   *
   * @param path  the sign-in path; non-null
   * @param limit the most entries to return; at least 1
   * @return at most {@code limit} lockouts of {@code path}; never {@code null}
   * @throws IllegalArgumentException when {@code limit} is below 1
   * @since 00.86.00
   */
  default List<LockoutInfo> lockouts(SignInPath path, int limit) {
    Objects.requireNonNull(path, "path");
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    return signInPaths().contains(path)
        ? lockouts(limit).stream().map(info -> info.withPath(path)).toList()
        : List.of();
  }

  /**
   * Lifts the lockout of an account on one sign-in path, as {@link #unlock(TenantId, String,
   * String)} does on its path; the counters of the other paths stay as they are.
   *
   * <p>The default delegates to {@link #unlock(TenantId, String, String)} for a path of
   * {@link #signInPaths()} and refuses any other path with {@link UnlockError.InvalidTarget}.
   *
   * @param path     the sign-in path; non-null
   * @param tenant   tenant of the account; {@code null} means {@link TenantId#DEFAULT}
   * @param userName user name as a client would type it; it is canonicalised
   * @param actor    subject id of whoever lifts the lockout; goes into the audit event
   * @return what was reset, or why nothing was reset
   * @since 00.86.00
   */
  default Result<UnlockOutcome, UnlockError> unlock(SignInPath path, TenantId tenant,
                                                   String userName, String actor) {
    Objects.requireNonNull(path, "path");
    return signInPaths().contains(path)
        ? unlock(tenant, userName, actor)
        : Result.failure(LockoutAdministrationSupport.pathNotCounted(path));
  }

  /**
   * Lifts the lockout of a client address on one sign-in path, as
   * {@link #unlockAddress(TenantId, String, String)} does on its path.
   *
   * <p>The default delegates to {@link #unlockAddress(TenantId, String, String)} for a path of
   * {@link #signInPaths()} and refuses any other path with {@link UnlockError.InvalidTarget}.
   *
   * @param path    the sign-in path; non-null
   * @param tenant  tenant of the counter; {@code null} means {@link TenantId#DEFAULT}
   * @param address client address, or an address of the bucket to lift
   * @param actor   subject id of whoever lifts the lockout; goes into the audit event
   * @return what was reset, or why nothing was reset
   * @since 00.86.00
   */
  default Result<UnlockOutcome, UnlockError> unlockAddress(SignInPath path, TenantId tenant,
                                                          String address, String actor) {
    Objects.requireNonNull(path, "path");
    return signInPaths().contains(path)
        ? unlockAddress(tenant, address, actor)
        : Result.failure(LockoutAdministrationSupport.pathNotCounted(path));
  }

  /**
   * The administration of {@code policy}, when it offers one.
   *
   * @param policy the resolved policy, for example {@code JCustosContext.loginAttemptPolicy()};
   *               {@code null} yields empty
   * @return the administration, or empty for a policy that does not implement this interface,
   *         such as {@link NoopLoginAttemptPolicy}
   */
  static Optional<LoginAttemptAdministration> of(LoginAttemptPolicy policy) {
    return policy instanceof LoginAttemptAdministration administration
        ? Optional.of(administration)
        : Optional.empty();
  }
}
