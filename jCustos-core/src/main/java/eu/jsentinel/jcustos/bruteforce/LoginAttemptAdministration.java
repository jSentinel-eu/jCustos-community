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
import java.util.Optional;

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
 * <p><strong>Authorisation.</strong> The interface does not check who calls it. An adapter that
 * offers it - a view, a REST route - guards it with {@link #PERMISSION} and passes the subject
 * id of the caller as {@code actor}.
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
