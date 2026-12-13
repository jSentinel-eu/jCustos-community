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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.net.AddressBucket;

import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

/**
 * What both shipped policies share in their {@link LoginAttemptAdministration} (SB07): the
 * checks of the arguments, the audit event and the log line of an unlock.
 */
final class LockoutAdministrationSupport {

  private LockoutAdministrationSupport() {
  }

  /**
   * @return an error when {@code actor} or {@code target} is missing, otherwise empty
   */
  static Optional<UnlockError> invalidArguments(String target, String actor, String targetKind) {
    if (actor == null || actor.isBlank()) {
      return Optional.of(new UnlockError.MissingActor(
          "an unlock needs the subject id of whoever lifts the lockout"));
    }
    if (target == null || target.isBlank()) {
      return Optional.of(new UnlockError.InvalidTarget("the " + targetKind + " to unlock is blank"));
    }
    return Optional.empty();
  }

  /**
   * The error of an unlock on a sign-in path the administration does not count (00.86.00). It
   * is an {@link UnlockError.InvalidTarget}, so that the sealed {@link UnlockError} keeps its
   * variants and exhaustive {@code switch} statements of applications keep compiling.
   */
  static UnlockError pathNotCounted(SignInPath path) {
    return new UnlockError.InvalidTarget("the sign-in path " + path.code()
        + " is not counted by this administration");
  }

  /** @throws IllegalArgumentException when {@code limit} is below 1 */
  static void requirePositiveLimit(int limit) {
    if (limit < 1) {
      throw new IllegalArgumentException("limit must be >= 1: " + limit);
    }
  }

  /**
   * Audits an unlock and logs the line that carries tenant and count, then hands back the
   * outcome as a success.
   *
   * @param role {@link LoginAttemptAdministration#AUDIT_ROLE_ACCOUNT_LOCKOUT} or
   *             {@link LoginAttemptAdministration#AUDIT_ROLE_ADDRESS_LOCKOUT}
   */
  static Result<UnlockOutcome, UnlockError> lifted(JCustosAuditService auditService, Instant at,
                                                  UnlockOutcome outcome, String role,
                                                  String actor) {
    String subject = outcome.userName().isEmpty() ? outcome.address() : outcome.userName();
    LoginFailureAudit.publishLockoutLifted(auditService, at, subject, role, actor);
    // the account name is in the audit event; the log line names tenant, actor and count only
    HasLogger.staticLogger().info("bruteforce/lockout-lifted: {} lifted a {} in tenant {} ({} "
            + "counter(s) reset)", actor, role, outcome.tenant().value(), outcome.keysReset());
    return Result.success(outcome);
  }

  /** The error of a store that threw; the message names the type only. */
  static Result<UnlockOutcome, UnlockError> storeFailed(RuntimeException failure) {
    // the message of a store failure may quote the key, and with it the user name
    return Result.failure(new UnlockError.StoreFailed("the login-attempt store failed ("
        + failure.getClass().getName() + "); the lockout may not have been lifted"));
  }

  /**
   * The address bucket an {@code unlockAddress} lifts. {@code address} is either a client
   * address - any address of the bucket - or the bucket text itself, as
   * {@link LoginAttemptAdministration#lockouts} lists it: an IPv6 bucket such as
   * {@code 2001:db8:1:2::/64}. A bucket text is recognised explicitly - its network part, bucketed
   * again with the limit's prefix length, yields the same text - and kept as it is, so lifting a
   * listed IPv6 lockout does not depend on how the address parser treats the {@code /64} suffix.
   *
   * @param addressLimit the policy's address limit; {@code null} when it keeps no address counter
   * @param address      what the operator passed; non-blank
   * @return the bucket the address counter is keyed on
   */
  static String addressBucket(LoginAttemptLimits.AddressLimit addressLimit, String address) {
    if (addressLimit == null) {
      return AddressBucket.boundedText(address);
    }
    String text = address.trim().toLowerCase(Locale.ROOT);
    String suffix = "/" + addressLimit.ipv6PrefixLength();
    if (text.endsWith(suffix)) {
      String network = text.substring(0, text.length() - suffix.length());
      if (!network.isEmpty() && addressLimit.bucketOf(network).equals(text)) {
        return text;
      }
    }
    return addressLimit.bucketOf(address);
  }

  /** @return the tenant a {@code null} argument stands for */
  static TenantId tenantOrDefault(TenantId tenant) {
    return tenant == null ? TenantId.DEFAULT : tenant;
  }
}
