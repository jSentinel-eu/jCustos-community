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
package eu.jsentinel.jcustos.authentication.totp.service;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Whether an account holds a second factor other than the one being added - for a TOTP
 * enrolment an active security key or unused recovery codes, for the registration of a security
 * key (SC049, since 00.87.00) a TOTP credential ({@link #totp}) or unused recovery codes.
 * {@link TotpEnrolmentService#start} asks it before it accepts the weaker fresh
 * proof of a first enrolment ({@link TotpEnrolmentService#DEFAULT_FIRST_ENROLMENT_PROOF}, which
 * accepts the password): an account that holds such a factor has to prove it, so that a hijacked
 * session plus the password cannot add a phishable, persistent second factor next to a
 * phishing-resistant security key (downgrade, CWE-308; persistence).
 *
 * <p>The answer is a {@link Result}: {@code true} when the account holds another second factor,
 * {@code false} when it holds none, and a failure when that cannot be decided - the enrolment
 * then answers {@link TotpEnrolmentError.Unavailable}. {@link #assumed()}, the default of
 * {@link TotpEnrolmentService}, treats every account as holding one (fail closed); an application
 * configures {@link #securityKeys}, {@link #recoveryCodes} or {@link #none()} with
 * {@link TotpEnrolmentService#withOtherSecondFactors}. The WebAuthn ceremony service of
 * {@code jCustos-webauthn} asks it before a registration from a session
 * ({@code DefaultWebAuthnCeremonyService.Builder.otherSecondFactors}): an account that holds a
 * second factor then registers a further key only with a fresh proof of a second factor, not with
 * the password alone.</p>
 *
 * <pre>{@code
 * TotpEnrolmentService enrolment = new TotpEnrolmentService(...)
 *     .withOtherSecondFactors(OtherSecondFactors.securityKeys(keyStore, rpId)
 *         .or(OtherSecondFactors.recoveryCodes(recoveryCodeService)));
 * }</pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface OtherSecondFactors {

  /**
   * Judges whether the account holds a second factor other than TOTP.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} when it holds one, {@code false} when it holds none, or a failure when
   *     that cannot be decided
   */
  Result<Boolean, String> heldBy(TenantId tenant, SubjectId subject);

  /**
   * Every account is treated as holding another second factor: a first enrolment needs a fresh
   * second factor as well. The default of {@link TotpEnrolmentService} - it never lets the
   * password alone add TOTP to an account the service knows nothing about.
   *
   * @return the source
   */
  static OtherSecondFactors assumed() {
    return (tenant, subject) -> Result.success(Boolean.TRUE);
  }

  /**
   * No account holds another second factor - for applications that use neither security keys
   * nor recovery codes. A first enrolment then accepts the password as fresh proof.
   *
   * @return the source
   */
  static OtherSecondFactors none() {
    return (tenant, subject) -> Result.success(Boolean.FALSE);
  }

  /**
   * The account holds at least one {@linkplain WebAuthnCredentialRecord#usable() active}
   * security key for {@code rpId}, whatever its key class.
   *
   * @param keys the key store; non-null
   * @param rpId the RP ID whose keys count; non-null
   * @return the source; a failing store is a failure
   */
  static OtherSecondFactors securityKeys(WebAuthnCredentialStore keys, String rpId) {
    Objects.requireNonNull(keys, "keys");
    Objects.requireNonNull(rpId, "rpId");
    return (tenant, subject) -> {
      List<WebAuthnCredentialRecord> held;
      try {
        held = keys.listFor(tenant, subject, rpId);
      } catch (RuntimeException storeFailure) {
        return Result.failure("the security keys could not be read: "
            + storeFailure.getClass().getName());
      }
      if (held == null) {
        return Result.failure("the security-key store answered null");
      }
      return Result.success(held.stream().anyMatch(WebAuthnCredentialRecord::usable));
    };
  }

  /**
   * The account holds an active TOTP credential (SC049) - for the registration of a security
   * key, where TOTP is the other second factor.
   *
   * @param store the TOTP credential store; non-null
   * @return the source; a failing store, or one that answers {@code null}, is a failure
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  static OtherSecondFactors totp(TotpCredentialStore store) {
    Objects.requireNonNull(store, "store");
    return (tenant, subject) -> {
      Optional<TotpCredentialRecord> held;
      try {
        held = store.find(tenant, subject);
      } catch (RuntimeException storeFailure) {
        return Result.failure("the TOTP credential could not be read: "
            + storeFailure.getClass().getName());
      }
      if (held == null) {
        return Result.failure("the TOTP credential store answered null");
      }
      return Result.success(held.isPresent());
    };
  }

  /**
   * The account holds at least one unused recovery code
   * ({@link RecoveryCodeService#remaining}).
   *
   * @param recoveryCodes the recovery-code service; non-null
   * @return the source; a failing service is a failure
   */
  static OtherSecondFactors recoveryCodes(RecoveryCodeService recoveryCodes) {
    Objects.requireNonNull(recoveryCodes, "recoveryCodes");
    return (tenant, subject) -> {
      try {
        return Result.success(recoveryCodes.remaining(tenant, subject) > 0);
      } catch (RuntimeException serviceFailure) {
        return Result.failure("the recovery codes could not be counted: "
            + serviceFailure.getClass().getName());
      }
    };
  }

  /**
   * This source or {@code other}: {@code true} as soon as one of them answers {@code true}. A
   * failure of this source is not hidden by {@code other}: an undecided account stays
   * undecided unless {@code other} reports a factor.
   *
   * @param other the second source; non-null
   * @return the combined source
   */
  default OtherSecondFactors or(OtherSecondFactors other) {
    Objects.requireNonNull(other, "other");
    return (tenant, subject) -> {
      Result<Boolean, String> first = TotpServiceSupport.judge(
          () -> heldBy(tenant, subject), "the other second factors");
      if (first.isSuccess() && first.getOrThrow()) {
        return first;
      }
      Result<Boolean, String> second = TotpServiceSupport.judge(
          () -> other.heldBy(tenant, subject), "the other second factors");
      if (second.isSuccess() && second.getOrThrow()) {
        return second;
      }
      return first.isFailure() ? first : second;
    };
  }
}
