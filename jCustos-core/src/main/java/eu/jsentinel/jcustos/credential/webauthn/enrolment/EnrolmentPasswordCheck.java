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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * The password an enrolment link is redeemed with (open point 10 of Architecture-WebAuthn,
 * decided 13.12.2026): an account with a usable password presents it together with the link; a
 * passwordless account redeems the link alone. {@link EnrolmentLinkRedemption} asks
 * {@link #hasPassword} - and, separately, whether the account's password sign-in is switched off
 * - before it decides, and {@link #verify} for the check.
 *
 * <p>There is deliberately no default: an application names {@link #over} for its credential
 * store, or {@link #noPasswords()} when its accounts have no passwords at all.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface EnrolmentPasswordCheck {

  /**
   * Whether the account has a password it could sign in with.
   *
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} or {@code false}; a failure when it cannot be decided, which refuses the
   *     redemption (fail closed)
   */
  Result<Boolean, String> hasPassword(TenantId tenant, SubjectId subject);

  /**
   * Verifies the password of the account. The cost should not depend on whether the account
   * has a password ({@link ConstantCostCredentialCheck}).
   *
   * @param tenant   the account's tenant; non-null
   * @param subject  the account; non-null
   * @param password the candidate; not destroyed here; non-null
   * @return the result; {@link CredentialVerificationResult.Verified} only for the right password
   */
  CredentialVerificationResult verify(TenantId tenant, SubjectId subject, SecretValue password);

  /**
   * For applications whose accounts have no passwords: every link is redeemed alone.
   *
   * @return the check that knows no password and verifies none
   */
  static EnrolmentPasswordCheck noPasswords() {
    return new EnrolmentPasswordCheck() {
      @Override
      public Result<Boolean, String> hasPassword(TenantId tenant, SubjectId subject) {
        return Result.success(false);
      }

      @Override
      public CredentialVerificationResult verify(TenantId tenant, SubjectId subject,
                                                 SecretValue password) {
        return new CredentialVerificationResult.Failed(PublicFailureType.INVALID_CREDENTIALS,
            InternalAuditEventType.VERIFICATION_DUMMY_PATH);
      }
    };
  }

  /**
   * The passwords of a {@link CredentialStore}: an account has a password when the store holds
   * a record with a non-blank hash under its user name; the check runs through
   * {@link ConstantCostCredentialCheck#verify}, so an account without a password costs a dummy
   * verification.
   *
   * @param store      the credentials; non-null
   * @param hashing    the hashing pipeline; non-null
   * @param usernameOf the user name of a subject; {@code null} or blank makes the account
   *                   undecidable; non-null
   * @return the check
   */
  static EnrolmentPasswordCheck over(CredentialStore store, PasswordHashingService hashing,
                                     Function<SubjectId, String> usernameOf) {
    Objects.requireNonNull(store, "store must not be null");
    Objects.requireNonNull(hashing, "hashing must not be null");
    Objects.requireNonNull(usernameOf, "usernameOf must not be null");
    return new EnrolmentPasswordCheck() {
      @Override
      public Result<Boolean, String> hasPassword(TenantId tenant, SubjectId subject) {
        String username = usernameOf.apply(subject);
        if (username == null || username.isBlank()) {
          return Result.failure("no user name for the subject");
        }
        return Result.success(storedHash(username).isPresent());
      }

      @Override
      public CredentialVerificationResult verify(TenantId tenant, SubjectId subject,
                                                 SecretValue password) {
        Objects.requireNonNull(password, "password must not be null");
        String username = usernameOf.apply(subject);
        Optional<String> hash = username == null || username.isBlank()
            ? Optional.empty()
            : storedHash(username);
        char[] chars = password.asChars();
        try {
          return ConstantCostCredentialCheck.verify(hash, chars, hashing);
        } finally {
          Arrays.fill(chars, '\0');
        }
      }

      private Optional<String> storedHash(String username) {
        return store.findByUsername(username)
            .map(CredentialRecord::encodedHash)
            .filter(hash -> !hash.isBlank());
      }
    };
  }
}
