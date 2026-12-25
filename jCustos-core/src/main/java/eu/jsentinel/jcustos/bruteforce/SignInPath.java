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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Locale;

/**
 * A way of signing in that has failure counters of its own (WebAuthn-6, Architecture 5.9 and
 * 6.6 of 00.86.00; TOTP concept A.5).
 *
 * <p>Each path is throttled by its own {@link LoginAttemptPolicy} instance, held together by
 * {@link SignInPathPolicies}: failed passwords lock the password path only, so that whoever
 * guesses passwords for a known user name does not lock the account holder out of a
 * passwordless sign-in with a security key, and failed one-time passwords lock the TOTP path
 * only. An administrative lock of the account - {@code CredentialStatus.LOCKED} or
 * {@code DISABLED} - is not a counter; it refuses every path through the
 * {@link eu.jsentinel.jcustos.authentication.SubjectSignInGate SubjectSignInGate} of
 * {@link SignInPathPolicies}. API keys are no sign-in path: a key of a locked account is refused
 * only when {@link eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService} is wired
 * with a gate ({@code withSignInGate(...)}, SC007), and revoked for good by the
 * {@code RevokingCredentialChangeListener} with {@code Builder.apiKeys(...)}.
 *
 * <p>Every path has a stable, lower-case {@link #code()} - used as the {@code path} parameter of
 * the REST lockout administration and in translation keys - and {@link #parse(String)} reads it
 * back.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum SignInPath {

  /** User name and password - the path every {@link LoginAttemptPolicy} counted before 00.86.00. */
  PASSWORD("password"),

  /** A WebAuthn assertion: a security key or a passkey, as second factor or passwordless. */
  SECURITY_KEY("security-key"),

  /** A time-based one-time password (RFC 6238) as second factor. */
  TOTP("totp"),

  /** A single-use recovery code instead of the second factor. */
  RECOVERY_CODE("recovery-code"),

  /** Redeeming an enrolment link an administrator issued after a reset. */
  ENROLMENT_LINK("enrolment-link");

  private final String code;

  SignInPath(String code) {
    this.code = code;
  }

  /**
   * @return the stable, lower-case code of this path, for example {@code security-key}
   */
  public String code() {
    return code;
  }

  /**
   * The role of the {@code RoleRevoked} audit event that records an operator lifting an account
   * lockout on this path: {@link LoginAttemptAdministration#AUDIT_ROLE_ACCOUNT_LOCKOUT} for
   * {@link #PASSWORD} - unchanged since 00.84.30 -, that role followed by {@code :} and the
   * {@link #code()} for every other path, for example {@code jcustos:login-lockout:totp}.
   *
   * @return the audit role of an account unlock on this path
   */
  public String accountLockoutAuditRole() {
    return auditRole(LoginAttemptAdministration.AUDIT_ROLE_ACCOUNT_LOCKOUT);
  }

  /**
   * The role of the {@code RoleRevoked} audit event that records an operator lifting an address
   * lockout on this path; built like {@link #accountLockoutAuditRole()} from
   * {@link LoginAttemptAdministration#AUDIT_ROLE_ADDRESS_LOCKOUT}.
   *
   * @return the audit role of an address unlock on this path
   */
  public String addressLockoutAuditRole() {
    return auditRole(LoginAttemptAdministration.AUDIT_ROLE_ADDRESS_LOCKOUT);
  }

  private String auditRole(String base) {
    return this == PASSWORD ? base : base + ":" + code;
  }

  /**
   * Reads a path from its {@link #code()}; surrounding blanks and the case are ignored, and the
   * constant name ({@code SECURITY_KEY}) is accepted as well.
   *
   * @param text the code, for example {@code totp}; may be {@code null}
   * @return the path, or a failure naming the accepted codes - the failure does not echo the
   *         text, which may come from a request
   */
  public static Result<SignInPath, String> parse(String text) {
    if (text != null) {
      String normalized = text.trim().toLowerCase(Locale.ROOT).replace('_', '-');
      for (SignInPath path : values()) {
        if (path.code.equals(normalized)) {
          return Result.success(path);
        }
      }
    }
    return Result.failure("unknown sign-in path; use one of password, security-key, totp, "
        + "recovery-code, enrolment-link");
  }
}
