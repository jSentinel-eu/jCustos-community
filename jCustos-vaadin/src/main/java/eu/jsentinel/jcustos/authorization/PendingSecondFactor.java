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

import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * A login whose password was verified and that waits for its second factor (00.86.00, S4a;
 * Architecture-WebAuthn 5.2, 6.10). {@link SecondFactorLogin} keeps it in the
 * {@code VaadinSession}; this record is the read-only view the second-factor view and the
 * factor adapters (security key, TOTP, recovery code) work with.
 *
 * <p>The state grants nothing: no subject is bound while it exists, so every restricted route
 * still leads to the login view. The subject object itself and a token credential the
 * credential check bound are kept by {@link SecondFactorLogin} and are not part of this record.
 *
 * <p><strong>Binding to one login (CWE-287, CWE-367).</strong> Every pending login carries a
 * random {@link #loginId()}. The factor adapters verify the factor against the account of the
 * state they were handed and pass that same state to
 * {@link SecondFactorLogin#complete(PendingSecondFactor, eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof, LoginSessionRotation.RotationHook)}
 * and {@link SecondFactorLogin#recordFailure(PendingSecondFactor, ProofMethod, String)}: a
 * login started meanwhile in another tab of the same session replaces the state, and the
 * factor proved for the first account can then never complete the second one.
 *
 * <p>{@link #toString()} names neither the account, the user name nor the login id (CWE-532).
 *
 * @param loginId            random identifier of this pending login (128 bits, base64url);
 *                           non-blank. It identifies the login inside the server only - it
 *                           is not sent to the browser by this module
 * @param tenant             the tenant of the account; non-null
 * @param subject            the account; non-null
 * @param username           the user name as entered in the login form - the key of the
 *                           second-factor path's login-attempt policy; non-null, may be empty
 * @param factors            the methods that may complete the login; a non-empty subset of
 *                           {@link LoginContinuation#SECOND_FACTORS}
 * @param passwordVerifiedAt when the password was verified; recorded as the
 *                           {@link ProofMethod#PASSWORD} proof once the login completes; non-null
 * @param expiresAt          after this instant the state is gone and the user starts again;
 *                           non-null, after {@code passwordVerifiedAt}
 * @param failures           failed second-factor attempts so far; not negative
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record PendingSecondFactor(
    String loginId,
    TenantId tenant,
    SubjectId subject,
    String username,
    Set<ProofMethod> factors,
    Instant passwordVerifiedAt,
    Instant expiresAt,
    int failures) {

  /**
   * Validates the components and copies the factors.
   *
   * @throws IllegalArgumentException when the login id is blank, the factors are not second
   *                                  factors, the state
   *                                  expires before it starts or the failures are negative
   */
  public PendingSecondFactor {
    Objects.requireNonNull(loginId, "loginId must not be null");
    if (loginId.isBlank()) {
      throw new IllegalArgumentException("loginId must not be blank");
    }
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(username, "username must not be null");
    factors = LoginContinuation.secondFactorsOf(factors);
    Objects.requireNonNull(passwordVerifiedAt, "passwordVerifiedAt must not be null");
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    if (!expiresAt.isAfter(passwordVerifiedAt)) {
      throw new IllegalArgumentException("expiresAt must be after passwordVerifiedAt");
    }
    if (failures < 0) {
      throw new IllegalArgumentException("failures must not be negative, was " + failures);
    }
  }

  /**
   * @param method the method; non-null
   * @return {@code true} when {@code method} may complete this login
   */
  public boolean offers(ProofMethod method) {
    return factors.contains(Objects.requireNonNull(method, "method must not be null"));
  }

  /**
   * @param now the current instant; non-null
   * @return {@code true} from {@link #expiresAt()} on
   */
  public boolean isExpiredAt(Instant now) {
    return !now.isBefore(expiresAt);
  }

  /**
   * @return the same state with one more failure
   */
  PendingSecondFactor withFailure() {
    return new PendingSecondFactor(loginId, tenant, subject, username, factors,
        passwordVerifiedAt, expiresAt, failures + 1);
  }

  /**
   * Whether {@code other} describes the same pending login - same login id, tenant and
   * account; the failure count may differ.
   *
   * @param other the state to compare with; may be {@code null}
   * @return {@code true} when both describe the same pending login
   */
  public boolean isSameLoginAs(PendingSecondFactor other) {
    return other != null
        && MessageDigest.isEqual(loginId.getBytes(StandardCharsets.UTF_8),
        other.loginId.getBytes(StandardCharsets.UTF_8))
        && tenant.equals(other.tenant)
        && subject.equals(other.subject);
  }

  /**
   * Names the factors, the expiry and the failures only - never the account, the user name or
   * the login id.
   *
   * @return a description for logs
   */
  @Override
  public String toString() {
    return "PendingSecondFactor[factors=" + factors + ", expiresAt=" + expiresAt
        + ", failures=" + failures + "]";
  }
}
