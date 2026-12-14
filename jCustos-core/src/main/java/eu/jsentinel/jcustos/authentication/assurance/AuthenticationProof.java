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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * One completed, verified proof of identity in a session: the method, when it happened and the
 * facts an {@link AssuranceVocabulary} needs to rate it. The ceremony adapters create the proof
 * after the check has succeeded; a proof is never created for a failed attempt.
 *
 * <p>The facts depend on the method, and the constructor refuses combinations that cannot occur:
 * <ul>
 *   <li>{@code userVerified} and {@code deviceBound} only for {@link ProofMethod#SECURITY_KEY};
 *       {@code deviceBound} means the authenticator reported the backup-eligible flag as
 *       {@code 0} (BE = 0), so the key cannot leave the device;</li>
 *   <li>{@code upstream} exactly for {@link ProofMethod#FEDERATED}.</li>
 * </ul>
 * The factories name the cases and are the intended way to create a proof.
 *
 * @param method       the method; non-null
 * @param at           when the proof was completed; for a federated login the {@code auth_time}
 *                     the provider asserted; non-null
 * @param userVerified the WebAuthn user-verification flag (UV) was set
 * @param deviceBound  the WebAuthn key is device-bound (BE = 0)
 * @param upstream     what the upstream provider asserted, for {@link ProofMethod#FEDERATED} only
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record AuthenticationProof(
    ProofMethod method,
    Instant at,
    boolean userVerified,
    boolean deviceBound,
    Optional<UpstreamAuthentication> upstream) {

  /**
   * Validates the combination of method and facts.
   *
   * @throws IllegalArgumentException when a fact does not belong to the method
   */
  public AuthenticationProof {
    Objects.requireNonNull(method, "method");
    Objects.requireNonNull(at, "at");
    Objects.requireNonNull(upstream, "upstream");
    boolean securityKey = method == ProofMethod.SECURITY_KEY;
    if (userVerified && !securityKey) {
      throw new IllegalArgumentException(
          "userVerified applies to SECURITY_KEY only, not " + method);
    }
    if (deviceBound && !securityKey) {
      throw new IllegalArgumentException("deviceBound applies to SECURITY_KEY only, not " + method);
    }
    if (upstream.isPresent() != (method == ProofMethod.FEDERATED)) {
      throw new IllegalArgumentException("upstream is required for FEDERATED and refused for "
          + "every other method, got " + method);
    }
  }

  /**
   * A verified password.
   *
   * @param at when it was verified; non-null
   * @return the proof
   */
  public static AuthenticationProof password(Instant at) {
    return simple(ProofMethod.PASSWORD, at);
  }

  /**
   * A verified TOTP code.
   *
   * @param at when it was verified; non-null
   * @return the proof
   */
  public static AuthenticationProof totp(Instant at) {
    return simple(ProofMethod.TOTP, at);
  }

  /**
   * A redeemed recovery code.
   *
   * @param at when it was redeemed; non-null
   * @return the proof
   */
  public static AuthenticationProof recoveryCode(Instant at) {
    return simple(ProofMethod.RECOVERY_CODE, at);
  }

  /**
   * A redeemed enrolment link.
   *
   * @param at when it was redeemed; non-null
   * @return the proof
   */
  public static AuthenticationProof enrolmentLink(Instant at) {
    return simple(ProofMethod.ENROLMENT_LINK, at);
  }

  /**
   * A WebAuthn assertion with a device-bound key (BE = 0), such as a hardware security key.
   *
   * @param at           when the assertion was verified; non-null
   * @param userVerified whether the UV flag was set
   * @return the proof
   */
  public static AuthenticationProof deviceBoundKey(Instant at, boolean userVerified) {
    return new AuthenticationProof(ProofMethod.SECURITY_KEY, at, userVerified, true,
        Optional.empty());
  }

  /**
   * A WebAuthn assertion with a synchronised passkey (BE = 1).
   *
   * @param at           when the assertion was verified; non-null
   * @param userVerified whether the UV flag was set
   * @return the proof
   */
  public static AuthenticationProof syncedPasskey(Instant at, boolean userVerified) {
    return new AuthenticationProof(ProofMethod.SECURITY_KEY, at, userVerified, false,
        Optional.empty());
  }

  /**
   * A login at an upstream OpenID provider.
   *
   * @param at       the {@code auth_time} the provider asserted; without one, a date that is
   *                 never fresh ({@code UpstreamAssuranceMappers.UNKNOWN_AUTH_TIME}), because the
   *                 provider may have answered from an SSO session of any age; non-null
   * @param upstream what the provider asserted and the level assigned to it; non-null
   * @return the proof
   */
  public static AuthenticationProof federated(Instant at, UpstreamAuthentication upstream) {
    return new AuthenticationProof(ProofMethod.FEDERATED, at, false, false,
        Optional.of(Objects.requireNonNull(upstream, "upstream")));
  }

  private static AuthenticationProof simple(ProofMethod method, Instant at) {
    return new AuthenticationProof(method, at, false, false, Optional.empty());
  }
}
