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
package eu.jsentinel.jcustos.credential.webauthn;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

/**
 * The WebAuthn ceremonies as the adapters see them (Architecture 2.2, 4.1 of 00.86.00):
 * options for {@code navigator.credentials.create()} and {@code get()} out, the client's JSON
 * in, a typed result back. The core defines the interface and nothing that depends on a
 * WebAuthn library (decision WebAuthn-1 b); the implementation lives in {@code jCustos-webauthn}
 * and is the only code that parses the client JSON (Architecture 2.1).
 *
 * <p>Every method answers with a {@link Result}; no refusal leaves an implementation as an
 * exception. The contract every implementation keeps:</p>
 * <ul>
 *   <li>A ceremony is single use. Its challenge is kept in a {@code WebAuthnCeremonyStore}
 *       (work package S2b) on a {@code SingleUseTokenStore}, bound to the
 *       {@linkplain CeremonyBinding binding}, the {@linkplain CeremonyKind kind}, the account
 *       (except a passwordless sign-in), the RP ID, the user-verification requirement and, for a
 *       registration, the accepted key class (Architecture 6.5). A finish in another binding is
 *       refused with {@link CeremonyError.BindingMismatch} and leaves the ceremony usable for
 *       its own binding.</li>
 *   <li>A store that does not answer fails the ceremony closed with
 *       {@link CeremonyError.Unavailable}.</li>
 *   <li>The precise {@link CeremonyError} is for the audit trail. Towards the client an adapter
 *       reduces every failed assertion to {@link CeremonyError#ASSERTION_REJECTED}
 *       (Architecture 6.7).</li>
 *   <li>Keys are stored in the {@code WebAuthnCredentialStore}; a finished registration returns
 *       the stored record, a finished assertion has stored the new signature counter with
 *       compare-and-set before it returns.</li>
 * </ul>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface WebAuthnCeremonyService {

  /**
   * Starts a registration: the options for {@code navigator.credentials.create()}.
   *
   * <p>A {@link CeremonyKind#REGISTRATION} requires a fresh proof of the account in the
   * binding's session ({@link CeremonyError.FreshProofRequired}). A
   * {@link CeremonyKind#ENROLMENT} requires no session proof; instead the implementation refuses
   * it with {@link CeremonyError.EnrolmentLinkRejected} unless
   * {@link eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore#confirmsRedemption}
   * confirms the request's {@linkplain RegistrationRequest#enrolmentLink() redeemed link} for its
   * RP ID, and with {@link CeremonyError.Unavailable} when that store does not answer. The
   * options exclude the account's registered keys and request the attestation its key class
   * needs.</p>
   *
   * @param request the account, display name, binding and kind; non-null
   * @return the options, or why none were issued
   */
  Result<CeremonyOptions, CeremonyError> startRegistration(RegistrationRequest request);

  /**
   * Finishes a registration with the client's {@code PublicKeyCredential} JSON and stores the
   * new key.
   *
   * @param id             the ceremony the client answers; non-null
   * @param credentialJson the client's JSON, as received; non-null
   * @param binding        the binding of the request that carries the answer; non-null
   * @return the stored key, or why the registration was refused
   */
  Result<WebAuthnCredentialRecord, CeremonyError> finishRegistration(CeremonyId id,
                                                                     String credentialJson,
                                                                     CeremonyBinding binding);

  /**
   * Starts a sign-in: the options for {@code navigator.credentials.get()} for a second factor,
   * a passwordless sign-in or a step-up.
   *
   * @param request what kind of sign-in, for whom and in which binding; non-null
   * @return the options, or why none were issued
   */
  Result<CeremonyOptions, CeremonyError> startAuthentication(AuthenticationRequest request);

  /**
   * Finishes a sign-in with the client's {@code PublicKeyCredential} JSON.
   *
   * @param id             the ceremony the client answers; non-null
   * @param credentialJson the client's JSON, as received; non-null
   * @param binding        the binding of the request that carries the answer; non-null
   * @return the verified assertion, or why it was refused
   */
  Result<VerifiedAssertion, CeremonyError> finishAuthentication(CeremonyId id,
                                                                String credentialJson,
                                                                CeremonyBinding binding);

  /**
   * Whether the security-key path refuses the next assertion of {@code subject} from the client
   * of {@code binding} because a lockout is in force - asked without starting, reserving or
   * counting an attempt (S5b; Architecture-WebAuthn 5.4 step 5).
   *
   * <p>A {@link CeremonyError.Throttled} from {@link #finishAuthentication} does not tell this
   * on its own: it also answers a credential-check gate that deferred the check under load
   * (JS-SEC-063), which is a load signal and no lockout, and the failure that reaches the
   * threshold is reported with its own reason, not as {@code Throttled}. An adapter that reacts
   * to a lockout - the step-up dialog ends the session - asks here after a refused
   * assertion.</p>
   *
   * <p>The default answers that no lockout is in force: an implementation that does not count
   * assertions on a sign-in path knows none. Implementations that count override it.</p>
   *
   * @param subject the account; non-null
   * @param binding the binding whose client address the counters are keyed on; non-null
   * @return the remaining time of the lockout, or empty when none is in force;
   *         {@link CeremonyError.Unavailable} when the counter does not answer
   * @since 00.86.00
   */
  default Result<Optional<Duration>, CeremonyError> securityKeyLockout(SubjectId subject,
                                                                       CeremonyBinding binding) {
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    return Result.success(Optional.empty());
  }
}
