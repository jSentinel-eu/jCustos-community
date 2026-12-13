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
package eu.jsentinel.jcustos.webauthn;

import com.webauthn4j.verifier.exception.BadAaguidException;
import com.webauthn4j.verifier.exception.BadAttestationStatementException;
import com.webauthn4j.verifier.exception.BadChallengeException;
import com.webauthn4j.verifier.exception.BadOriginException;
import com.webauthn4j.verifier.exception.BadRpIdException;
import com.webauthn4j.verifier.exception.BadSignatureException;
import com.webauthn4j.verifier.exception.BadTopOriginException;
import com.webauthn4j.verifier.exception.CertificateException;
import com.webauthn4j.verifier.exception.CrossOriginException;
import com.webauthn4j.verifier.exception.MaliciousCounterValueException;
import com.webauthn4j.verifier.exception.MissingChallengeException;
import com.webauthn4j.verifier.exception.NotAllowedCredentialIdException;
import com.webauthn4j.verifier.exception.SelfAttestationProhibitedException;
import com.webauthn4j.verifier.exception.TrustAnchorNotFoundException;
import com.webauthn4j.verifier.exception.UserNotPresentException;
import com.webauthn4j.verifier.exception.UserNotVerifiedException;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;

/**
 * Maps the exceptions of webauthn4j to {@link CeremonyError}. The library signals every
 * verification failure with an exception; none of them leaves this module.
 */
final class VerificationFailures {

  private VerificationFailures() {
  }

  /**
   * The error for a failed verification.
   *
   * @param failure what webauthn4j threw
   * @param key     the key of an assertion, {@code null} at registration
   * @return the matching error; {@link CeremonyError.Malformed} for anything not listed
   */
  static CeremonyError of(RuntimeException failure, CredentialId key) {
    return switch (failure) {
      case MaliciousCounterValueException ignored when key != null -> new CeremonyError.SignCountRegressed(key);
      case UserNotVerifiedException ignored -> new CeremonyError.UserVerificationMissing();
      case UserNotPresentException ignored -> new CeremonyError.UserPresenceMissing();
      case BadOriginException ignored -> new CeremonyError.OriginRejected();
      case CrossOriginException ignored -> new CeremonyError.OriginRejected();
      case BadTopOriginException ignored -> new CeremonyError.OriginRejected();
      case BadRpIdException ignored -> new CeremonyError.RpIdMismatch();
      case BadChallengeException ignored -> new CeremonyError.ChallengeMismatch();
      case MissingChallengeException ignored -> new CeremonyError.ChallengeMismatch();
      case BadSignatureException ignored -> new CeremonyError.SignatureInvalid();
      case NotAllowedCredentialIdException ignored -> new CeremonyError.CredentialUnknown();
      case TrustAnchorNotFoundException ignored -> new CeremonyError.KeyClassRejected();
      case CertificateException ignored -> new CeremonyError.AttestationRejected("untrusted-chain");
      case SelfAttestationProhibitedException ignored -> new CeremonyError.AttestationRejected("self-attestation");
      case BadAaguidException ignored -> new CeremonyError.AttestationRejected("aaguid-mismatch");
      case BadAttestationStatementException ignored -> new CeremonyError.AttestationRejected("statement");
      default -> new CeremonyError.Malformed();
    };
  }
}
