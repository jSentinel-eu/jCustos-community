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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.Objects;

/**
 * Why a ceremony was refused. Every variant has a stable code of the form
 * {@code webauthn/...}, the vocabulary of Architecture 4.1.
 *
 * <p>The precise reason is for the audit trail and the operator. Towards a user or an HTTP
 * client an adapter reduces every failed assertion to {@link #ASSERTION_REJECTED}
 * (Architecture 6.7) so that the answer reveals nothing about keys or accounts.</p>
 *
 * <p>Moved from the {@code jCustos-webauthn} spike (S1) to the core in S2b, so that
 * {@link WebAuthnCeremonyService} and the ceremony store can name it; S2b added
 * {@link CredentialNotUsable}, {@link FreshProofRequired}, {@link AccountRefused} and
 * {@link EnrolmentLinkRejected}
 * (Architecture 4.1). The interface is sealed: a {@code switch} over it must handle every
 * variant, and a later variant is a source break for such a {@code switch}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface CeremonyError {

  /** The single code an adapter shows for any failed assertion (Architecture 4.1, 6.7). */
  String ASSERTION_REJECTED = "webauthn/assertion-rejected";

  /**
   * The stable code of this refusal.
   *
   * @return for example {@code webauthn/challenge-unknown}
   */
  String code();

  /** No pending ceremony under that id, or it was used already (single use). */
  record ChallengeUnknownOrUsed() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/challenge-unknown";
    }
  }

  /** The ceremony existed but its time ran out. */
  record ChallengeExpired() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/challenge-expired";
    }
  }

  /** The ceremony was started in another session or sign-in transaction. */
  record BindingMismatch() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/binding-mismatch";
    }
  }

  /** The challenge signed by the authenticator is not the one issued for this ceremony. */
  record ChallengeMismatch() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/challenge-mismatch";
    }
  }

  /** The origin in the client data is not configured, or the request came from a cross-origin frame. */
  record OriginRejected() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/origin-rejected";
    }
  }

  /** The RP ID hash in the authenticator data does not belong to the configured RP ID. */
  record RpIdMismatch() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/rp-id-mismatch";
    }
  }

  /** The assertion or attestation signature does not verify. */
  record SignatureInvalid() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/signature-invalid";
    }
  }

  /** User verification was required and the UV flag is not set. */
  record UserVerificationMissing() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/uv-missing";
    }
  }

  /** The user presence flag is not set; it is required in every ceremony. */
  record UserPresenceMissing() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/up-missing";
    }
  }

  /**
   * The signature counter did not increase although the key counts: a sign of a cloned
   * authenticator (Architecture 6.3).
   *
   * @param key the key concerned
   */
  record SignCountRegressed(CredentialId key) implements CeremonyError {
    public SignCountRegressed {
      Objects.requireNonNull(key, "key must not be null");
    }

    @Override
    public String code() {
      return "webauthn/counter-regressed";
    }
  }

  /** The key is not registered for this relying party, or not for the account in question. */
  record CredentialUnknown() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/credential-unknown";
    }
  }

  /**
   * The attestation was refused: untrusted chain, broken statement, self attestation where a
   * chain is required.
   *
   * @param reason short technical reason for the audit trail, no secrets
   */
  record AttestationRejected(String reason) implements CeremonyError {
    public AttestationRejected {
      Objects.requireNonNull(reason, "reason must not be null");
    }

    @Override
    public String code() {
      return "webauthn/attestation-rejected";
    }
  }

  /** The key does not belong to the accepted key class (AAGUID not allowed, synchronised passkey). */
  record KeyClassRejected() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/key-class-rejected";
    }
  }

  /** The new key is already registered for the account. */
  record DuplicateCredential() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/duplicate-credential";
    }
  }

  /**
   * Too many pending ceremonies, for the binding or in total; refused, nothing is evicted
   * (Architecture 6.5).
   *
   * @param retryAfter when a pending ceremony will at the latest have expired
   */
  record Throttled(Duration retryAfter) implements CeremonyError {
    public Throttled {
      Objects.requireNonNull(retryAfter, "retryAfter must not be null");
    }

    @Override
    public String code() {
      return "webauthn/throttled";
    }
  }

  /** A store the ceremony depends on did not answer; the ceremony fails closed. */
  record Unavailable() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/unavailable";
    }
  }

  /** The client JSON cannot be read or is not a response of the expected kind. */
  record Malformed() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/malformed";
    }
  }

  /**
   * The key is registered, but it may not be used: suspended after a counter regression, or
   * revoked (Architecture 3.1, 6.3).
   *
   * @param status the key's status; never {@link KeyStatus#ACTIVE}
   */
  record CredentialNotUsable(KeyStatus status) implements CeremonyError {
    /** Validates the component. */
    public CredentialNotUsable {
      Objects.requireNonNull(status, "status must not be null");
      if (status == KeyStatus.ACTIVE) {
        throw new IllegalArgumentException("an active key is usable");
      }
    }

    @Override
    public String code() {
      return "webauthn/credential-not-usable";
    }
  }

  /**
   * Registering a key needs a recent proof of the account in this session, and there is none
   * younger than {@code maxAge} (Architecture 4.1, 5.1).
   *
   * @param maxAge the maximum age of the proof; strictly positive
   */
  record FreshProofRequired(Duration maxAge) implements CeremonyError {
    /** Validates the component. */
    public FreshProofRequired {
      Objects.requireNonNull(maxAge, "maxAge must not be null");
      if (maxAge.isZero() || maxAge.isNegative()) {
        throw new IllegalArgumentException("maxAge must be strictly positive");
      }
    }

    @Override
    public String code() {
      return "webauthn/fresh-proof-required";
    }
  }

  /**
   * The sign-in gate refused the account - locked, disabled or compromised (WebAuthn-6,
   * Architecture 5.9). Towards the client it is as unspecific as every other refusal.
   */
  record AccountRefused() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/account-refused";
    }
  }

  /**
   * A registration of kind {@link CeremonyKind#ENROLMENT} whose enrolment link the store does
   * not confirm: issued for another RP ID, expired, no longer stored, or not the record the
   * redemption returned (Architecture 5.8). Towards the client it is as unspecific as every
   * other refusal.
   */
  record EnrolmentLinkRejected() implements CeremonyError {
    @Override
    public String code() {
      return "webauthn/enrolment-link-rejected";
    }
  }
}
