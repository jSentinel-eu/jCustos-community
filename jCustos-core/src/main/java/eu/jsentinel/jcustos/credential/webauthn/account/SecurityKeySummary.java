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
package eu.jsentinel.jcustos.credential.webauthn.account;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * One key of the account as its holder sees it on the account page (Architecture 4.5, 7.1 of
 * 00.86.00): the label, whether it is device-bound or a synchronised passkey, the model, when it
 * was registered and last used, its status, and whether it counts for the account's rule.
 *
 * <p>The credential id is kept for the server-side calls of
 * {@link SecurityKeyAccountService#rename} and {@link SecurityKeyAccountService#remove};
 * {@link #toString()} and {@link #keyRef()} show only its hashed reference (Architecture 6.8).
 * Neither the public key nor the signature counter is part of the summary.</p>
 *
 * @param credentialId  the key; non-null
 * @param label         the holder's name for the key; non-null
 * @param deviceBound   {@code true} for a key that cannot leave its device (BE = 0),
 *                      {@code false} for a synchronised passkey
 * @param aaguid        the authenticator model, when the key reported one
 * @param createdAt     registration time; non-null
 * @param lastUsedAt    time of the last successful use, when there was one; non-null
 * @param status        the key's status; non-null
 * @param countsForRule whether the key is active and of the key class the account's rule
 *                      accepts - only such keys count towards the rule's minimum
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeySummary(CredentialId credentialId,
                                 String label,
                                 boolean deviceBound,
                                 Optional<UUID> aaguid,
                                 Instant createdAt,
                                 Optional<Instant> lastUsedAt,
                                 KeyStatus status,
                                 boolean countsForRule) {

  /** Validates the components. */
  public SecurityKeySummary {
    Objects.requireNonNull(credentialId, "credentialId must not be null");
    Objects.requireNonNull(label, "label must not be null");
    Objects.requireNonNull(aaguid, "aaguid must not be null");
    Objects.requireNonNull(createdAt, "createdAt must not be null");
    Objects.requireNonNull(lastUsedAt, "lastUsedAt must not be null");
    Objects.requireNonNull(status, "status must not be null");
  }

  /**
   * The summary of a stored key.
   *
   * @param record        the key; non-null
   * @param countsForRule whether it counts for the account's rule
   * @return the summary
   */
  public static SecurityKeySummary of(WebAuthnCredentialRecord record, boolean countsForRule) {
    Objects.requireNonNull(record, "record must not be null");
    return new SecurityKeySummary(record.credentialId(), record.label(), record.deviceBound(),
        record.aaguid(), record.createdAt(), record.lastUsedAt(), record.status(), countsForRule);
  }

  /** @return the reference of the credential id for logs, audit and element ids */
  public String keyRef() {
    return credentialId.reference();
  }

  /** @return {@code true} when the key may sign in ({@link KeyStatus#ACTIVE}) */
  public boolean usable() {
    return status.usable();
  }

  @Override
  public String toString() {
    return "SecurityKeySummary[key=" + keyRef() + ", deviceBound=" + deviceBound
        + ", aaguid=" + aaguid.map(UUID::toString).orElse("none") + ", status=" + status
        + ", countsForRule=" + countsForRule + "]";
  }
}
