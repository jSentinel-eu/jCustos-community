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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;

/**
 * Converts between the stored key of the core ({@link WebAuthnCredentialRecord}) and the view
 * the webauthn4j verification core ({@link WebAuthnCeremonies}) works on
 * ({@link SecurityKeyCredential}).
 */
final class SecurityKeyCredentials {

  private SecurityKeyCredentials() {
    throw new AssertionError("no instances");
  }

  /**
   * The verification view of a stored key.
   *
   * @param record the stored key
   * @return the view
   */
  static SecurityKeyCredential of(WebAuthnCredentialRecord record) {
    return new SecurityKeyCredential(record.rpId(), record.credentialId(), record.userHandle(),
        record.cosePublicKey(), record.signCount(), record.aaguid(), record.transports(),
        record.attestationFormat(), record.attestationTrust(), record.discoverable(),
        record.userVerifiedAtRegistration(), record.backupEligible(),
        record.backupState() && record.backupEligible(), record.createdAt(), record.lastUsedAt());
  }

  /**
   * The record to store for a newly registered key: active, version 0.
   *
   * @param tenant  the owner's tenant
   * @param subject the owner
   * @param key     the verified key
   * @param label   the initial label
   * @return the record
   */
  static WebAuthnCredentialRecord toRecord(TenantId tenant, SubjectId subject,
                                           SecurityKeyCredential key, String label) {
    return new WebAuthnCredentialRecord(tenant, subject, key.rpId(), key.credentialId(),
        key.userHandle(), key.cosePublicKey(), key.signCount(), key.aaguid(), key.transports(),
        key.attestationFormat(), key.attestationTrust(), key.discoverable(),
        key.userVerifiedAtRegistration(), key.backupEligible(),
        key.backupState() && key.backupEligible(), label, KeyStatus.ACTIVE, key.createdAt(),
        key.lastUsedAt(), 0L);
  }
}
