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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;

import java.time.Instant;
import java.util.Objects;
import java.util.SequencedMap;

/**
 * A security key or passkey was registered for an account (Architecture 5.1).
 *
 * <p>Audit level: Info. Part of the security-key, TOTP and federation records of 00.86.00 that
 * share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no raw
 * credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param keyRef the {@link SecurityKeyRef} of the new key; never the raw credential id
 * @param aaguid the authenticator model in canonical UUID text (lower case, for example
 *               {@code 2cd2f727-f6ca-44da-8f48-5c2e5da000a2}), or {@code null} when the
 *               attestation names none; pass {@code uuid.toString()} for a
 *               {@link java.util.UUID}. Text and not a {@code UUID}, so that every
 *               component stays a type the tamper-evident audit chain can canonicalise
 * @param attestationFormat the attestation statement format such as {@code packed} or
 *                          {@code none}, or {@code null}
 * @param attestationTrust what the attestation proved; non-null
 * @param backupEligible the backup-eligible flag (BE): {@code true} for a synchronised passkey
 * @param label the label the owner gave the key, stripped, at most 64 characters, or
 *              {@code null}
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyRegistered(
    Instant timestamp,
    String subjectId,
    String keyRef,
    String aaguid,
    String attestationFormat,
    AttestationTrust attestationTrust,
    boolean backupEligible,
    String label,
    String sessionRef
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public SecurityKeyRegistered {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    keyRef = AuditValues.requireKeyRef(keyRef, "keyRef");
    aaguid = AuditValues.optionalAaguid(aaguid, "aaguid");
    attestationFormat = AuditValues.optionalFormat(attestationFormat, "attestationFormat");
    Objects.requireNonNull(attestationTrust, "attestationTrust must not be null");
    label = AuditValues.optionalLabel(label, "label");
    sessionRef = AuditValues.sessionRef(sessionRef);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("keyRef", keyRef)
        .put("aaguid", aaguid)
        .put("attestationFormat", attestationFormat)
        .put("attestationTrust", attestationTrust)
        .put("backupEligible", backupEligible)
        .put("label", label)
        .put("sessionRef", sessionRef)
        .build();
  }
}
