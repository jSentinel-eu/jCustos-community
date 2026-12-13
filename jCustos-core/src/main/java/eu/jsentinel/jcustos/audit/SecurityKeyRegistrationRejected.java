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

import java.time.Instant;
import java.util.Objects;
import java.util.SequencedMap;

/**
 * A registration was refused: attestation or key class not accepted, duplicate key, invalid or
 * expired challenge (Architecture 6.4, 6.5).
 *
 * <p>Audit level: Warning. Part of the security-key, TOTP and federation records of 00.86.00
 * that share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no
 * raw credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param failureCode the stable code of the refusal, for example
 *                    {@code webauthn/key-class-rejected}
 * @param aaguid the authenticator model in canonical UUID text (lower case, for example
 *               {@code 2cd2f727-f6ca-44da-8f48-5c2e5da000a2}), or {@code null} when the
 *               attestation names none or could not be read; pass {@code uuid.toString()} for a
 *               {@link java.util.UUID}. Text and not a {@code UUID}, so that every
 *               component stays a type the tamper-evident audit chain can canonicalise
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @param refusals refusals the event stands for (bounded audit, CWE-779); at least one
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyRegistrationRejected(
    Instant timestamp,
    String subjectId,
    String failureCode,
    String aaguid,
    String sessionRef,
    int refusals
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public SecurityKeyRegistrationRejected {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    failureCode = AuditValues.requireFailureCode(failureCode, "failureCode");
    aaguid = AuditValues.optionalAaguid(aaguid, "aaguid");
    sessionRef = AuditValues.sessionRef(sessionRef);
    AuditValues.requireAtLeast(refusals, 1, "refusals");
  }

  /**
   * A single refusal.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param failureCode see the record description
   * @param aaguid see the record description
   * @param sessionRef see the record description
   */
  public SecurityKeyRegistrationRejected(
      Instant timestamp,
      String subjectId,
      String failureCode,
      String aaguid,
      String sessionRef) {
    this(timestamp, subjectId, failureCode, aaguid, sessionRef, 1);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("failureCode", failureCode)
        .put("aaguid", aaguid)
        .put("sessionRef", sessionRef)
        .put("refusals", refusals)
        .build();
  }
}
