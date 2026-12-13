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
 * An assertion was refused. The adapter answers {@code webauthn/assertion-rejected}; the
 * precise reason is recorded here only (Architecture 6.7).
 *
 * <p>Audit level: Warning. Part of the security-key, TOTP and federation records of 00.86.00
 * that share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no
 * raw credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned, or {@code null} when it could not be determined; a
 *                  blank value is stored as {@code null}
 * @param keyRef the {@link SecurityKeyRef} of the key presented, or {@code null} when unknown
 * @param use what the proof was meant for; non-null
 * @param failureCode the stable code of the refusal, for example
 *                    {@code webauthn/signature-invalid}
 * @param clientAddress the client address as the adapter saw it, or {@code null}
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @param refusals refusals the event stands for (bounded audit, CWE-779); at least one
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeySignInFailed(
    Instant timestamp,
    String subjectId,
    String keyRef,
    ProofUse use,
    String failureCode,
    String clientAddress,
    String sessionRef,
    int refusals
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public SecurityKeySignInFailed {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.blankToNull(subjectId);
    keyRef = AuditValues.optionalKeyRef(keyRef, "keyRef");
    Objects.requireNonNull(use, "use must not be null");
    failureCode = AuditValues.requireFailureCode(failureCode, "failureCode");
    clientAddress = AuditValues.blankToNull(clientAddress);
    sessionRef = AuditValues.sessionRef(sessionRef);
    AuditValues.requireAtLeast(refusals, 1, "refusals");
  }

  /**
   * A single refusal.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param keyRef see the record description
   * @param use see the record description
   * @param failureCode see the record description
   * @param clientAddress see the record description
   * @param sessionRef see the record description
   */
  public SecurityKeySignInFailed(
      Instant timestamp,
      String subjectId,
      String keyRef,
      ProofUse use,
      String failureCode,
      String clientAddress,
      String sessionRef) {
    this(timestamp, subjectId, keyRef, use, failureCode, clientAddress, sessionRef, 1);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("keyRef", keyRef)
        .put("use", use)
        .put("failureCode", failureCode)
        .put("client", clientAddress)
        .put("sessionRef", sessionRef)
        .put("refusals", refusals)
        .build();
  }
}
