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

import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;
import java.util.SequencedMap;

/**
 * The password was right but the second factor failed - a sign that the password is known to
 * someone else (Architecture 5.2).
 *
 * <p>Audit level: Warning. Part of the security-key, TOTP and federation records of 00.86.00
 * that share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no
 * raw credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param factor the second factor that failed: {@code SECURITY_KEY}, {@code TOTP} or
 *               {@code RECOVERY_CODE}
 * @param failureCode the stable code of the refusal
 * @param clientAddress the client address as the adapter saw it, or {@code null}
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecondFactorFailedAfterPassword(
    Instant timestamp,
    String subjectId,
    ProofMethod factor,
    String failureCode,
    String clientAddress,
    String sessionRef
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public SecondFactorFailedAfterPassword {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    AuditValues.requireSecondFactor(factor, "factor");
    failureCode = AuditValues.requireFailureCode(failureCode, "failureCode");
    clientAddress = AuditValues.blankToNull(clientAddress);
    sessionRef = AuditValues.sessionRef(sessionRef);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("factor", factor)
        .put("failureCode", failureCode)
        .put("client", clientAddress)
        .put("sessionRef", sessionRef)
        .build();
  }
}
