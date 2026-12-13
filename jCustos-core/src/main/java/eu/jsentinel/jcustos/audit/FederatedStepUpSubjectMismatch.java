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
 * A step-up at the identity provider came back for another subject than the session's; the
 * session is ended and its facts are not replaced (TOTP and bridge concept B.1, point 4).
 *
 * <p>Audit level: Alarm. Part of the security-key, TOTP and federation records of 00.86.00 that
 * share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no raw
 * credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned, or {@code null} when it could not be determined; a
 *                  blank value is stored as {@code null}
 * @param issuer the issuer of the session's federated login; non-blank
 * @param presentedIssuer the issuer the step-up came back from when it differs from
 *                        {@code issuer}, or {@code null}
 * @param expectedSubject the {@code sub} of the session's federated login; non-blank
 * @param presentedSubject the {@code sub} the step-up returned; non-blank
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record FederatedStepUpSubjectMismatch(
    Instant timestamp,
    String subjectId,
    String issuer,
    String presentedIssuer,
    String expectedSubject,
    String presentedSubject,
    String sessionRef
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public FederatedStepUpSubjectMismatch {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.blankToNull(subjectId);
    issuer = AuditValues.requireNonBlank(issuer, "issuer");
    presentedIssuer = AuditValues.blankToNull(presentedIssuer);
    expectedSubject = AuditValues.requireNonBlank(expectedSubject, "expectedSubject");
    presentedSubject = AuditValues.requireNonBlank(presentedSubject, "presentedSubject");
    sessionRef = AuditValues.sessionRef(sessionRef);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("issuer", issuer)
        .put("presentedIssuer", presentedIssuer)
        .put("expectedSubject", expectedSubject)
        .put("presentedSubject", presentedSubject)
        .put("sessionRef", sessionRef)
        .build();
  }
}
