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
 * A role that requires a security key or a second factor was assigned to an account
 * (Architecture 5.5).
 *
 * <p>Audit level: Info. Part of the security-key, TOTP and federation records of 00.86.00 that
 * share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no raw
 * credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param role the role that brought the requirement; non-blank
 * @param enrolmentDeadline end of the enrolment period, or {@code null} when the account
 *                          already meets the rule
 * @param assignedBy the administrator who assigned the role, or {@code null}
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyRequirementAdded(
    Instant timestamp,
    String subjectId,
    String role,
    Instant enrolmentDeadline,
    String assignedBy,
    String sessionRef
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public SecurityKeyRequirementAdded {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    role = AuditValues.requireNonBlank(role, "role");
    assignedBy = AuditValues.blankToNull(assignedBy);
    sessionRef = AuditValues.sessionRef(sessionRef);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("role", role)
        .put("enrolmentDeadline", enrolmentDeadline)
        .put("assignedBy", assignedBy)
        .put("sessionRef", sessionRef)
        .build();
  }
}
