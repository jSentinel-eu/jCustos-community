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
 * A step-up challenge was met with a fresh proof; the counterpart of {@link StepUpChallenged}
 * (Architecture 5.4).
 *
 * <p>Audit level: Info. Part of the security-key, TOTP and federation records of 00.86.00 that
 * share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no raw
 * credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param route the route or REST path that asked for the step-up, or {@code null}
 * @param method the step-up method token as in {@link StepUpChallenged}, for example
 *               {@code HARDWARE} or {@code MFA}; non-blank
 * @param proof the method of the fresh proof; non-null
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record StepUpSatisfied(
    Instant timestamp,
    String subjectId,
    String route,
    String method,
    ProofMethod proof,
    String sessionRef
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public StepUpSatisfied {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    route = AuditValues.blankToNull(route);
    method = AuditValues.requireNonBlank(method, "method");
    Objects.requireNonNull(proof, "proof must not be null");
    sessionRef = AuditValues.sessionRef(sessionRef);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("route", route)
        .put("method", method)
        .put("proof", proof)
        .put("sessionRef", sessionRef)
        .build();
  }
}
