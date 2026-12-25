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
 * An emergency enrolment link was redeemed: every key, session and token of the account was
 * revoked (Architecture 8).
 *
 * <p>Audit level: Alarm. Part of the security-key, TOTP and federation records of 00.86.00 that
 * share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no raw
 * credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param selector the non-secret selector of the emergency link
 * @param revokedKeys how many keys were revoked
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @param tenant the tenant the link was redeemed in, or {@code null} for a record made before
 *               00.87.00; a blank value is stored as {@code null} (SC011, since 00.87.00)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyAccessRedeemed(
    Instant timestamp,
    String subjectId,
    String selector,
    int revokedKeys,
    String sessionRef,
    String tenant
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public EmergencyAccessRedeemed {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    selector = AuditValues.requireNonBlank(selector, "selector");
    AuditValues.requireAtLeast(revokedKeys, 0, "revokedKeys");
    sessionRef = AuditValues.sessionRef(sessionRef);
    tenant = AuditValues.blankToNull(tenant);
  }

  /**
   * A record without a tenant, the form up to 00.86.00.
   *
   * @param timestamp see the record description
   * @param subjectId see the record description
   * @param selector see the record description
   * @param revokedKeys see the record description
   * @param sessionRef see the record description
   */
  public EmergencyAccessRedeemed(
      Instant timestamp,
      String subjectId,
      String selector,
      int revokedKeys,
      String sessionRef) {
    this(timestamp, subjectId, selector, revokedKeys, sessionRef, null);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("selector", selector)
        .put("revokedKeys", revokedKeys)
        .put("sessionRef", sessionRef)
        // SC011: last, so that the principal stays first and the former order is kept
        .put("tenant", tenant)
        .build();
  }
}
