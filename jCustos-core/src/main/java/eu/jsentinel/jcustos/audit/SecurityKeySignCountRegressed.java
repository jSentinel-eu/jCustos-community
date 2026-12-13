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
 * The signature counter of a key did not increase: a sign of a cloned authenticator. The
 * assertion is refused and the key suspended until an administrator releases it (Architecture
 * 6.3).
 *
 * <p>Audit level: Alarm. Part of the security-key, TOTP and federation records of 00.86.00 that
 * share the sealed group {@link MultiFactorAuditEvent}; the record carries no secret, no raw
 * credential id and no plain token.</p>
 *
 * @param timestamp UTC creation time; non-null
 * @param subjectId the account concerned; non-blank
 * @param keyRef the {@link SecurityKeyRef} of the key
 * @param storedCount the counter stored for the key; at least one (a stored zero means the key
 *                    keeps no counter)
 * @param presentedCount the counter in the assertion; at most {@code storedCount}
 * @param sessionRef the session or sign-in transaction; a raw identifier is reduced to its
 *                   {@link SessionRef} in the constructor; {@code null} when there is none
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeySignCountRegressed(
    Instant timestamp,
    String subjectId,
    String keyRef,
    long storedCount,
    long presentedCount,
    String sessionRef
) implements MultiFactorAuditEvent {

  /** Validates the record components. */
  public SecurityKeySignCountRegressed {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    keyRef = AuditValues.requireKeyRef(keyRef, "keyRef");
    AuditValues.requireAtLeast(storedCount, 1L, "storedCount");
    AuditValues.requireAtLeast(presentedCount, 0L, "presentedCount");
    if (presentedCount > storedCount) {
      throw new IllegalArgumentException("presentedCount must not exceed storedCount: "
          + "a higher counter is no regression");
    }
    sessionRef = AuditValues.sessionRef(sessionRef);
  }

  @Override
  public SequencedMap<String, String> auditFields() {
    return new AuditValues.Fields()
        .put("subject", subjectId)
        .put("keyRef", keyRef)
        .put("storedCount", storedCount)
        .put("presentedCount", presentedCount)
        .put("sessionRef", sessionRef)
        .build();
  }
}
