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

/**
 * An API key was revoked (SL073, CWE-778).
 * <p>
 * Published once per key and only when the revocation took effect - a repeated revocation of a
 * key that is already revoked publishes nothing. In the shipped demo {@code demo-rest} the
 * manual revocation ({@code POST /api/admin/api-keys/revoke}), the revocations that follow the
 * deletion or demotion of an account and those of an account shut by its lifecycle publish it,
 * each with its {@link Reason}. Like {@link ApiKeyIssued} the event carries only the first
 * characters of the key hash, never the plain key or the full hash.
 *
 * @param timestamp     UTC time of the revocation; non-null
 * @param tenant        the tenant the key belongs to; non-blank
 * @param subjectId     the subject the key authenticated; non-blank
 * @param revokedBy     the account that revoked the key, or whose change caused the
 *                      revocation; {@code null} when unknown
 * @param keyHashPrefix the first characters of the key hash; non-blank. A longer value is cut
 *                      to its first {@value ApiKeyIssued#KEY_HASH_PREFIX_LENGTH} characters
 * @param keyName       the human-readable label of the key; {@code null} when unknown, bounded
 *                      by {@link AuditFieldLimits#bound(String)}
 * @param reason        why the key was revoked; non-null
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record ApiKeyRevoked(
    Instant timestamp,
    String tenant,
    String subjectId,
    String revokedBy,
    String keyHashPrefix,
    String keyName,
    Reason reason
) implements AuditEvent {

  /**
   * Why an API key was revoked.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** An administrator revoked the key. */
    MANUAL,
    /** The account the key authenticates was deleted or lost its rights. */
    SUBJECT_REMOVED,
    /** The account that issued the key was deleted or lost the right to issue keys. */
    ISSUER_RIGHTS_LOST,
    /** The account lifecycle shut the account (disabled, locked, compromised). */
    ACCOUNT_SHUT,
    /** The key was revoked right after it was minted, because a concurrent change won. */
    MINT_RACE
  }

  /** Validates the record components. */
  public ApiKeyRevoked {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    tenant = AuditValues.requireNonBlank(tenant, "tenant");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    revokedBy = AuditFieldLimits.bound(AuditValues.blankToNull(revokedBy));
    keyHashPrefix = ApiKeyIssued.requireHashPrefix(keyHashPrefix);
    keyName = AuditFieldLimits.bound(AuditValues.blankToNull(keyName));
    Objects.requireNonNull(reason, "reason must not be null");
  }
}
