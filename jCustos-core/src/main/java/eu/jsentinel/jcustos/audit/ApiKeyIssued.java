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
 * An API key was issued (SL073, CWE-778).
 * <p>
 * Published by the code that mints a key - in the shipped demo {@code demo-rest}, the handler
 * of {@code POST /api/admin/api-keys} - once the key record is stored. Until 00.87.00 only
 * {@link ApiKeyUsed} and {@link ApiKeyDenied} existed; the issue of a long-lived credential left
 * no event that named its subject, its issuer, its scopes and its expiry, so a monitor watching
 * for new credentials had nothing to react to.
 * <p>
 * The event never carries the plain key or the full key hash: the key is identified by the
 * first {@value #KEY_HASH_PREFIX_LENGTH} characters of its hash ({@link #hashPrefixOf(String)}),
 * enough to match it against an inventory or an {@link ApiKeyUsed} event, not enough to present
 * it to a revocation endpoint that expects the full hash.
 *
 * @param timestamp     UTC time of the issue; non-null
 * @param tenant        the tenant the key belongs to; non-blank
 * @param subjectId     the subject the key authenticates; non-blank
 * @param issuedBy      the account that issued the key; {@code null} when unknown
 * @param keyHashPrefix the first characters of the key hash; non-blank. A longer value - the
 *                      full hash passed by mistake - is cut to its first
 *                      {@value #KEY_HASH_PREFIX_LENGTH} characters
 * @param keyName       the human-readable label of the key; non-blank, bounded by
 *                      {@link AuditFieldLimits#bound(String)}
 * @param scopes        the scopes of the key, sorted and separated by a single space; empty
 *                      when the key carries none; non-null, bounded
 * @param expiresAt     the expiry of the key; {@code null} for a key without expiry
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record ApiKeyIssued(
    Instant timestamp,
    String tenant,
    String subjectId,
    String issuedBy,
    String keyHashPrefix,
    String keyName,
    String scopes,
    Instant expiresAt
) implements AuditEvent {

  /** Number of characters of the key hash an API-key audit event carries. */
  public static final int KEY_HASH_PREFIX_LENGTH = 8;

  /** Validates the record components. */
  public ApiKeyIssued {
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    tenant = AuditValues.requireNonBlank(tenant, "tenant");
    subjectId = AuditValues.requireNonBlank(subjectId, "subjectId");
    issuedBy = AuditFieldLimits.bound(AuditValues.blankToNull(issuedBy));
    keyHashPrefix = requireHashPrefix(keyHashPrefix);
    keyName = AuditFieldLimits.bound(AuditValues.requireNonBlank(keyName, "keyName"));
    scopes = AuditFieldLimits.bound(Objects.requireNonNull(scopes, "scopes must not be null"));
  }

  /**
   * The part of a key hash an API-key audit event carries: its first
   * {@value #KEY_HASH_PREFIX_LENGTH} characters, or the whole value when it is shorter.
   *
   * @param keyHash the hash of the key; non-blank
   * @return the prefix, never {@code null}
   */
  public static String hashPrefixOf(String keyHash) {
    AuditValues.requireNonBlank(keyHash, "keyHash");
    return keyHash.length() <= KEY_HASH_PREFIX_LENGTH
        ? keyHash : keyHash.substring(0, KEY_HASH_PREFIX_LENGTH);
  }

  /**
   * Cuts a value down to a prefix: a full hash passed by mistake never reaches the audit trail,
   * and an event about a key revocation is never lost over the length of its identifier.
   */
  static String requireHashPrefix(String value) {
    AuditValues.requireNonBlank(value, "keyHashPrefix");
    return hashPrefixOf(value);
  }
}
