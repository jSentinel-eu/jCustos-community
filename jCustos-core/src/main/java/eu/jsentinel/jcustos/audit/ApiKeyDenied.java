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

import static java.util.Objects.requireNonNull;

/**
 * Emitted when an API-key authentication was refused — unknown
 * key, expired, revoked, in a foreign tenant, or of an inactive account.
 * <p>
 * {@code subjectId} can be empty when the key was unknown: there
 * is no subject to attribute the rejection to. Audit consumers
 * should pivot on {@link #reason()} rather than {@code subjectId}.
 *
 * <p><strong>Bundled (SL011, since 00.87.00, CWE-779, CWE-400).</strong> An unknown key needs no
 * authentication, so before 00.87.00 every request with a made-up key added one event, at the
 * attacker's pace. {@code ApiKeyAuthenticationService} now publishes at most one event per reason,
 * key and {@code RefusalAuditThrottle.INTERVAL} - an unknown key is counted under the client
 * address the adapter passes, every other reason under the key hash - and {@link #refusalCount()}
 * records how many refusals the event stands for. <strong>Sum {@code refusalCount()} instead of
 * counting events.</strong> An event that stands for more than one refusal of unknown keys - a
 * bundle of the requests from one client address, or the aggregate of the keys beyond the bound
 * of the throttle - carries {@value #UNATTRIBUTED_KEY_HASH} as {@link #keyHash()} and an empty
 * {@link #subjectId()}: the hash of any one of those keys would name a key the other refusals did
 * not present. A bundle of a known key carries its hash and its subject.</p>
 *
 * <p><strong>A single refusal keeps the shape of 00.86.00.</strong> The component
 * {@link #refusals()} is {@code null} for an event of one refusal - the constructor stores
 * {@code 1} as {@code null} - and carries the count only for a bundle of two or more. A
 * reflective rendering that leaves out {@code null} components, such as the payload of the
 * enterprise audit chain, therefore renders a single refusal exactly as an {@code ApiKeyDenied}
 * written before 00.87.00, and an event stored before the upgrade and read back without the
 * component compares equal to its chained bytes. Read the count through {@link #refusalCount()},
 * which answers {@code 1} for {@code null}.</p>
 *
 * @param timestamp UTC denial time; non-null
 * @param subjectId subject the key would have authenticated, or
 *                  empty when the key was unknown; may be empty
 * @param keyHash   hash of the rejected key, or {@value #UNATTRIBUTED_KEY_HASH} for an event
 *                  that stands for the refusals of several unknown keys; non-blank
 * @param reason    short denial reason ({@code "Unknown"},
 *                  {@code "Expired"}, {@code "Revoked"},
 *                  {@code "ForeignTenant"}, {@code "AccountInactive"}); non-blank
 * @param refusals  refusals the event stands for when there are two or more, {@code null} for a
 *                  single refusal; {@code 1} is stored as {@code null}, below one is refused
 *                  (since 00.87.00)
 */
public record ApiKeyDenied(
    Instant timestamp,
    String subjectId,
    String keyHash,
    String reason,
    Integer refusals
) implements AuditEvent {

  /**
   * {@link #keyHash()} of an event that stands for the refusals of several keys (SL011).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String UNATTRIBUTED_KEY_HASH = "-";

  /** Validates the record components and stores a single refusal as {@code null}. */
  public ApiKeyDenied {
    requireNonNull(timestamp, "timestamp must not be null");
    subjectId = subjectId == null ? "" : subjectId;
    if (keyHash == null || keyHash.isBlank()) {
      throw new IllegalArgumentException("keyHash must not be blank");
    }
    if (reason == null || reason.isBlank()) {
      throw new IllegalArgumentException("reason must not be blank");
    }
    if (refusals != null && refusals < 1) {
      throw new IllegalArgumentException("refusals must be >= 1, was " + refusals);
    }
    // SL011: one refusal keeps the payload of 00.86.00 - no component, see the class description
    refusals = refusals == null || refusals == 1 ? null : refusals;
  }

  /**
   * A single refusal - the shape before 00.87.00.
   *
   * @param timestamp UTC denial time; non-null
   * @param subjectId subject the key would have authenticated; may be empty
   * @param keyHash   hash of the rejected key; non-blank
   * @param reason    short denial reason; non-blank
   */
  public ApiKeyDenied(Instant timestamp, String subjectId, String keyHash, String reason) {
    this(timestamp, subjectId, keyHash, reason, null);
  }

  /**
   * The number of refusals the event stands for (SL011): {@link #refusals()}, or {@code 1} when it
   * is {@code null} - a single refusal, and every event written before 00.87.00.
   *
   * @return at least one
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int refusalCount() {
    return refusals == null ? 1 : refusals;
  }
}
