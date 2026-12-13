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
package eu.jsentinel.jcustos.credential.token.single;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The checks every {@link SingleUseTokenStore} implementation shares (ER07-B), so that the
 * in-memory and the persistent stores refuse the same malformed input in the same way.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SingleUseTokenRecords {

  private SingleUseTokenRecords() {
  }

  /**
   * The next state of {@code current}: a copy in {@code target} with the version increased by
   * one, checked to keep every identifying component.
   *
   * @param current the stored record; non-null
   * @param target  the new state; non-null
   * @param <R>     the record type
   * @return the copy
   * @throws IllegalStateException when the record type's {@code withState} returns a record that
   *                               differs in more than state and version
   */
  public static <R extends SingleUseTokenRecord<R>> R transition(R current, SingleUseState target) {
    Objects.requireNonNull(current, "current");
    Objects.requireNonNull(target, "target");
    R next = current.withState(target, current.version() + 1);
    if (next == null
        || next.state() != target
        || next.version() != current.version() + 1
        || !next.purpose().equals(current.purpose())
        || !next.owner().equals(current.owner())
        || !next.lookupKey().equals(current.lookupKey())
        || !next.issuedAt().equals(current.issuedAt())
        || !next.expiresAt().equals(current.expiresAt())) {
      throw new IllegalStateException(current.getClass().getName()
          + ".withState must change state and version only");
    }
    return next;
  }

  /**
   * Checks the arguments of {@link SingleUseTokenStore#issueReplacingOpen}: at least one record,
   * every record {@link SingleUseState#OPEN}, owned by {@code owner}, of one purpose, not yet
   * expired at {@code now}, with lookup keys that are distinct among themselves.
   *
   * @param owner the owner the records are issued for; non-null
   * @param fresh the records to store; non-null, non-empty
   * @param now   the issue time; non-null
   * @param <R>   the record type
   * @return the common purpose of the records
   * @throws NullPointerException     for a {@code null} argument or element
   * @throws IllegalArgumentException for records that cannot be issued
   */
  public static <R extends SingleUseTokenRecord<R>> TokenPurpose requireIssuable(
      TokenOwner owner, List<R> fresh, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(fresh, "fresh");
    Objects.requireNonNull(now, "now");
    if (fresh.isEmpty()) {
      throw new IllegalArgumentException("fresh must hold at least one record");
    }
    TokenPurpose purpose = Objects.requireNonNull(fresh.getFirst(), "fresh record").purpose();
    Set<String> keys = new HashSet<>();
    for (R record : fresh) {
      Objects.requireNonNull(record, "fresh record");
      if (!record.purpose().equals(purpose)) {
        throw new IllegalArgumentException("fresh records must share one purpose");
      }
      if (!record.owner().equals(owner)) {
        throw new IllegalArgumentException("fresh records must belong to the owner");
      }
      if (record.state() != SingleUseState.OPEN) {
        throw new IllegalArgumentException("fresh records must be OPEN");
      }
      if (record.isExpiredAt(now)) {
        throw new IllegalArgumentException("fresh records must not be expired at issue");
      }
      if (!keys.add(record.lookupKey())) {
        throw new IllegalArgumentException("fresh records must have distinct lookup keys");
      }
    }
    return purpose;
  }
}
