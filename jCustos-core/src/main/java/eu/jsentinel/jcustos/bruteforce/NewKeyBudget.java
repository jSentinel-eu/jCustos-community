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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.BoundedAttemptTable;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * SL012 (CWE-307, CWE-770): the budget of new counter keys one client address may create in an
 * in-memory login table within one failure window.
 *
 * <p>The keys of the login tables are user names an attacker chooses freely. A single address
 * that sends {@code maxEntries} failed logins with throwaway names used to turn a whole table
 * over and, with it, push out the counters of other accounts that were one failure short of their
 * lockout. The budget caps what one address may add: a quarter of the table, at least
 * {@value #MIN_BUDGET} keys, per address bucket and window. An IPv6 address is counted on its
 * prefix ({@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH} bits unless the address counter
 * names another length), so that a host cannot pick a fresh source address for every request. A
 * key that already exists costs nothing, so a returning user is never refused by the budget, and
 * an attempt without a client address is not charged: it has no address to count against.</p>
 *
 * <p>When the budget of an address is used up, an attempt that would create a new key is refused
 * until the window of the address ends - a temporary lockout of new names from that address,
 * audited under {@link LoginAttemptPolicy#AUDIT_SCOPE_NEW_KEY_BUDGET}. The budget is generous on
 * purpose; a large number of legitimate users behind one NAT address reach it only with a small
 * table.</p>
 *
 * <p>The budgets live in a {@link BoundedAttemptTable} of the same bound as the table they guard.
 * An exhausted budget is protected until its window ends, so a flood of further addresses cannot
 * evict it and hand the address a fresh budget. Not thread-safe; the owner serialises access.</p>
 */
final class NewKeyBudget {

  /** The smallest budget, whatever the table bound. */
  static final int MIN_BUDGET = 16;

  /** The share of the table one address may fill: one in {@value}. */
  static final int TABLE_SHARE = 4;

  private static final class Window {
    private int used;
    private Instant endsAt;
  }

  private final int budget;
  private final int ipv6PrefixLength;
  private final BoundedAttemptTable<String, Window> byAddress;

  /**
   * @param maxEntries       bound of the table the budget guards; positive
   * @param ipv6PrefixLength bits of an IPv6 address that identify its bucket
   */
  NewKeyBudget(int maxEntries, int ipv6PrefixLength) {
    this.budget = budgetFor(maxEntries);
    this.ipv6PrefixLength = ipv6PrefixLength;
    this.byAddress = new BoundedAttemptTable<>(maxEntries, null);
  }

  /**
   * @param maxEntries bound of the guarded table
   * @return the number of new keys one address may create per window
   */
  static int budgetFor(int maxEntries) {
    return Math.max(MIN_BUDGET, maxEntries / TABLE_SHARE);
  }

  /** @return the number of new keys one address may create per window */
  int budget() {
    return budget;
  }

  /**
   * @param clientAddress the client address of an attempt, or {@code null}
   * @return the bucket the address is counted on, or {@code null} for an attempt without one
   */
  String bucketOf(String clientAddress) {
    return clientAddress == null || clientAddress.isBlank()
        ? null
        : AddressBucket.of(clientAddress, ipv6PrefixLength);
  }

  /**
   * Whether {@code bucket} may create one more key at {@code now}.
   *
   * @param bucket the address bucket, or {@code null} for an attempt without an address
   * @return the instant the budget of the address renews, when it is used up; empty when the key
   *         may be created
   */
  Optional<Instant> refusedUntil(String bucket, Instant now) {
    if (bucket == null) {
      return Optional.empty();
    }
    Window window = byAddress.get(bucket, now);
    if (window != null && window.used >= budget && now.isBefore(window.endsAt)) {
      return Optional.of(window.endsAt);
    }
    if (window == null && !byAddress.hasRoomFor(bucket, now)) {
      // every tracked address has used up its budget: no address may start a new one
      return Optional.of(byAddress.earliestProtectionEnd().orElse(now));
    }
    return Optional.empty();
  }

  /**
   * Counts one new key against {@code bucket}; the window starts with the first key.
   *
   * @param bucket the address bucket, or {@code null} - then nothing is counted
   * @param window the failure window of the counter the key belongs to; positive
   */
  void charge(String bucket, Instant now, Duration window) {
    if (bucket == null) {
      return;
    }
    requireNonNull(window, "window");
    Window state = byAddress.get(bucket, now);
    if (state == null || !now.isBefore(state.endsAt)) {
      state = new Window();
      state.endsAt = now.plus(window);
    }
    state.used++;
    byAddress.put(bucket, state, state.endsAt, state.used >= budget ? state.endsAt : null, now);
  }
}
