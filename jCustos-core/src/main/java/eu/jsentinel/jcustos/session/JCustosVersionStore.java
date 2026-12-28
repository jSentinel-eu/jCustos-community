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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Persistent counter store for {@link JCustosVersion} per
 * {@link JCustosVersionKey}. Backs the planned
 * {@code JCustosVersionCheck} interceptor in
 * {@code security-vaadin} and {@code security-rest}: every session
 * captures the subject's version at login time
 * ({@link SessionRecord#securityVersionAtLogin()}); the interceptor
 * compares that snapshot against the subject's <em>current</em>
 * version returned by {@link #current(JCustosVersionKey)} on every
 * request and rejects the session when the two have drifted apart.
 *
 * <p>The API is behaviour-flavoured rather than pure CRUD because
 * the data shape is so narrow (a single non-negative counter):
 * callers either read the current version, atomically bump it, or
 * reset it.
 *
 * <p><strong>The counter only grows (SL054, CWE-613, since 00.87.00).</strong> The drift check
 * compares a snapshot with the current value for equality, so a counter that went back would
 * accept again a snapshot it had refused: after {@code increment, reset} the snapshot
 * {@link JCustosVersion#INITIAL} was current again, after
 * {@code increment, increment, reset, increment} the snapshot {@code 1}. Until 00.87.00
 * {@link #reset} set the counter back to {@link JCustosVersion#INITIAL}; now it raises it like
 * {@link #increment}, which is what a clean state for a subject means: every session and token
 * issued before ends. An administration tool may still call it per subject.
 *
 * <p><strong>Process-scoped stores (SL054).</strong> A store that forgets its counters with the
 * process, such as {@link InMemoryJCustosVersionStore}, starts again at
 * {@link JCustosVersion#INITIAL} after a restart; sessions or tokens that outlive the process in
 * a persistent store would then match a fresh counter. {@link #isProcessScoped()} tells; pair
 * such a store only with sessions and tokens that end with the process.
 *
 * <p>Implementations must be thread-safe; concurrent {@code current}
 * and {@code increment} calls happen on every authority change.
 */
@ExperimentalJCustosApi
public interface JCustosVersionStore {

  /**
   * Returns the current {@link JCustosVersion} associated with
   * {@code key}. Returns {@link JCustosVersion#INITIAL} when the
   * key has never been incremented (i.e. the subject is fresh).
   *
   * @param key tenant + subject; must not be {@code null}
   * @return current version, never {@code null}
   */
  JCustosVersion current(JCustosVersionKey key);

  /**
   * Atomically bumps the version for {@code key} by one and returns
   * the new value. The very first call on a key transitions
   * {@link JCustosVersion#INITIAL} to value {@code 1}.
   *
   * @param key tenant + subject; must not be {@code null}
   * @return the new (post-increment) version
   */
  JCustosVersion increment(JCustosVersionKey key);

  /**
   * Invalidates every snapshot of {@code key} issued so far by raising the version, as
   * {@link #increment(JCustosVersionKey)} does (SL054). The counter never goes back: until
   * 00.87.00 this method set it to {@link JCustosVersion#INITIAL}, which made snapshots that
   * the drift check had refused current again.
   *
   * @param key tenant + subject; must not be {@code null}
   */
  void reset(JCustosVersionKey key);

  /**
   * Whether the store forgets its counters when the process ends (SL054). A process-scoped
   * store starts again at {@link JCustosVersion#INITIAL} after a restart, so it suits only
   * sessions and tokens that end with the process as well.
   *
   * @return {@code true} for a store that keeps its counters in the heap only; the default is
   *     {@code false}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean isProcessScoped() {
    return false;
  }
}
