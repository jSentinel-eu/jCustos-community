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
package eu.jsentinel.jcustos.persistence.testkit;

import static org.junit.jupiter.api.Assertions.fail;

/**
 * The restart hook of the contract suites (SB90, CWE-613, CWE-636):
 * {@code reopen(store)} and {@code processScoped()} of
 * {@link RefreshTokenFamilyStoreContract}, and since 00.87.00 (SL199) of every contract of a
 * store that keeps security state.
 *
 * <p>Until 00.84.x the default of {@code reopen} returned the store itself, so a
 * binding that forgot to override it got green restart tests that restarted
 * nothing. A binding now has to say what a restart means for its store: a
 * durable store overrides {@code reopen} and returns a new instance over the same
 * storage; a store that lives as long as its process overrides
 * {@code processScoped()} to return {@code true}. A restart test of a binding that
 * does neither fails with {@link #UNDECLARED}.</p>
 *
 * @since 00.85.00
 */
final class StoreRestart {

  /** The failure of a restart test whose binding declared neither a restart nor a process-scoped store. */
  static final String UNDECLARED = "SB90: reopen(store) returned the store under test itself, so"
      + " the restart test would restart nothing - override reopen(store) for a durable store"
      + " (close it and return a new instance over the same storage), or processScoped() to"
      + " return true for a store that lives as long as its process";

  /**
   * Why a test that needs a second client of a shared backend is aborted when
   * {@code secondNodeStore(store)} returned {@code store} itself (SL199, since 00.87.00).
   */
  static final String NOT_SHARED_BACKEND = "not a shared backend: secondNodeStore(store) returned"
      + " the store under test itself, so the two-node tests prove atomicity within one instance"
      + " only - override secondNodeStore(store) with a second client of the same backend";

  private StoreRestart() {
  }

  /**
   * The store a restart test reads from after the "restart".
   *
   * @param before        the store the test wrote to
   * @param after         what the binding's {@code reopen(before)} returned
   * @param processScoped what the binding's {@code processScoped()} returned
   * @param <S>           the store type
   * @return {@code after}
   */
  static <S> S requireRestarted(S before, S after, boolean processScoped) {
    if (after == null) {
      return fail("reopen(store) returned null; " + UNDECLARED);
    }
    if (after == before && !processScoped) {
      return fail(UNDECLARED);
    }
    return after;
  }
}
