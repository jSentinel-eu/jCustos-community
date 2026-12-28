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

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The capacity hooks of the contract suites (SB89, CWE-307, CWE-613, CWE-770):
 * {@code newBoundedStore(int)} of {@link LoginAttemptStoreContract},
 * {@link SessionStoreContract} and {@link RateLimitStoreContract}, and
 * {@code newBoundedRegistry(int, int)} of {@link SessionRegistryContract} (SC074, since 00.87.00).
 *
 * <p>A binding has to say whether its store is bounded. Until 00.84.x the hook
 * of {@code RateLimitStoreContract} returned an empty {@code Optional} by
 * default, so a bounded third-party store that left it alone skipped the
 * capacity test without a trace and still came out green. The default of each
 * hook now fails the capacity tests with {@link #UNDECLARED}; a binding that
 * returns {@code Optional.empty()} has declared its store unbounded, and the
 * capacity tests are skipped with {@link #DECLARED_UNBOUNDED}.</p>
 *
 * @since 00.85.00
 */
final class StoreBound {

  /** The failure of a capacity test whose binding kept the default of the hook. */
  static final String UNDECLARED = "SB89: the binding does not say whether the store under test is"
      + " bounded - override newBoundedStore(int): return a store of the kind under test that"
      + " holds at most the given number of entries, or Optional.empty() for a store without a"
      + " bound";

  /** The reason a capacity test is skipped for a binding that declared its store unbounded. */
  static final String DECLARED_UNBOUNDED = "store declared unbounded via newBoundedStore(int)";

  /**
   * The failure of {@code AtomicLoginAttemptStoreContract#liveLockoutSurvivesAKeySpray} when a
   * full store refuses a new key although it holds unlocked counters it could evict.
   */
  static final String UNLOCKED_KEYS_MAKE_ROOM = "a full store must admit a new key by evicting"
      + " an unlocked counter, not refuse it - only a store full of entries it must not evict may"
      + " refuse";

  /**
   * SC074: the failure of a capacity test of {@link SessionRegistryContract} whose binding kept
   * the default of its hook.
   */
  static final String UNDECLARED_REGISTRY = "SB89: the binding does not say whether the session"
      + " registry under test is bounded - override newBoundedRegistry(int, int): return a"
      + " registry of the kind under test that holds at most the given number of sessions in all"
      + " and per subject, or Optional.empty() for a registry without a bound";

  private StoreBound() {
  }

  /**
   * The default body of every {@code newBoundedStore(int)} hook: fails the capacity test that
   * asked for the store.
   *
   * @param <S> the store type
   * @return never returns
   */
  static <S> Optional<S> undeclared() {
    return fail(UNDECLARED);
  }

  /**
   * SC074: the default body of {@code SessionRegistryContract#newBoundedRegistry(int, int)}.
   *
   * @param <S> the registry type
   * @return never returns
   */
  static <S> Optional<S> undeclaredRegistry() {
    return fail(UNDECLARED_REGISTRY);
  }

  /**
   * The bounded store a binding returned, or a skipped test when it declared its store unbounded.
   *
   * @param bounded what the hook returned
   * @param <S>     the store type
   * @return the bounded store
   */
  static <S> S requireBounded(Optional<S> bounded) {
    if (bounded == null) {
      return fail("newBoundedStore(int) returned null; " + UNDECLARED);
    }
    assumeTrue(bounded.isPresent(), DECLARED_UNBOUNDED);
    return bounded.get();
  }
}
