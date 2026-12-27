package eu.jsentinel.jcustos.events.testkit;

/*-
 * #%L
 * jCustos Events — Contract testkit
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The bound declaration of {@link DeadLetterStoreContract} (SL157, CWE-770) —
 * the counterpart of {@code StoreBound} in {@code jCustos-persistence-testkit}
 * (SB89), which is not visible here.
 *
 * <p>A binding has to say whether its store is bounded. The default of
 * {@link DeadLetterStoreContract#newBoundedStore(int, long)} fails the bound
 * tests with {@link #UNDECLARED}; a binding that returns
 * {@code Optional.empty()} has declared its store unbounded, and the bound
 * tests are skipped with {@link #DECLARED_UNBOUNDED}.</p>
 *
 * @since 00.87.00
 */
final class DeadLetterStoreBound {

  /** The failure of a bound test whose binding kept the default of the hook. */
  static final String UNDECLARED = "SL157: the binding does not say whether the dead-letter store"
      + " under test is bounded - override newBoundedStore(int, long): return a store of the kind"
      + " under test that holds at most the given number and volume of open records, or"
      + " Optional.empty() for a store without a bound (newDeadLetterStore(int) is no longer"
      + " consulted)";

  /** The reason a bound test is skipped for a binding that declared its store unbounded. */
  static final String DECLARED_UNBOUNDED =
      "dead-letter store declared unbounded via newBoundedStore(int, long)";

  private DeadLetterStoreBound() {
  }

  /**
   * The default body of the hook: fails the bound test that asked for the store.
   *
   * @param <S> the store type
   * @return never returns
   */
  static <S> Optional<S> undeclared() {
    return fail(UNDECLARED);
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
      return fail("newBoundedStore(int, long) returned null; " + UNDECLARED);
    }
    assumeTrue(bounded.isPresent(), DECLARED_UNBOUNDED);
    return bounded.get();
  }
}
