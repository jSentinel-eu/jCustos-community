/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.password.limiter;

import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;

import java.util.Objects;
import java.util.Optional;

/**
 * Bounds the KDF invocations that may run concurrently - by number and,
 * for implementations that override {@link #acquire(ResourceEstimate)}, by
 * the working memory they hold (SB21, CWE-400, CWE-770).
 *
 * <p>The limiter applies uniformly to the real and dummy verification
 * paths. A refusal is load shedding, not a verdict: the verification
 * pipeline reports it as {@code TEMPORARILY_UNAVAILABLE} with the internal
 * event {@code VERIFICATION_REJECTED_KDF_LIMIT} (JS-SEC-126), never as a
 * wrong password.</p>
 *
 * <p><strong>Memory awareness.</strong> The pipeline acquires through
 * {@link #acquire(ResourceEstimate)} with the estimate of the derivation it
 * is about to run. The default implementation of that method ignores the
 * estimate and falls back to {@link #acquire()}, so an implementation that
 * only overrides {@code acquire()} keeps working but is <em>not</em>
 * memory-aware: its bound remains a count of invocations, and a memory-hard
 * algorithm can still exhaust the heap below it.
 * {@link SemaphoreKdfExecutionLimiter} overrides both.</p>
 */
public interface KdfExecutionLimiter {

  /**
   * Tries to acquire a KDF permit for a derivation of unknown cost. Blocks
   * up to {@link KdfResourceBudget#maxWait()} before giving up. A
   * memory-aware implementation treats this like
   * {@code acquire(ResourceEstimate.UNKNOWN)}.
   *
   * @return an {@link Lease} that must be released, or
   *         {@link Optional#empty()} when the limiter refused
   */
  Optional<Lease> acquire();

  /**
   * Tries to acquire a KDF permit for a derivation with the given estimated
   * cost. A memory-aware implementation weighs the permit by
   * {@link ResourceEstimate#estimatedMemoryBytes()}; the default ignores the
   * estimate and delegates to {@link #acquire()} (not memory-aware).
   *
   * @param estimate the estimated cost of the derivation the permit covers
   * @return an {@link Lease} that must be released, or
   *         {@link Optional#empty()} when the limiter refused
   * @since 00.84.30
   */
  default Optional<Lease> acquire(ResourceEstimate estimate) {
    Objects.requireNonNull(estimate, "estimate");
    return acquire();
  }

  /**
   * Permit handle. Always closed with try-with-resources.
   */
  interface Lease extends AutoCloseable {
    @Override
    void close();
  }
}
