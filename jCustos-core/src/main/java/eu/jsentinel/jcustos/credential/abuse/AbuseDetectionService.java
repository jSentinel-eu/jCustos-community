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
package eu.jsentinel.jcustos.credential.abuse;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.Optional;

/**
 * Multi-dimensional abuse detection contract.
 *
 * <h2>Admission flow</h2>
 * <p>Callers ask {@link #admit} <em>before</em> performing the
 * credential operation. The decision says whether the call may
 * proceed, must wait, must hit a step-up check, or must be blocked, and
 * an implementation that limits exactly takes the admitted attempt into
 * account in the same step. Every decision other than
 * {@link AbuseDecision.Block} admits the attempt; from then on the caller
 * reports it back exactly once:</p>
 * <ul>
 *   <li>{@link #complete} with the outcome once the credential operation
 *       has produced one - success or failure. A failure of the check
 *       itself that is no verdict on the credential is still reported as
 *       {@link AttemptOutcome#FAILURE} where input could provoke it, so
 *       that an exception buys no free attempts;</li>
 *   <li>{@link #abandon} when the operation produced no outcome - the
 *       caller refused the attempt after all (a step-up it cannot perform,
 *       another throttle that locked it out) or the check was shed under
 *       load.</li>
 * </ul>
 *
 * <p>Since 00.84.30 (SB02, CWE-367, CWE-362): until then the contract had
 * only {@link #evaluate} before and {@link #recordOutcome} after the
 * operation. {@link #evaluate} only reads the counters, so every request of
 * a concurrent burst that was evaluated before the first outcome arrived saw
 * the same count and was let through: the number of attempts per window was
 * bounded by the concurrency of the server, not by the configured
 * threshold. {@link #evaluate} and {@link #recordOutcome} remain for
 * existing callers and implementations; the defaults of the three new
 * methods map onto them, so an implementation that only has the two old
 * methods keeps working - without exact limits under concurrency. An
 * implementation should override {@link #admit}, {@link #complete} and
 * {@link #abandon} together; a caller uses either the old pair or the new
 * methods for an attempt, never a mixture.</p>
 *
 * <h2>Counters per account and tenant</h2>
 * <p>An implementation keeps the {@link AbuseDimension#USERNAME} counters
 * per tenant: the key of an account is the
 * {@link AbuseAttemptContext#tenant()} together with the user name after
 * canonicalisation, so that failures and successes in one tenant never
 * lock out or clear an account of the same name in another (since
 * 00.84.30, SB04, CWE-653). The {@link AbuseDimension#CLIENT_ADDRESS}
 * counters may span tenants.</p>
 *
 * <h2>Cluster note</h2>
 * <p>The in-memory reference implementation
 * ({@link InMemoryAbuseDetectionService}) keeps state on the JVM heap
 * — multi-node deployments must replace it with a clustered store
 * (Redis, Hazelcast, Postgres) so a coordinated attack cannot dodge
 * the limits by hopping nodes. The Konzept §13 calls this out as a
 * production requirement.</p>
 *
 * <h2>No leak</h2>
 * <p>Decisions stay generic; exact counters and per-dimension
 * specifics never reach the perimeter (CWE-203 / CWE-307).</p>
 */
public interface AbuseDetectionService {

  /**
   * Looks at the counters and says what reaction an attempt would get now,
   * without taking the attempt into account.
   *
   * <p>A read-only peek: it reserves nothing and counts nothing. Two
   * concurrent attempts both see the count before either of them, so a
   * caller that decides on this method and reports through
   * {@link #recordOutcome} is not held to the limits under concurrency.
   * Callers that admit attempts use {@link #admit} instead (since 00.84.30,
   * SB02).</p>
   */
  AbuseDecision evaluate(AbuseAttemptContext context);

  /**
   * Records the outcome of the operation so the counters can update.
   * Successful logins typically reset the per-username failure
   * counter; volume counters (CLIENT_ADDRESS / TENANT / GLOBAL, and
   * the per-username counter of {@code RESET_REQUEST}) keep tracking
   * irrespective of outcome — an accepted reset request is a success
   * and must still count against the account's request budget
   * (JS-SEC-121, CWE-799).
   *
   * <p>The counterpart of {@link #evaluate}. An attempt admitted through
   * {@link #admit} reports through {@link #complete} or {@link #abandon}
   * instead; recording it here as well would count it twice.</p>
   */
  void recordOutcome(AbuseAttemptContext context, AttemptOutcome outcome);

  /**
   * Decides what reaction the caller should apply <em>before</em> running
   * the credential operation and, unless the decision is
   * {@link AbuseDecision.Block}, admits the attempt in the same step.
   *
   * <p>An admitted attempt counts against the limits from this moment until
   * it is reported back through {@link #complete} or {@link #abandon}, so a
   * concurrent burst cannot pass more attempts than the thresholds allow. A
   * {@link AbuseDecision.Block} admits nothing and needs no report. Every
   * other decision - {@link AbuseDecision.Allow}, {@link AbuseDecision.Delay}
   * and {@link AbuseDecision.RequireAdditionalCheck} - must be reported back
   * exactly once, also when the caller refuses the attempt on account of the
   * decision ({@link #abandon}).</p>
   *
   * <p>The default returns {@link #evaluate}: it is <em>not</em> atomic and
   * reserves nothing. It exists so that implementations written before
   * 00.84.30 keep working; they should override it with an atomic decision.</p>
   *
   * @param context the attempt; non-null
   * @return the decision; never {@code null}
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default AbuseDecision admit(AbuseAttemptContext context) {
    return evaluate(context);
  }

  /**
   * Reports the outcome of an attempt that {@link #admit} admitted and gives
   * its admission back.
   *
   * <p>A failure counts against the failure counters; a success clears them
   * unless the threshold for a block was reached while the operation ran - a
   * late success does not lift a block. Volume counters counted the attempt
   * when it was admitted and are not touched again.</p>
   *
   * <p>The default delegates to {@link #recordOutcome}.</p>
   *
   * @param context the attempt, the same instance or an equal one that was
   *                passed to {@link #admit}; non-null
   * @param outcome the outcome of the credential operation; non-null
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default void complete(AbuseAttemptContext context, AttemptOutcome outcome) {
    recordOutcome(context, outcome);
  }

  /**
   * Gives back an attempt that {@link #admit} admitted and that produced no
   * outcome - the caller refused it after all, or the check was shed or
   * unavailable. Nothing is counted for it, and its admission no longer holds
   * a place.
   *
   * <p>The default does nothing, which is correct for an implementation whose
   * {@link #admit} reserves nothing.</p>
   *
   * @param context the attempt, the same instance or an equal one that was
   *                passed to {@link #admit}; non-null
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default void abandon(AbuseAttemptContext context) {
    // Nothing was reserved by the default admit.
  }

  /**
   * The sliding window of the limit this service applies to an attempt type on a dimension, if
   * it knows one.
   *
   * <p>A caller that cannot perform the check an {@link AbuseDecision.RequireAdditionalCheck}
   * demands refuses the attempt and gives it back ({@link #abandon}); nothing is counted for the
   * refusal, so the counter stays at the step-up threshold until its events leave the window.
   * The window is therefore an upper bound on how long such a refusal lasts, and the caller can
   * name it as the time to wait instead of a guess (RF11).</p>
   *
   * <p>The default knows no window and returns an empty {@code Optional}; the caller then falls
   * back on a conservative wait of its own. An implementation that applies configured limits
   * should return the window of the limit it applies.</p>
   *
   * @param attemptType the attempt type; non-null
   * @param dimension   the dimension the decision named; non-null
   * @return the window of the limit, or empty when there is none or it is not known
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  default Optional<Duration> limitWindow(AbuseAttemptType attemptType, AbuseDimension dimension) {
    return Optional.empty();
  }
}
