package eu.jsentinel.jcustos.events.sequence;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;

import java.util.Optional;

/**
 * Sequence store (Konzept §652): tracks the last accepted monotone sequence per
 * {@code tenantId + producerId}, so a consumer can detect gaps, repeats and
 * roll-backs.
 *
 * <p>Monotone means (SC104, since 00.87.00): the consume path never lowers the
 * stored high-water mark — {@link #compareAndAdvance} refuses a
 * {@code newSequence} below {@code expectedLast}. Only three named operations
 * may set a scope back: {@link #compareAndSetBack} and {@link #compareAndClear},
 * which take back a commit the {@code ConsumePipeline} could not complete
 * (SC028), and the operator paths {@link #updateSequence} and
 * {@link #resetSequence} (re-synchronisation, JS-SEC-108).</p>
 *
 * <p>The three mutating operations {@link #reserveNext}, {@link #compareAndAdvance}
 * and {@link #releaseReservation} must each be atomic per scope and have no
 * {@code default}: every implementation states how it makes them indivisible.
 * Every implementation must also pass {@code SequenceStoreContract} from
 * {@code jCustos-events-testkit} — implement that interface in a test class
 * whose {@code newSequenceStore()} returns a fresh store. The shipped
 * {@link InMemorySequenceStore} and the Eclipse-Store store of the enterprise
 * edition do both.</p>
 *
 * <p>Capacity (SL160, CWE-770, since 00.87.00): the tenant of a scope is text
 * the signer of an envelope chooses, so implementations have to bound the
 * number of scopes they hold. A full store refuses a <em>new</em> scope —
 * {@link #compareAndAdvance} answers {@code false}, {@link #reserveNext} and
 * {@link #updateSequence} throw — and keeps serving the scopes it holds. It
 * must not evict a scope to make room: an evicted scope accepts its first
 * sequence again, which reopens envelopes it had already consumed to replay.
 * The shipped stores hold at most
 * {@code CapacityBound.DEFAULT_MAX_ENTRIES} scopes unless configured
 * otherwise.</p>
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public interface JCustosEventSequenceStore {

  /**
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @return the last accepted sequence for the scope, if any
   */
  Optional<EventSequence> lastSequence(TenantId tenantId, EventProducerId producerId);

  /**
   * Atomically updates the last accepted sequence for the scope.
   *
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @param sequence the new last-accepted sequence
   */
  void updateSequence(TenantId tenantId, EventProducerId producerId, EventSequence sequence);

  /**
   * Atomically reserves and returns the next sequence for the scope: reads the
   * current last sequence, advances it ({@link EventSequence#next()}, or
   * {@link EventSequence#FIRST} for a fresh scope), persists it and returns the
   * reserved value.
   *
   * <p>Implementations <strong>must</strong> perform the read, the advance and
   * the write as one indivisible step, so a reserved sequence is always
   * scope-unique even when several threads publish for the same
   * {@code (tenant, producer)} (R011). Composing {@link #lastSequence} and
   * {@link #updateSequence} does <strong>not</strong> meet this contract: two
   * threads can read the same last value and reserve the same next one.
   * {@code SequenceStoreContract} in {@code jCustos-events-testkit} checks the
   * contract under contention.</p>
   *
   * <p>Abstract since 00.87.00 (ER60): the former non-atomic {@code default}
   * let a store that implemented only {@link #lastSequence} and
   * {@link #updateSequence} compile and silently reopen the lost-update race.</p>
   *
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @return the freshly reserved, scope-unique next sequence
   * @since 00.75.20
   */
  EventSequence reserveNext(TenantId tenantId, EventProducerId producerId);

  /**
   * Atomically advances the last accepted sequence from {@code expectedLast} to
   * {@code newSequence} for the scope — the <em>consume-side</em> counterpart to
   * {@link #reserveNext}. If the current last sequence still equals
   * {@code expectedLast}, it is replaced by {@code newSequence} and {@code true}
   * is returned; otherwise (another thread advanced it in between) nothing is
   * changed and {@code false} is returned.
   *
   * <p>A consumer reads {@link #lastSequence}, validates the inbound sequence
   * against that observed value, then calls this method passing the same
   * observed value as {@code expectedLast}. A {@code false} result means the
   * read-validate-commit lost a race and the inbound envelope must be rejected
   * (R016, V00.76.10): there is no lost update, and the per-producer
   * monotonicity guarantee holds even when distinct envelopes claim the same
   * sequence concurrently.</p>
   *
   * <p>Implementations <strong>must</strong> perform the compare and the write
   * as one indivisible step; a separate {@link #lastSequence} read followed by
   * {@link #updateSequence} does not meet this contract. Abstract since
   * 00.87.00 (ER60), like {@link #reserveNext}.</p>
   *
   * <p>Never lowers (SC104, since 00.87.00): {@code newSequence} must be greater
   * than or equal to {@code expectedLast}. A smaller value is a programming
   * error of the caller; implementations <strong>must</strong> refuse it with
   * an {@link IllegalArgumentException} before the compare, leaving the scope
   * unchanged, whatever its current value. Passing {@code expectedLast} itself
   * is a compare-and-set without a change — the {@code ConsumePipeline} commits
   * an accepted repeat or roll-back that way, so the commit still loses to a
   * concurrent advance. Up to 00.86 the stores accepted any value, and an
   * envelope accepted under {@link SequenceViolationStrategy#ACCEPT_WITH_WARNING}
   * could lower the high-water mark, so that later repeats passed as in order.
   * A store of another vendor has to enforce the rule itself;
   * {@code SequenceStoreContract.compareAndAdvanceNeverLowers} checks it.</p>
   *
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @param expectedLast the last sequence the caller observed ({@code empty} for a fresh scope)
   * @param newSequence the sequence to advance to; not below {@code expectedLast}
   * @return {@code true} iff the advance was applied atomically
   * @throws NullPointerException if {@code expectedLast} or {@code newSequence} is {@code null}
   * @throws IllegalArgumentException if {@code newSequence} is below
   *     {@code expectedLast} (since 00.87.00, SC104)
   * @since 00.76.10
   */
  boolean compareAndAdvance(TenantId tenantId, EventProducerId producerId,
      Optional<EventSequence> expectedLast, EventSequence newSequence);

  /**
   * Atomically sets the last sequence of the scope back from
   * {@code expectedCurrent} to {@code restored}, provided the scope still
   * holds {@code expectedCurrent} (SC104, SC028). If it does, the value is
   * replaced and {@code true} is returned; otherwise nothing is changed and
   * {@code false} is returned.
   *
   * <p>This is the consume-side undo of a {@link #compareAndAdvance} on an
   * established scope, which the {@code ConsumePipeline} takes back when the
   * envelope it has just accepted could not be marked seen or stored; the undo
   * of the first commit of a fresh scope is {@link #compareAndClear}. It is a
   * method of its own because {@link #compareAndAdvance} never lowers.
   *
   * <p>Implementations <strong>must</strong> perform the compare and the write
   * as one indivisible step. The {@code default} changes nothing and answers
   * {@code false} — "not supported" — like {@link #compareAndClear}; with such
   * a store the pipeline leaves the sequence where the commit moved it, and
   * the envelope whose storing failed stays lost (it is logged and counted).
   * There is deliberately no non-atomic {@code default} (ER60). The shipped
   * stores override it, and {@code SequenceStoreContract} checks it.
   *
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @param expectedCurrent the sequence the scope must still hold
   * @param restored the sequence to set the scope back to; not above
   *     {@code expectedCurrent}
   * @return {@code true} iff the scope was set back
   * @throws NullPointerException if {@code expectedCurrent} or {@code restored} is {@code null}
   * @throws IllegalArgumentException if {@code restored} is above
   *     {@code expectedCurrent}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean compareAndSetBack(TenantId tenantId, EventProducerId producerId,
      EventSequence expectedCurrent, EventSequence restored) {
    return false;
  }

  /**
   * Hands a reserved sequence back — the <em>publish-side</em> undo of
   * {@link #reserveNext} for a publish that failed after the reservation and
   * never produced an envelope (JS-SEC-108). Without it every such failure
   * leaves a hole in the producer's sequence, and a strict consumer rejects
   * everything behind a hole.
   *
   * <p>The reservation is only handed back while {@code reserved} is still the
   * last sequence of the scope. If another publish reserved a later sequence in
   * the meantime nothing is changed and {@code false} is returned — the hole
   * stays, because that later sequence may already be on its way. Handing back
   * {@link EventSequence#FIRST} leaves the scope fresh, so the next
   * {@link #reserveNext} returns {@code FIRST} again.
   *
   * <p>Implementations <strong>must</strong> perform the compare and the
   * hand-back as one indivisible step: between a separate read and write
   * another publisher could reserve the next number, which the hand-back would
   * then reissue. Abstract since 00.87.00 (ER60), like {@link #reserveNext}.
   *
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @param reserved the sequence {@link #reserveNext} returned
   * @return {@code true} iff the reservation was handed back
   * @throws NullPointerException if {@code reserved} is {@code null}
   * @since 00.84.00
   */
  boolean releaseReservation(TenantId tenantId, EventProducerId producerId,
      EventSequence reserved);

  /**
   * Atomically returns a scope to its fresh state — no last sequence at all —
   * provided its last sequence is still {@code expectedLast} (SC028). If it is,
   * the entry of the scope is removed and {@code true} is returned; otherwise
   * nothing is changed and {@code false} is returned.
   *
   * <p>This is the consume-side undo of the first
   * {@link #compareAndAdvance} of a fresh scope, which the
   * {@code ConsumePipeline} takes back when the envelope it has just accepted
   * could not be stored. Storing the value {@code 0} instead would not do: a
   * {@link SequenceValidator} accepts a first envelope up to its
   * {@code maxInitialSequence} only in a scope without a last sequence, and
   * expects {@link EventSequence#FIRST} after a stored {@code 0} — the
   * producer's retry, and everything after it, would be refused.
   *
   * <p>Implementations <strong>must</strong> perform the compare and the
   * removal as one indivisible step. The {@code default} changes nothing and
   * answers {@code false} — "not supported" — so a store written against an
   * earlier release keeps compiling; with such a store the pipeline leaves the
   * sequence where the commit moved it, and the envelope whose storing failed
   * stays lost (it is logged and counted). There is deliberately no
   * non-atomic {@code default} (ER60). The shipped stores override it, and
   * {@code SequenceStoreContract} checks it.
   *
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @param expectedLast the last sequence the scope must still hold
   * @return {@code true} iff the scope was returned to its fresh state
   * @throws NullPointerException if {@code expectedLast} is {@code null}
   * @since 00.87.00
   */
  default boolean compareAndClear(TenantId tenantId, EventProducerId producerId,
      EventSequence expectedLast) {
    return false;
  }

  /**
   * Administrative reset of a scope (JS-SEC-105, JS-SEC-108): afterwards the
   * scope expects {@link EventSequence#FIRST} again. This is the operator's
   * way out of a scope whose stored sequence can no longer be met — a
   * poisoned or corrupted value, or a producer that restarted its counter. To
   * re-synchronise a consumer with a <em>running</em> producer instead, write
   * the last sequence known to be processed with {@link #updateSequence}.
   *
   * <p>Never call this from the consume path: resetting a scope deliberately
   * gives up the replay and loss detection the sequence provides for
   * everything sent before the reset.
   *
   * <p>The {@code default} implementation stores the sequence {@code 0}, which
   * every implementation can express and which makes {@code FIRST} the next
   * expected value. Stores that can drop the entry override it.
   *
   * @param tenantId the tenant scope
   * @param producerId the producer scope
   * @since 00.84.00
   */
  default void resetSequence(TenantId tenantId, EventProducerId producerId) {
    updateSequence(tenantId, producerId, EventSequence.of(0L));
  }
}
