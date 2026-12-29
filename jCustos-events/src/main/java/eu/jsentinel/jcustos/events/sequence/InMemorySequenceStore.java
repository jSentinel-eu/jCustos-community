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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * In-memory {@link JCustosEventSequenceStore}. The per-scope counter is held
 * in a {@link ConcurrentHashMap}; updates are atomic per
 * {@code (tenantId, producerId)} key.
 *
 * <p>SL160 (CWE-770, since 00.87.00): the store holds at most
 * {@link #capacity()} scopes — {@link CapacityBound#DEFAULT_MAX_ENTRIES} by
 * default. The tenant of a scope is text the signer of an envelope chooses,
 * so a key holder whose producer may publish for any tenant could otherwise
 * fill the heap of a consumer with one scope per invented tenant. The bound
 * belongs to the refuse-when-full family: a full store refuses a
 * <em>new</em> scope — {@link #compareAndAdvance} answers {@code false}, so the
 * {@code ConsumePipeline} rejects the envelope as a sequence violation without
 * marking it seen, and {@link #reserveNext} and {@link #updateSequence} throw
 * an {@link IllegalStateException} with the code
 * {@value #CAPACITY_EXCEEDED_CODE}. Known scopes keep working. Evicting a
 * scope instead would be unsafe: an evicted scope accepts its first sequence
 * again, so envelopes it had already consumed could be replayed. The first
 * refusal is logged once at {@code WARN}, without a tenant.</p>
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class InMemorySequenceStore implements JCustosEventSequenceStore, HasLogger {

  /**
   * Namespace of the capacity diagnostics of this store.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CAPACITY_NAMESPACE = "events/sequence-store";

  /**
   * Code of the refusal of a new scope by a full store — the message of the
   * {@link IllegalStateException} of {@link #reserveNext} and
   * {@link #updateSequence}, and the key of the one-time {@code WARN}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CAPACITY_EXCEEDED_CODE =
      CAPACITY_NAMESPACE + CapacityBound.CAPACITY_EXCEEDED_SUFFIX;

  private record Scope(TenantId tenantId, EventProducerId producerId) {
  }

  private final ConcurrentMap<Scope, EventSequence> sequences = new ConcurrentHashMap<>();
  private final int capacity;
  // SL160: slots taken, reserved BEFORE a scope is created and handed back
  // when the creation does not happen, so concurrent creations can never push
  // the map beyond the capacity.
  private final AtomicInteger occupied = new AtomicInteger();
  private final AtomicBoolean refusalLogged = new AtomicBoolean();

  /**
   * Creates a store bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES}
   * scopes (since 00.87.00; unbounded before).
   */
  public InMemorySequenceStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * Creates a store bounded to {@code capacity} scopes.
   *
   * @param capacity the maximum number of {@code (tenant, producer)} scopes;
   *     must be positive
   * @throws IllegalArgumentException if {@code capacity < 1}
   * @since 00.87.00
   */
  public InMemorySequenceStore(int capacity) {
    this.capacity = CapacityBound.requirePositiveCapacity(capacity);
  }

  /**
   * @return the maximum number of scopes this store holds
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int capacity() {
    return capacity;
  }

  /**
   * @return the number of scopes this store holds now, for monitoring
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int size() {
    return sequences.size();
  }

  @Override
  public Optional<EventSequence> lastSequence(TenantId tenantId, EventProducerId producerId) {
    return Optional.ofNullable(sequences.get(key(tenantId, producerId)));
  }

  @Override
  public void updateSequence(TenantId tenantId, EventProducerId producerId,
      EventSequence sequence) {
    Objects.requireNonNull(sequence, "sequence");
    sequences.compute(key(tenantId, producerId), (scope, last) -> {
      if (last == null) {
        claimSlotOrThrow();
      }
      return sequence;
    });
  }

  // R011: read-advance-write must be one indivisible step, else two publishers
  // for the same scope can reserve the same sequence. ConcurrentHashMap#compute
  // applies the remapping atomically per key.
  @Override
  public EventSequence reserveNext(TenantId tenantId, EventProducerId producerId) {
    return sequences.compute(key(tenantId, producerId), (scope, last) -> {
      if (last == null) {
        // SL160: a throw leaves the map unchanged, so no sequence is used up.
        claimSlotOrThrow();
        return EventSequence.FIRST;
      }
      return last.next();
    });
  }

  // R016: consume-side compare-and-advance. ConcurrentHashMap#replace (present)
  // and #putIfAbsent (fresh scope) are atomic per key, so a read-validate-commit
  // that lost a race to a concurrent advance fails the CAS rather than clobbering.
  // SC104: never lowers - a smaller value is refused before the compare.
  @Override
  public boolean compareAndAdvance(TenantId tenantId, EventProducerId producerId,
      Optional<EventSequence> expectedLast, EventSequence newSequence) {
    Objects.requireNonNull(expectedLast, "expectedLast");
    Objects.requireNonNull(newSequence, "newSequence");
    if (expectedLast.isPresent() && newSequence.value() < expectedLast.get().value()) {
      throw new IllegalArgumentException("compareAndAdvance never lowers a sequence: "
          + newSequence.value() + " is below " + expectedLast.get().value());
    }
    Scope scope = key(tenantId, producerId);
    if (expectedLast.isPresent()) {
      return sequences.replace(scope, expectedLast.get(), newSequence);
    }
    // SL160: a fresh scope needs a free slot; a full store refuses it.
    if (!claimSlot()) {
      return false;
    }
    boolean created = sequences.putIfAbsent(scope, newSequence) == null;
    if (!created) {
      occupied.decrementAndGet();
    }
    return created;
  }

  // JS-SEC-108: hand the reservation back only while it is still the last
  // value — ConcurrentHashMap#remove(key, value) / #replace(key, old, new) make
  // the check and the write one atomic step.
  @Override
  public boolean releaseReservation(TenantId tenantId, EventProducerId producerId,
      EventSequence reserved) {
    Objects.requireNonNull(reserved, "reserved");
    Scope scope = key(tenantId, producerId);
    if (reserved.value() <= EventSequence.FIRST.value()) {
      return reserved.equals(EventSequence.FIRST) && removed(sequences.remove(scope, reserved));
    }
    return sequences.replace(scope, reserved, EventSequence.of(reserved.value() - 1));
  }

  // SC028: ConcurrentHashMap#remove(key, value) makes the compare and the removal one
  // atomic step.
  @Override
  public boolean compareAndClear(TenantId tenantId, EventProducerId producerId,
      EventSequence expectedLast) {
    Objects.requireNonNull(expectedLast, "expectedLast");
    return removed(sequences.remove(key(tenantId, producerId), expectedLast));
  }

  // SC104/SC028: ConcurrentHashMap#replace(key, old, new) makes the compare and the
  // write one atomic step.
  @Override
  public boolean compareAndSetBack(TenantId tenantId, EventProducerId producerId,
      EventSequence expectedCurrent, EventSequence restored) {
    Objects.requireNonNull(expectedCurrent, "expectedCurrent");
    Objects.requireNonNull(restored, "restored");
    if (restored.value() > expectedCurrent.value()) {
      throw new IllegalArgumentException("compareAndSetBack never raises a sequence: "
          + restored.value() + " is above " + expectedCurrent.value());
    }
    return sequences.replace(key(tenantId, producerId), expectedCurrent, restored);
  }

  // JS-SEC-105: dropping the entry returns the scope to its fresh state.
  @Override
  public void resetSequence(TenantId tenantId, EventProducerId producerId) {
    removed(sequences.remove(key(tenantId, producerId)) != null);
  }

  /** Takes a slot for a new scope; {@code false} (and no slot taken) when full. */
  private boolean claimSlot() {
    if (occupied.incrementAndGet() <= capacity) {
      return true;
    }
    occupied.decrementAndGet();
    if (refusalLogged.compareAndSet(false, true)) {
      logger().warn("{}: the sequence store holds its maximum of {} scopes; new"
              + " (tenant, producer) scopes are refused until scopes are reset or the bound is"
              + " raised. Known scopes keep working. Grant producers only the tenants they serve"
              + " (AllowListProducerPolicy.Builder.allowForTenant).",
          CAPACITY_EXCEEDED_CODE, capacity);
    }
    return false;
  }

  private void claimSlotOrThrow() {
    if (!claimSlot()) {
      throw new IllegalStateException(CAPACITY_EXCEEDED_CODE + ": " + capacity);
    }
  }

  /** Hands the slot of a removed scope back. */
  private boolean removed(boolean removed) {
    if (removed) {
      occupied.decrementAndGet();
    }
    return removed;
  }

  private static Scope key(TenantId tenantId, EventProducerId producerId) {
    return new Scope(
        Objects.requireNonNull(tenantId, "tenantId"),
        Objects.requireNonNull(producerId, "producerId"));
  }
}
