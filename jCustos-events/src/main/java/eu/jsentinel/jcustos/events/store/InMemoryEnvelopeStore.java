package eu.jsentinel.jcustos.events.store;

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
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * In-memory {@link JCustosEventEnvelopeStore}. Positions count from 1 in
 * append order. All access is synchronized.
 *
 * <p>The no-argument store is unbounded (R07). A store built with
 * {@link #InMemoryEnvelopeStore(int)} keeps a window (SC147, since 00.87.00):
 * once it holds more than {@code maxEnvelopes} envelopes, an append drops the
 * oldest one. Positions are kept — {@link #retainedFrom()} names the position
 * before the oldest envelope still held, {@link #head()} the last position, and
 * {@link #findAfter} with a cursor before the window reads from the oldest
 * envelope held. {@link #evictedCount()} counts what the window dropped.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class InMemoryEnvelopeStore implements JCustosEventEnvelopeStore {

  /** {@link #InMemoryEnvelopeStore()}: no window. */
  private static final int UNBOUNDED = Integer.MAX_VALUE;

  private final ArrayDeque<SignedJCustosEventEnvelope> envelopes = new ArrayDeque<>();
  private final int maxEnvelopes;
  /** Envelopes dropped by the window; the oldest held one has position {@code dropped + 1}. */
  private long dropped;

  /** An unbounded store (R07). */
  public InMemoryEnvelopeStore() {
    this.maxEnvelopes = UNBOUNDED;
  }

  /**
   * A store that keeps the newest {@code maxEnvelopes} envelopes (SC147).
   *
   * @param maxEnvelopes the most envelopes held; at least 1
   * @since 00.87.00
   */
  public InMemoryEnvelopeStore(int maxEnvelopes) {
    if (maxEnvelopes < 1) {
      throw new IllegalArgumentException("maxEnvelopes must be >= 1, was " + maxEnvelopes);
    }
    this.maxEnvelopes = maxEnvelopes;
  }

  @Override
  public synchronized JCustosEventCursor append(SignedJCustosEventEnvelope envelope) {
    envelopes.addLast(Objects.requireNonNull(envelope, "envelope"));
    long position = dropped + envelopes.size();
    while (envelopes.size() > maxEnvelopes) {
      envelopes.removeFirst();
      dropped++;
    }
    return JCustosEventCursor.at(position);
  }

  @Override
  public synchronized List<StoredEnvelope> findAfter(JCustosEventCursor cursor, int limit) {
    Objects.requireNonNull(cursor, "cursor");
    if (limit < 0) {
      throw new IllegalArgumentException("limit must be >= 0, was " + limit);
    }
    List<StoredEnvelope> page = new ArrayList<>();
    // JS-SEC-058 (CWE-190): return an empty page for an at/after-end cursor, which also makes the
    // `position + 1` overflow unreachable — a Long.MAX_VALUE cursor (only position >= 0 is validated)
    // would otherwise overflow to Long.MIN_VALUE, enter the loop, and throw from
    // JCustosEventCursor.at(Long.MIN_VALUE) instead of returning "nothing after it".
    long last = dropped + envelopes.size();
    long from = cursor.position();
    if (from >= last) {
      return page;
    }
    // SC147: a cursor before the window reads from the oldest envelope held
    long position = Math.max(from, dropped) + 1;
    long skip = position - dropped - 1;
    for (SignedJCustosEventEnvelope envelope : envelopes) {
      if (skip > 0) {
        skip--;
        continue;
      }
      if (page.size() >= limit) {
        break;
      }
      page.add(new StoredEnvelope(JCustosEventCursor.at(position++), envelope));
    }
    return page;
  }

  /**
   * The oldest envelope held with this id, whatever its origin (RF13).
   */
  @Override
  public synchronized Optional<SignedJCustosEventEnvelope> findByEnvelopeId(
      EventEnvelopeId envelopeId) {
    Objects.requireNonNull(envelopeId, "envelopeId");
    for (SignedJCustosEventEnvelope envelope : envelopes) {
      if (envelope.envelopeId().equals(envelopeId)) {
        return Optional.of(envelope);
      }
    }
    return Optional.empty();
  }

  /**
   * RF13: the oldest envelope held with this id from this origin.
   *
   * @since 00.87.00
   */
  @Override
  public synchronized Optional<SignedJCustosEventEnvelope> findByEnvelopeId(TenantId tenantId,
      EventProducerId producerId, EventEnvelopeId envelopeId) {
    Objects.requireNonNull(tenantId, "tenantId");
    Objects.requireNonNull(producerId, "producerId");
    Objects.requireNonNull(envelopeId, "envelopeId");
    for (SignedJCustosEventEnvelope envelope : envelopes) {
      if (envelope.envelopeId().equals(envelopeId)
          && envelope.tenantId().equals(tenantId)
          && envelope.producerId().equals(producerId)) {
        return Optional.of(envelope);
      }
    }
    return Optional.empty();
  }

  @Override
  public synchronized long count() {
    return envelopes.size();
  }

  /**
   * @return the position of the last stored envelope (SC148)
   * @since 00.87.00
   */
  @Override
  public synchronized JCustosEventCursor head() {
    return JCustosEventCursor.at(dropped + envelopes.size());
  }

  /**
   * @return the position before the oldest envelope still held (SC147)
   * @since 00.87.00
   */
  @Override
  public synchronized JCustosEventCursor retainedFrom() {
    return JCustosEventCursor.at(dropped);
  }

  /**
   * @return envelopes the window dropped since the store was built (SC147)
   * @since 00.87.00
   */
  public synchronized long evictedCount() {
    return dropped;
  }
}
