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

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Envelope store (Konzept §726) for resume, diagnostics and operational
 * processing. <strong>Not</strong> an audit store — revision-grade persistence
 * is an audit listener's job (Konzept §720).
 *
 * <p>The store guarantees a stable append order so the SSE bridge can resume
 * from a {@link JCustosEventCursor}. The
 * {@link eu.jsentinel.jcustos.events.bus.DefaultJCustosEventBus} appends the
 * envelopes of one scope (tenant, producer) in ascending sequence (SB53, since
 * 00.84.30), so the append order of a scope matches its signed sequence.
 *
 * <p><strong>Retention (R07, V00.76.10; SC147, since 00.87.00).</strong> A
 * {@link JCustosEventCursor} is a stable append position, and {@link
 * #findAfter(JCustosEventCursor, int)} resumes from it — so a store keeps the
 * positions it handed out, also when it no longer holds their envelopes. A
 * store may be unbounded, or it may keep a <em>window</em>: it drops its oldest
 * envelopes and reports the position before the oldest one it still holds as
 * {@link #retainedFrom()}. Positions are never reused. The shipped stores offer
 * the window: {@code new InMemoryEnvelopeStore(maxEnvelopes)} and, in the
 * enterprise edition, {@code EclipseStoreEventStorage.envelopeStore(maxEnvelopes)}
 * together with {@code purgeEnvelopesIssuedBefore(Instant)} for a retention by
 * age. The no-argument {@link InMemoryEnvelopeStore} is unbounded; it is for
 * development / single-process use and grows with the event volume, so do not
 * use it as a long-lived sink.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public interface JCustosEventEnvelopeStore {

  /**
   * Appends an envelope, assigning it the next position in the stable order.
   *
   * <p><strong>Ordering (SB53, since 00.84.30):</strong> per scope (tenant,
   * producer) the bus calls this method in ascending sequence, one call at a
   * time per scope; it holds the scope's lock meanwhile. An implementation
   * should therefore return promptly.
   *
   * <p><strong>Atomic (JS-SEC-108):</strong> the method either stores the
   * envelope and returns its position, or throws and has stored nothing — no
   * entry, no position, nothing a restart could bring back. The
   * {@link eu.jsentinel.jcustos.events.bus.DefaultJCustosEventBus} relies on
   * this: when {@code append} throws, it hands the envelope's sequence back to
   * the publish pipeline, and the next publish reuses it. An implementation
   * that persisted the envelope and then threw would leave two envelopes with
   * the same sequence, one of which every consumer rejects as a repeat. The
   * shipped stores roll the entry back before they throw.
   *
   * @param envelope the envelope to store
   * @return the assigned cursor position
   * @throws RuntimeException if the envelope could not be stored; nothing was
   *     stored then
   */
  JCustosEventCursor append(SignedJCustosEventEnvelope envelope);

  /**
   * Returns up to {@code limit} envelopes stored after the given cursor, in
   * append order, each with its original position. A cursor before
   * {@link #retainedFrom()} — its envelopes were dropped by the window — reads
   * from the oldest envelope the store still holds.
   *
   * @param cursor the exclusive lower bound
   * @param limit the maximum number of envelopes to return
   * @return the next page of stored envelopes
   */
  List<StoredEnvelope> findAfter(JCustosEventCursor cursor, int limit);

  /**
   * Looks an envelope up by its id alone.
   *
   * <p><strong>Any origin (RF13, since 00.87.00).</strong> Since SL164 the
   * replay protection is scoped by (tenant, producer), so two origins may each
   * store an envelope with the same id. This method answers the oldest envelope
   * the store still holds with that id, <em>whatever its tenant and
   * producer</em>; once the window or the retention has dropped that one, it
   * answers the next one held. A tenant-facing view must not rely on it — it
   * could hand out another tenant's envelope; use
   * {@link #findByEnvelopeId(TenantId, EventProducerId, EventEnvelopeId)}
   * there.
   *
   * @param envelopeId the envelope identity
   * @return the oldest held envelope with this id, of any origin, if present
   */
  Optional<SignedJCustosEventEnvelope> findByEnvelopeId(EventEnvelopeId envelopeId);

  /**
   * Looks an envelope up by its id within one origin (RF13): the oldest envelope
   * the store still holds with this id, this tenant and this producer.
   *
   * <p>The default pages through {@link #findAfter(JCustosEventCursor, int)}
   * from the oldest envelope held, so it reads the whole store in the worst
   * case; the shipped stores override it with a lookup by id.
   *
   * @param tenantId the tenant of the envelope
   * @param producerId the producer of the envelope
   * @param envelopeId the envelope identity
   * @return the oldest held envelope with this id from this origin, if present
   * @since 00.87.00
   */
  default Optional<SignedJCustosEventEnvelope> findByEnvelopeId(TenantId tenantId,
      EventProducerId producerId, EventEnvelopeId envelopeId) {
    Objects.requireNonNull(tenantId, "tenantId");
    Objects.requireNonNull(producerId, "producerId");
    Objects.requireNonNull(envelopeId, "envelopeId");
    int pageSize = 256;
    JCustosEventCursor cursor = JCustosEventCursor.start();
    while (true) {
      List<StoredEnvelope> page = findAfter(cursor, pageSize);
      if (page.isEmpty()) {
        return Optional.empty();
      }
      for (StoredEnvelope stored : page) {
        SignedJCustosEventEnvelope envelope = stored.envelope();
        if (envelope.envelopeId().equals(envelopeId)
            && envelope.tenantId().equals(tenantId)
            && envelope.producerId().equals(producerId)) {
          return Optional.of(envelope);
        }
      }
      cursor = page.getLast().cursor();
    }
  }

  /**
   * @return the number of envelopes the store holds; for a store with a window
   *     (SC147) that is less than the last position once it has dropped
   *     envelopes
   */
  long count();

  /**
   * The position of the last stored envelope (SC148): {@link
   * JCustosEventCursor#start()} for a store that never stored one. The SSE
   * bridge starts a stream without {@code Last-Event-ID} there.
   *
   * <p>The default answers {@code JCustosEventCursor.at(count())}, which holds
   * for a store that hands out positions {@code 1..n} without gaps and never
   * drops an envelope. A store with gaps in its positions or with a window has to
   * override it. A value that is too low only makes a replay longer, never loses
   * an envelope.
   *
   * @return the cursor of the last stored envelope
   * @since 00.87.00
   */
  default JCustosEventCursor head() {
    return JCustosEventCursor.at(count());
  }

  /**
   * The position immediately before the oldest envelope the store still holds
   * (SC147). Envelopes at or before it were dropped by the store's window or
   * retention. The default, {@link JCustosEventCursor#start()}, is right for a
   * store that never drops an envelope.
   *
   * @return the cursor before the oldest retained envelope
   * @since 00.87.00
   */
  default JCustosEventCursor retainedFrom() {
    return JCustosEventCursor.start();
  }
}
