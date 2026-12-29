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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF12: {@link ReplayStoreContract} checks the methods with tenant and
 * producer that the pipelines call since SL164, not only the methods with a
 * bare id. The two stores below are real; no mocks. Each keeps its bare
 * methods atomic and durable - they delegate to {@link InMemoryReplayStore}
 * over storage that outlives a restart - and overrides the scoped overloads
 * with a composite key, as the Javadoc of {@link JCustosEventReplayStore}
 * allows. One decides a scoped mark in two steps, the other keeps scoped
 * marks in a cache that a restart drops. Both pass every check of the bare
 * path and must fail the scoped check that matches their defect.
 */
class ReplayStoreContractCatchesScopedOverridesTest {

  /** Composite key of a scoped mark. */
  private record ScopedKey(TenantId tenantId, EventProducerId producerId,
      EventEnvelopeId envelopeId) {
    private ScopedKey {
      Objects.requireNonNull(tenantId, "tenantId");
      Objects.requireNonNull(producerId, "producerId");
      Objects.requireNonNull(envelopeId, "envelopeId");
    }
  }

  /**
   * Bare methods atomic; the scoped {@code markSeen} is {@code containsKey},
   * a pause, then {@code put} on a {@link ConcurrentHashMap} - two steps where
   * one is required. A second instance over the same maps is a second node.
   */
  static final class TwoStepScopedReplayStore implements JCustosEventReplayStore {
    private final InMemoryReplayStore bare;
    private final Map<ScopedKey, Instant> scoped;

    TwoStepScopedReplayStore(InMemoryReplayStore bare, Map<ScopedKey, Instant> scoped) {
      this.bare = bare;
      this.scoped = scoped;
    }

    @Override
    public boolean markSeen(EventEnvelopeId envelopeId, Instant expiresAt) {
      return bare.markSeen(envelopeId, expiresAt);
    }

    @Override
    public boolean hasSeen(EventEnvelopeId envelopeId) {
      return bare.hasSeen(envelopeId);
    }

    @Override
    public void purgeExpired(Instant now) {
      bare.purgeExpired(now);
      scoped.values().removeIf(expiry -> !expiry.isAfter(now));
    }

    @Override
    public boolean forget(EventEnvelopeId envelopeId) {
      return bare.forget(envelopeId);
    }

    @Override
    public boolean markSeen(TenantId tenantId, EventProducerId producerId,
        EventEnvelopeId envelopeId, Instant expiresAt) {
      ScopedKey key = new ScopedKey(tenantId, producerId, envelopeId);
      Objects.requireNonNull(expiresAt, "expiresAt");
      if (scoped.containsKey(key)) {
        return false;
      }
      pause();
      scoped.put(key, expiresAt);
      return true;
    }

    @Override
    public boolean hasSeen(TenantId tenantId, EventProducerId producerId,
        EventEnvelopeId envelopeId) {
      return scoped.containsKey(new ScopedKey(tenantId, producerId, envelopeId))
          || bare.hasSeen(envelopeId);
    }

    @Override
    public boolean forget(TenantId tenantId, EventProducerId producerId,
        EventEnvelopeId envelopeId) {
      return scoped.remove(new ScopedKey(tenantId, producerId, envelopeId)) != null;
    }

    private static void pause() {
      try {
        Thread.sleep(2);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    }
  }

  /**
   * Bare marks in {@code durable}, which stands for storage that outlives a
   * restart; scoped marks atomic ({@code putIfAbsent}) but only in a field of
   * the instance, which a restart or a second node does not see.
   */
  static final class VolatileScopedReplayStore implements JCustosEventReplayStore {
    private final InMemoryReplayStore durable;
    private final Map<ScopedKey, Instant> cache = new ConcurrentHashMap<>();

    VolatileScopedReplayStore(InMemoryReplayStore durable) {
      this.durable = durable;
    }

    @Override
    public boolean markSeen(EventEnvelopeId envelopeId, Instant expiresAt) {
      return durable.markSeen(envelopeId, expiresAt);
    }

    @Override
    public boolean hasSeen(EventEnvelopeId envelopeId) {
      return durable.hasSeen(envelopeId);
    }

    @Override
    public void purgeExpired(Instant now) {
      durable.purgeExpired(now);
      cache.values().removeIf(expiry -> !expiry.isAfter(now));
    }

    @Override
    public boolean forget(EventEnvelopeId envelopeId) {
      return durable.forget(envelopeId);
    }

    @Override
    public boolean markSeen(TenantId tenantId, EventProducerId producerId,
        EventEnvelopeId envelopeId, Instant expiresAt) {
      ScopedKey key = new ScopedKey(tenantId, producerId, envelopeId);
      return cache.putIfAbsent(key, Objects.requireNonNull(expiresAt, "expiresAt")) == null;
    }

    @Override
    public boolean hasSeen(TenantId tenantId, EventProducerId producerId,
        EventEnvelopeId envelopeId) {
      return cache.containsKey(new ScopedKey(tenantId, producerId, envelopeId))
          || durable.hasSeen(envelopeId);
    }

    @Override
    public boolean forget(TenantId tenantId, EventProducerId producerId,
        EventEnvelopeId envelopeId) {
      return cache.remove(new ScopedKey(tenantId, producerId, envelopeId)) != null;
    }
  }

  /** Binds the two-step store, with a second node over the same maps. */
  private static final ReplayStoreContract TWO_STEP = new ReplayStoreContract() {
    @Override
    public JCustosEventReplayStore newReplayStore() {
      return new TwoStepScopedReplayStore(new InMemoryReplayStore(), new ConcurrentHashMap<>());
    }

    @Override
    public Optional<JCustosEventReplayStore> secondNodeStore(JCustosEventReplayStore store) {
      TwoStepScopedReplayStore first = (TwoStepScopedReplayStore) store;
      return Optional.of(new TwoStepScopedReplayStore(first.bare, first.scoped));
    }
  };

  /** Binds the store with volatile scoped marks, with a second node and a restart. */
  private static final ReplayStoreContract VOLATILE = new ReplayStoreContract() {
    @Override
    public JCustosEventReplayStore newReplayStore() {
      return new VolatileScopedReplayStore(new InMemoryReplayStore());
    }

    @Override
    public Optional<JCustosEventReplayStore> secondNodeStore(JCustosEventReplayStore store) {
      return Optional.of(overTheSameStorage(store));
    }

    @Override
    public Optional<JCustosEventReplayStore> reopen(JCustosEventReplayStore store) {
      return Optional.of(overTheSameStorage(store));
    }
  };

  /** A new instance over the durable storage of {@code store}, with an empty cache. */
  private static VolatileScopedReplayStore overTheSameStorage(JCustosEventReplayStore store) {
    return new VolatileScopedReplayStore(((VolatileScopedReplayStore) store).durable);
  }

  /** The checks of the bare path and the sequential checks of the scope. */
  private static List<Executable> checksBothStoresPass(ReplayStoreContract contract) {
    return List.of(
        () -> assertDoesNotThrow(contract::firstSeenThenReplay, "firstSeenThenReplay"),
        () -> assertDoesNotThrow(contract::purgeExpired, "purgeExpired"),
        () -> assertDoesNotThrow(contract::forgetRemovesMark, "forgetRemovesMark"),
        () -> assertDoesNotThrow(contract::forgetUnknownIdReturnsFalse,
            "forgetUnknownIdReturnsFalse"),
        () -> assertDoesNotThrow(contract::forgottenMarkIsNotPurgedLater,
            "forgottenMarkIsNotPurgedLater"),
        () -> assertDoesNotThrow(contract::markSeenIsAtomicUnderContention,
            "markSeenIsAtomicUnderContention"),
        () -> assertDoesNotThrow(contract::nullArgumentsAreRefused, "nullArgumentsAreRefused"),
        () -> assertDoesNotThrow(contract::purgeExpiredAtTheBoundary,
            "purgeExpiredAtTheBoundary"),
        () -> assertDoesNotThrow(contract::envelopeIdsAreScopedToTheirOrigin,
            "envelopeIdsAreScopedToTheirOrigin"),
        () -> assertDoesNotThrow(contract::legacyBareMarksAreSeenScopedMarksAreNot,
            "legacyBareMarksAreSeenScopedMarksAreNot"),
        () -> assertDoesNotThrow(contract::secondNodeSeesTheMarkAndRacesAtomically,
            "secondNodeSeesTheMarkAndRacesAtomically"),
        () -> assertDoesNotThrow(contract::scopedForgetRemovesOnlyThatOrigin,
            "scopedForgetRemovesOnlyThatOrigin"),
        () -> assertDoesNotThrow(contract::scopedForgetUnknownReturnsFalse,
            "scopedForgetUnknownReturnsFalse"),
        () -> assertDoesNotThrow(contract::scopedForgottenMarkIsNotPurgedLater,
            "scopedForgottenMarkIsNotPurgedLater"));
  }

  @Test
  @DisplayName("RF12: a store with a two-step scoped markSeen passes the bare path and fails the scoped races")
  void twoStepScopedStoreFailsTheScopedRaces() {
    assertAll(checksBothStoresPass(TWO_STEP));

    AssertionError oneNode = assertThrows(AssertionError.class,
        TWO_STEP::scopedMarkSeenIsAtomicUnderContention);
    assertTrue(oneNode.getMessage().contains(
        "markSeen with tenant and producer, which the pipelines call, must check and mark"
            + " in one atomic step"), oneNode.getMessage());

    AssertionError twoNodes = assertThrows(AssertionError.class,
        TWO_STEP::scopedMarkIsSeenOnTheSecondNodeAndRacesAtomically);
    assertTrue(twoNodes.getMessage().contains(
        "exactly one scoped markSeen over both nodes succeeds"), twoNodes.getMessage());
  }

  @Test
  @DisplayName("RF12: a store whose scoped marks a restart drops passes the bare restart and fails the scoped one")
  void volatileScopedStoreFailsTheScopedRestart() {
    assertAll(checksBothStoresPass(VOLATILE));
    assertDoesNotThrow(VOLATILE::markSurvivesReopen, "the bare restart check passes");
    assertDoesNotThrow(VOLATILE::scopedMarkSeenIsAtomicUnderContention,
        "the scoped marks are atomic within one instance");

    AssertionError restart = assertThrows(AssertionError.class,
        VOLATILE::scopedMarkSurvivesReopen);
    assertTrue(restart.getMessage().contains("the scoped mark is kept across the restart"),
        restart.getMessage());

    AssertionError secondNode = assertThrows(AssertionError.class,
        VOLATILE::scopedMarkIsSeenOnTheSecondNodeAndRacesAtomically);
    assertTrue(secondNode.getMessage().contains(
        "the second node sees the scoped mark of the first"), secondNode.getMessage());
  }
}
