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

import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.opentest4j.TestAbortedException;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL165 (CWE-362): {@link ReplayStoreContract} catches a replay store whose
 * {@code markSeen} checks and then writes — correct one call at a time, as a
 * GET followed by a SET on a shared store would be. A short pause between the
 * two steps stands for the round trip. The store is real; no mocks.
 */
class ReplayStoreContractCatchesCheckThenActTest {

  /** {@code containsKey}, a pause, then {@code put}: two steps where one is required. */
  static final class CheckThenActReplayStore implements JCustosEventReplayStore {
    private final Map<EventEnvelopeId, Instant> seen = new ConcurrentHashMap<>();

    @Override
    public boolean markSeen(EventEnvelopeId envelopeId, Instant expiresAt) {
      Objects.requireNonNull(envelopeId, "envelopeId");
      Objects.requireNonNull(expiresAt, "expiresAt");
      if (seen.containsKey(envelopeId)) {
        return false;
      }
      pause();
      seen.put(envelopeId, expiresAt);
      return true;
    }

    @Override
    public boolean hasSeen(EventEnvelopeId envelopeId) {
      return seen.containsKey(Objects.requireNonNull(envelopeId, "envelopeId"));
    }

    @Override
    public void purgeExpired(Instant now) {
      Objects.requireNonNull(now, "now");
      seen.values().removeIf(expiry -> !expiry.isAfter(now));
    }

    @Override
    public boolean forget(EventEnvelopeId envelopeId) {
      return seen.remove(Objects.requireNonNull(envelopeId, "envelopeId")) != null;
    }

    private static void pause() {
      try {
        Thread.sleep(2);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    }
  }

  private static final ReplayStoreContract CONTRACT = CheckThenActReplayStore::new;

  @Test
  @DisplayName("SL165: the check-then-act store passes every sequential check")
  void sequentialChecksPass() {
    assertDoesNotThrow(CONTRACT::firstSeenThenReplay);
    assertDoesNotThrow(CONTRACT::purgeExpired);
    assertDoesNotThrow(CONTRACT::forgetRemovesMark);
    assertDoesNotThrow(CONTRACT::forgetUnknownIdReturnsFalse);
    assertDoesNotThrow(CONTRACT::forgottenMarkIsNotPurgedLater);
    assertDoesNotThrow(CONTRACT::nullArgumentsAreRefused);
    assertDoesNotThrow(CONTRACT::purgeExpiredAtTheBoundary);
    assertDoesNotThrow(CONTRACT::envelopeIdsAreScopedToTheirOrigin);
    assertDoesNotThrow(CONTRACT::scopedForgetRemovesOnlyThatOrigin);
    assertDoesNotThrow(CONTRACT::scopedForgetUnknownReturnsFalse);
    assertDoesNotThrow(CONTRACT::scopedForgottenMarkIsNotPurgedLater);
  }

  @Test
  @DisplayName("SL165: the check-then-act store fails the contention checks")
  void contentionCheckFails() {
    AssertionError failure = assertThrows(AssertionError.class,
        CONTRACT::markSeenIsAtomicUnderContention);
    assertTrue(failure.getMessage().contains("must check and mark in one atomic step"),
        failure.getMessage());
    // RF12: the scoped defaults delegate to the bare markSeen, so the scoped race fails too
    AssertionError scoped = assertThrows(AssertionError.class,
        CONTRACT::scopedMarkSeenIsAtomicUnderContention);
    assertTrue(scoped.getMessage().contains("must check and mark in one atomic step"),
        scoped.getMessage());
  }

  @Test
  @DisplayName("SL165: without the hooks the two-node and restart checks are skipped, not passed")
  void missingHooksSkip() {
    assertThrows(TestAbortedException.class, CONTRACT::secondNodeSeesTheMarkAndRacesAtomically);
    assertThrows(TestAbortedException.class, CONTRACT::markSurvivesReopen);
    assertThrows(TestAbortedException.class,
        CONTRACT::scopedMarkIsSeenOnTheSecondNodeAndRacesAtomically);
    assertThrows(TestAbortedException.class, CONTRACT::scopedMarkSurvivesReopen);
  }
}
