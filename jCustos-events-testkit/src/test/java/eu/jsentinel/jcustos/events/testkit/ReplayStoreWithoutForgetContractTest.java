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
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;

import java.time.Instant;

/**
 * SC028: a store written against an earlier release keeps the {@code default}
 * of {@code forget}; the contract holds it to "answers false, changes nothing".
 */
class ReplayStoreWithoutForgetContractTest implements ReplayStoreContract {

  @Override
  public JCustosEventReplayStore newReplayStore() {
    InMemoryReplayStore delegate = new InMemoryReplayStore();
    return new JCustosEventReplayStore() {
      @Override
      public boolean markSeen(EventEnvelopeId envelopeId, Instant expiresAt) {
        return delegate.markSeen(envelopeId, expiresAt);
      }

      @Override
      public boolean hasSeen(EventEnvelopeId envelopeId) {
        return delegate.hasSeen(envelopeId);
      }

      @Override
      public void purgeExpired(Instant now) {
        delegate.purgeExpired(now);
      }
    };
  }

  @Override
  public boolean supportsForget() {
    return false;
  }
}
