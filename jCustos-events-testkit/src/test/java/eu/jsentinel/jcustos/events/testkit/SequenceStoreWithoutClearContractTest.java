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
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.JCustosEventSequenceStore;

import java.util.Optional;

/**
 * SC028: a store written against an earlier release keeps the {@code default}
 * of {@code compareAndClear} and {@code compareAndSetBack} (SC104); the contract
 * holds it to "answers false, changes nothing".
 */
class SequenceStoreWithoutClearContractTest implements SequenceStoreContract {

  @Override
  public JCustosEventSequenceStore newSequenceStore() {
    InMemorySequenceStore delegate = new InMemorySequenceStore();
    return new JCustosEventSequenceStore() {
      @Override
      public Optional<EventSequence> lastSequence(TenantId tenantId, EventProducerId producerId) {
        return delegate.lastSequence(tenantId, producerId);
      }

      @Override
      public void updateSequence(TenantId tenantId, EventProducerId producerId,
          EventSequence sequence) {
        delegate.updateSequence(tenantId, producerId, sequence);
      }

      @Override
      public EventSequence reserveNext(TenantId tenantId, EventProducerId producerId) {
        return delegate.reserveNext(tenantId, producerId);
      }

      @Override
      public boolean compareAndAdvance(TenantId tenantId, EventProducerId producerId,
          Optional<EventSequence> expectedLast, EventSequence newSequence) {
        return delegate.compareAndAdvance(tenantId, producerId, expectedLast, newSequence);
      }

      @Override
      public boolean releaseReservation(TenantId tenantId, EventProducerId producerId,
          EventSequence reserved) {
        return delegate.releaseReservation(tenantId, producerId, reserved);
      }

      @Override
      public void resetSequence(TenantId tenantId, EventProducerId producerId) {
        delegate.resetSequence(tenantId, producerId);
      }
    };
  }

  @Override
  public boolean supportsCompareAndClear() {
    return false;
  }

  @Override
  public boolean supportsCompareAndSetBack() {
    return false;
  }
}
