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

import eu.jsentinel.jcustos.events.store.InMemoryDeadLetterStore;
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetterStore;

import java.util.Optional;

class InMemoryDeadLetterStoreContractTest implements DeadLetterStoreContract {
  @Override
  public JCustosEventDeadLetterStore newDeadLetterStore() {
    return new InMemoryDeadLetterStore();
  }

  @Override
  public Optional<JCustosEventDeadLetterStore> newBoundedStore(int maxOpenRecords,
      long maxRetainedBytes) {
    return Optional.of(new InMemoryDeadLetterStore(maxOpenRecords, maxRetainedBytes));
  }
}
