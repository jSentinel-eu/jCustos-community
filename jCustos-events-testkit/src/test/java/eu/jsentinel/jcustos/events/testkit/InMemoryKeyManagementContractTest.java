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
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;

/**
 * SL162: the in-memory key management confined to one producer, with real
 * revocation, rotation and a rotation with zero grace for the expiry.
 */
class InMemoryKeyManagementContractTest implements KeyManagementContract<InMemoryKeyManagement> {

  private static final EventProducerId REST = EventProducerId.of("rest-service");
  private static final EventProducerId UI = EventProducerId.of("vaadin-client");
  private static final TenantId ACME = TenantId.of("acme");

  @Override
  public InMemoryKeyManagement newKeyManagement() {
    return new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of("k-1"),
        Set.of(REST));
  }

  @Override
  public ProducerBinding boundProducer() {
    return new ProducerBinding(REST, ACME);
  }

  @Override
  public ProducerBinding foreignProducer() {
    return new ProducerBinding(UI, ACME);
  }

  @Override
  public Optional<KeyId> revokeKey(InMemoryKeyManagement km) {
    KeyId current = km.currentKeyId();
    km.revoke(current);
    return Optional.of(current);
  }

  @Override
  public Optional<KeyId> rotateOutKey(InMemoryKeyManagement km) {
    KeyId previous = km.currentKeyId();
    km.rotate(KeyId.of("k-2"));
    return Optional.of(previous);
  }

  @Override
  public Optional<KeyId> expireKey(InMemoryKeyManagement km) {
    KeyId previous = km.currentKeyId();
    km.rotate(KeyId.of("k-expired"), Duration.ZERO);
    return Optional.of(previous);
  }
}
