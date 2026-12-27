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
import eu.jsentinel.jcustos.events.keys.JdkKeyStoreKeyManagement;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;

import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.Optional;

/**
 * SL162: the PKCS12 key management, bound to the contract over a real,
 * keytool-built store with the synthetic Ed25519 aliases {@code rest-primary}
 * and {@code vaadin-client} ({@code test-eventbus-two-producers.p12}). The
 * certificates of the fixture are valid, so the expiry test is skipped.
 */
class JdkKeyStoreKeyManagementContractTest
    implements KeyManagementContract<JdkKeyStoreKeyManagement> {

  private static final KeyId REST_KEY = KeyId.of("rest-primary");
  private static final KeyId UI_KEY = KeyId.of("vaadin-client");
  private static final TenantId ACME = TenantId.of("acme");

  @Override
  public JdkKeyStoreKeyManagement newKeyManagement() {
    try {
      Path p12 = Path.of(getClass().getResource("/test-eventbus-two-producers.p12").toURI());
      return JdkKeyStoreKeyManagement.loadPkcs12(p12, "changeit".toCharArray(),
          "changeit".toCharArray(), REST_KEY, new Ed25519SignatureAlgorithm());
    } catch (URISyntaxException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public ProducerBinding boundProducer() {
    return new ProducerBinding(EventProducerId.of(REST_KEY.value()), ACME);
  }

  @Override
  public ProducerBinding foreignProducer() {
    return new ProducerBinding(EventProducerId.of(UI_KEY.value()), ACME);
  }

  @Override
  public Optional<KeyId> revokeKey(JdkKeyStoreKeyManagement km) {
    km.revoke(UI_KEY);
    return Optional.of(UI_KEY);
  }

  @Override
  public Optional<KeyId> rotateOutKey(JdkKeyStoreKeyManagement km) {
    // every alias of the store besides the current one is still accepted
    return Optional.of(UI_KEY);
  }
}
