/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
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

import eu.jsentinel.jcustos.oidc.api.SessionRegistry;
import eu.jsentinel.jcustos.persistence.testkit.SessionRegistryContract;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.opentest4j.AssertionFailedError;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SC074: {@link InMemorySessionRegistry} binds the published {@link SessionRegistryContract}. */
@DisplayName("InMemorySessionRegistry — SessionRegistryContract (SC074)")
class InMemorySessionRegistryContractTest implements SessionRegistryContract {

  @Override
  public SessionRegistry newRegistry() {
    return new InMemorySessionRegistry();
  }

  @Override
  public Optional<SessionRegistry> newBoundedRegistry(int maxSessions, int maxSessionsPerSubject) {
    return Optional.of(new InMemorySessionRegistry(maxSessions, maxSessionsPerSubject));
  }

  @Test
  @DisplayName("a binding that keeps the default hook fails the capacity tests (SB89)")
  void undeclaredBindingFails() {
    SessionRegistryContract undeclared = InMemorySessionRegistry::new;
    AssertionFailedError failure = assertThrows(AssertionFailedError.class,
        undeclared::sc074FullRegistryRefuses);
    assertTrue(failure.getMessage().startsWith("SB89:"), failure.getMessage());
    assertTrue(failure.getMessage().contains("newBoundedRegistry(int, int)"), failure.getMessage());
  }
}
