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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL044 (CWE-367): {@link CredentialStoreContract} catches a store that keeps the
 * rotation proof but writes a judged new secret with the hash as the only
 * witness - the behaviour every store had until 00.86.00, and the one a store
 * keeps that does not override {@link CredentialStore#replaceSecretIfUnchanged}.
 */
class CredentialStoreContractCatchesHashWitnessTest {

  @Test
  @DisplayName("SL044: a store inheriting the hash-only default fails the whole-record case and nothing else")
  void hashWitnessStoreFailsTheWholeRecordCase() {
    CredentialStoreContract contract = rows -> {
      InMemoryCredentialStore real = new InMemoryCredentialStore();
      for (CredentialRecord row : rows) {
        real.register(row);
      }
      return new HashWitnessCredentialStore(real);
    };

    assertDoesNotThrow(contract::newSecretClearsTheMarkerRehashDoesNot);
    assertDoesNotThrow(contract::statusUpdateComparesTheWholeRecord);
    assertDoesNotThrow(contract::unchangedNewSecretSwapIsAtomic);

    AssertionError lost = assertThrows(AssertionError.class,
        contract::newSecretComparesTheWholeRecord);
    assertTrue(lost.getMessage().contains("not the record that was judged"), lost.getMessage());
  }

  /**
   * The real in-memory store with every operation but
   * {@link CredentialStore#replaceSecretIfUnchanged}, which falls back to the
   * SPI default and so compares the hash only.
   */
  private record HashWitnessCredentialStore(InMemoryCredentialStore real)
      implements CredentialStore {

    @Override
    public Optional<CredentialRecord> findByUsername(String username) {
      return real.findByUsername(username);
    }

    @Override
    public CredentialUpdateResult updateHashIfCurrent(
        String username, String expected, String next, Instant when) {
      return real.updateHashIfCurrent(username, expected, next, when);
    }

    @Override
    public CredentialUpdateResult updateStatusIfCurrent(
        String username, CredentialStatus expected, CredentialStatus next, Instant when) {
      return real.updateStatusIfCurrent(username, expected, next, when);
    }

    @Override
    public CredentialUpdateResult replaceSecretIfCurrent(
        String username, String expected, String next, Instant when) {
      return real.replaceSecretIfCurrent(username, expected, next, when);
    }

    @Override
    public CredentialUpdateResult updateStatusIfUnchanged(
        CredentialRecord witness, CredentialStatus next, Instant when) {
      return real.updateStatusIfUnchanged(witness, next, when);
    }

    @Override
    public boolean recordsSecretRotation() {
      return true;
    }
  }
}
