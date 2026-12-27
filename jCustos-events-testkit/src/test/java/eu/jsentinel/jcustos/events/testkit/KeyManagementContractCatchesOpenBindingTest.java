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
import eu.jsentinel.jcustos.events.keys.JCustosEventSigningKeyProvider;
import eu.jsentinel.jcustos.events.keys.JCustosEventVerificationKeyResolver;
import eu.jsentinel.jcustos.events.keys.KeyStatus;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Objects;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL162 (CWE-290, CWE-863): {@link KeyManagementContract} catches a key
 * management that lets every key vouch for every producer and that reports a
 * revoked key as still accepted. The faulty key management is real — it
 * signs and verifies with real Ed25519 keys of an {@link InMemoryKeyManagement}
 * — and only its two answers are wrong, as a hand-written KMS adapter's might
 * be. Before 00.87.00 it passed the contract. No mocks.
 */
class KeyManagementContractCatchesOpenBindingTest {

  /** Delegates to real keys; {@code mayVerify} answers yes, revocations are hidden. */
  static final class OpenKeyManagement
      implements JCustosEventSigningKeyProvider, JCustosEventVerificationKeyResolver {
    private final InMemoryKeyManagement keys =
        new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of("kms-2026-11"));

    void revoke(KeyId keyId) {
      keys.revoke(keyId);
    }

    @Override
    public KeyId currentKeyId() {
      return keys.currentKeyId();
    }

    @Override
    public PrivateKey currentSigningKey() {
      return keys.currentSigningKey();
    }

    @Override
    public SignatureAlgorithm currentAlgorithm() {
      return keys.currentAlgorithm();
    }

    @Override
    public Optional<PublicKey> resolveVerificationKey(KeyId keyId) {
      return keys.resolveVerificationKey(keyId);
    }

    @Override
    public KeyStatus keyStatus(KeyId keyId) {
      KeyStatus status = keys.keyStatus(keyId);
      return status == KeyStatus.REVOKED ? KeyStatus.ACCEPTED_FOR_VERIFICATION : status;
    }

    @Override
    public boolean mayVerify(KeyId keyId, EventProducerId producerId, TenantId tenantId) {
      Objects.requireNonNull(keyId, "keyId");
      Objects.requireNonNull(producerId, "producerId");
      Objects.requireNonNull(tenantId, "tenantId");
      return true;
    }
  }

  private static final KeyManagementContract<OpenKeyManagement> CONTRACT =
      new KeyManagementContract<>() {
        @Override
        public OpenKeyManagement newKeyManagement() {
          return new OpenKeyManagement();
        }

        @Override
        public ProducerBinding boundProducer() {
          return new ProducerBinding(EventProducerId.of("rest-service"), TenantId.of("acme"));
        }

        @Override
        public ProducerBinding foreignProducer() {
          return new ProducerBinding(EventProducerId.of("vaadin-client"), TenantId.of("acme"));
        }

        @Override
        public Optional<KeyId> revokeKey(OpenKeyManagement km) {
          KeyId current = km.currentKeyId();
          km.revoke(current);
          return Optional.of(current);
        }
      };

  @Test
  @DisplayName("SL162: the checks of 00.86.00 pass the open key management")
  void formerChecksPass() {
    assertDoesNotThrow(CONTRACT::currentKeySignsAndResolves);
    assertDoesNotThrow(CONTRACT::keyStatuses);
    assertDoesNotThrow(CONTRACT::currentKeyMayVerifyForBoundProducer);
    assertDoesNotThrow(CONTRACT::mayVerifyRefusesNull);
    assertDoesNotThrow(CONTRACT::unknownKeyDoesNotResolve);
  }

  @Test
  @DisplayName("SL162: a key that vouches for every producer fails the foreign-producer check")
  void openBindingFails() {
    AssertionError failure = assertThrows(AssertionError.class,
        CONTRACT::currentKeyMayNotVerifyForForeignProducer);
    assertTrue(failure.getMessage().contains("every trusted key signs for every producer"),
        failure.getMessage());
    assertThrows(AssertionError.class, CONTRACT::unknownKeyMayVerifyForNobody);
  }

  @Test
  @DisplayName("SL162: a revoked key reported as accepted fails the revocation check")
  void hiddenRevocationFails() {
    AssertionError failure = assertThrows(AssertionError.class,
        CONTRACT::revokedKeyReportsRevoked);
    assertTrue(failure.getMessage().contains("must report REVOKED"), failure.getMessage());
  }
}
