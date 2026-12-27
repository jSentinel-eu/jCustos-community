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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.keys.JCustosEventSigningKeyProvider;
import eu.jsentinel.jcustos.events.keys.JCustosEventVerificationKeyResolver;
import eu.jsentinel.jcustos.events.keys.KeyStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Reusable contract for key-management implementations that provide both the
 * signer and verifier SPIs over the same key material.
 *
 * <p>Key-to-producer binding (SL162, CWE-290, CWE-863, since 00.87.00): a
 * valid signature only proves that <em>some</em> trusted key signed; that the
 * key may vouch for the producer and tenant the envelope claims is decided by
 * {@link JCustosEventVerificationKeyResolver#mayVerify}. A binding therefore
 * declares a producer the current key signs for ({@link #boundProducer()})
 * and one it does not sign for ({@link #foreignProducer()}), and the contract
 * checks both answers. An implementation that overrides {@code mayVerify}
 * proves the override here. Up to 00.86.00 the contract never called
 * {@code mayVerify}, so an implementation answering {@code true} for every
 * producer passed it.
 *
 * <p>Life cycle (SL162): a binding that can revoke, rotate or expire a key
 * returns the affected key id from {@link #revokeKey}, {@link #rotateOutKey}
 * and {@link #expireKey}; the contract then checks {@link KeyStatus#REVOKED},
 * {@link KeyStatus#ACCEPTED_FOR_VERIFICATION} and {@link KeyStatus#EXPIRED}.
 * A hook left at its default skips its test, visibly in the report.
 *
 * @param <K> a type implementing both key SPIs
 * @since 00.75.00
 */
@ExperimentalJCustosApi
@DisplayName("KeyManagement — contract")
public interface KeyManagementContract<
    K extends JCustosEventSigningKeyProvider & JCustosEventVerificationKeyResolver> {

  /**
   * Key id no binding may know.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  KeyId UNKNOWN_KEY = KeyId.of("definitely-not-a-key");

  /**
   * A producer and tenant for which {@link JCustosEventVerificationKeyResolver#mayVerify}
   * answers.
   *
   * @param producerId the producer the envelope claims
   * @param tenantId the tenant the envelope claims
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  record ProducerBinding(EventProducerId producerId, TenantId tenantId) {

    public ProducerBinding {
      Objects.requireNonNull(producerId, "producerId");
      Objects.requireNonNull(tenantId, "tenantId");
    }
  }

  K newKeyManagement();

  /**
   * @return a producer and tenant the current key of {@link #newKeyManagement()}
   *     may sign for (SL162)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  ProducerBinding boundProducer();

  /**
   * @return a producer and tenant the current key of {@link #newKeyManagement()}
   *     must not sign for — typically another producer whose key the same
   *     store holds (SL162)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  ProducerBinding foreignProducer();

  /**
   * Revokes a key of {@code km} the way an operator would (SL162).
   *
   * @param km the key management under test
   * @return the id of the revoked key, or empty when the implementation
   *     cannot revoke (the revocation test is then skipped)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<KeyId> revokeKey(K km) {
    return Optional.empty();
  }

  /**
   * Rotates {@code km} to a new current key, or names a key that is no longer
   * the current one but still accepted (SL162).
   *
   * @param km the key management under test
   * @return the id of the rotated-out key, or empty when the implementation
   *     cannot rotate (the rotation test is then skipped)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<KeyId> rotateOutKey(K km) {
    return Optional.empty();
  }

  /**
   * Makes a key of {@code km} pass its validity, or names one that has
   * (SL162).
   *
   * @param km the key management under test
   * @return the id of the expired key, or empty when the implementation has
   *     no expiry (the expiry test is then skipped)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<KeyId> expireKey(K km) {
    return Optional.empty();
  }

  @Test
  @DisplayName("the current key signs verifiably and its verification key resolves")
  default void currentKeySignsAndResolves() {
    K km = newKeyManagement();
    KeyId current = km.currentKeyId();
    assertTrue(km.resolveVerificationKey(current).isPresent());
    byte[] data = "base".getBytes(StandardCharsets.UTF_8);
    byte[] signature = km.currentAlgorithm().sign(data, km.currentSigningKey());
    assertTrue(km.currentAlgorithm()
        .verify(data, signature, km.resolveVerificationKey(current).orElseThrow()));
  }

  @Test
  @DisplayName("the current key reports ACTIVE; an unknown key reports UNKNOWN")
  default void keyStatuses() {
    K km = newKeyManagement();
    assertEquals(KeyStatus.ACTIVE, km.keyStatus(km.currentKeyId()));
    assertEquals(KeyStatus.UNKNOWN, km.keyStatus(UNKNOWN_KEY));
  }

  @Test
  @DisplayName("SL162: an unknown key resolves no verification key")
  default void unknownKeyDoesNotResolve() {
    assertTrue(newKeyManagement().resolveVerificationKey(UNKNOWN_KEY).isEmpty());
  }

  @Test
  @DisplayName("SL162: the current key may vouch for its bound producer")
  default void currentKeyMayVerifyForBoundProducer() {
    K km = newKeyManagement();
    ProducerBinding bound = boundProducer();
    assertTrue(km.mayVerify(km.currentKeyId(), bound.producerId(), bound.tenantId()),
        "mayVerify must accept the current key for " + bound);
  }

  @Test
  @DisplayName("SL162: the current key may not vouch for a foreign producer")
  default void currentKeyMayNotVerifyForForeignProducer() {
    K km = newKeyManagement();
    ProducerBinding foreign = foreignProducer();
    assertNotEquals(boundProducer(), foreign,
        "foreignProducer() must differ from boundProducer()");
    assertFalse(km.mayVerify(km.currentKeyId(), foreign.producerId(), foreign.tenantId()),
        "mayVerify must refuse the current key for the foreign producer " + foreign
            + " - otherwise every trusted key signs for every producer");
  }

  @Test
  @DisplayName("SL162: an unknown key may vouch for no producer")
  default void unknownKeyMayVerifyForNobody() {
    K km = newKeyManagement();
    ProducerBinding bound = boundProducer();
    assertFalse(km.mayVerify(UNKNOWN_KEY, bound.producerId(), bound.tenantId()));
  }

  @Test
  @DisplayName("SL162: mayVerify refuses null arguments with NullPointerException")
  default void mayVerifyRefusesNull() {
    K km = newKeyManagement();
    KeyId current = km.currentKeyId();
    ProducerBinding bound = boundProducer();
    assertThrows(NullPointerException.class,
        () -> km.mayVerify(null, bound.producerId(), bound.tenantId()));
    assertThrows(NullPointerException.class,
        () -> km.mayVerify(current, null, bound.tenantId()));
    assertThrows(NullPointerException.class,
        () -> km.mayVerify(current, bound.producerId(), null));
  }

  @Test
  @DisplayName("SL162: a revoked key reports REVOKED")
  default void revokedKeyReportsRevoked() {
    K km = newKeyManagement();
    Optional<KeyId> revoked = revokeKey(km);
    assumeTrue(revoked.isPresent(), "this key management declares no revocation (revokeKey)");
    assertEquals(KeyStatus.REVOKED, km.keyStatus(revoked.get()),
        "a revoked key must report REVOKED, so a consumer rejects its envelopes");
  }

  @Test
  @DisplayName("SL162: a rotated-out key reports ACCEPTED_FOR_VERIFICATION")
  default void rotatedOutKeyIsAcceptedForVerification() {
    K km = newKeyManagement();
    Optional<KeyId> rotated = rotateOutKey(km);
    assumeTrue(rotated.isPresent(), "this key management declares no rotation (rotateOutKey)");
    assertNotEquals(rotated.get(), km.currentKeyId(), "a rotated-out key is not the current one");
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, km.keyStatus(rotated.get()));
    assertTrue(km.resolveVerificationKey(rotated.get()).isPresent());
  }

  @Test
  @DisplayName("SL162: an expired key reports EXPIRED")
  default void expiredKeyReportsExpired() {
    K km = newKeyManagement();
    Optional<KeyId> expired = expireKey(km);
    assumeTrue(expired.isPresent(), "this key management declares no expiry (expireKey)");
    assertEquals(KeyStatus.EXPIRED, km.keyStatus(expired.get()));
  }
}
