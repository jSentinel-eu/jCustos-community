package eu.jsentinel.jcustos.events.keys;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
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
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * In-memory {@link JCustosEventSigningKeyProvider} +
 * {@link JCustosEventVerificationKeyResolver} (Konzept §98). The default
 * key-management implementation for local setups and tests: it generates the
 * current key pair with the configured {@link SignatureAlgorithm} and supports
 * rotation and revocation without an API break.
 *
 * <p>Rotated-out keys stay {@link KeyStatus#ACCEPTED_FOR_VERIFICATION} for a
 * bounded grace window, so in-flight envelopes still verify; once the window
 * has passed they are {@link KeyStatus#EXPIRED} and a consumer rejects their
 * envelopes as {@code KeyExpired}. Before 00.87.00 (SL159, CWE-324, CWE-672)
 * the window was promised here but did not exist: a rotated-out key was
 * accepted for the lifetime of the process, so a rotation alone never
 * retired a leaked key. {@link #rotate(KeyId)} grants
 * {@link #DEFAULT_ROTATION_GRACE}, {@link #rotate(KeyId, Duration)} a grace of
 * the caller's choosing. A key that is known or suspected to be compromised
 * must still be {@linkplain #revoke(KeyId) revoked}: revocation takes effect
 * at once, the grace window does not.
 *
 * <p>Key-to-producer binding (JS-SEC-101): this manager generates every key
 * it trusts itself and cannot import a foreign public key, so all of its keys
 * belong to one party — the process that owns the instance. The two-argument
 * constructor therefore lets its keys vouch for any producer id. Pass the
 * producer ids to the three-argument constructor to confine the keys to them.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class InMemoryKeyManagement
    implements JCustosEventSigningKeyProvider, JCustosEventVerificationKeyResolver {

  // R00: id and key pair live in ONE immutable holder behind a single volatile
  // reference, so a reader can never observe the new id paired with the old key
  // material (or vice versa) — the previous two separate volatile stores made
  // exactly that interleaving possible during rotate().
  private record CurrentKey(KeyId keyId, KeyPair keyPair) {
  }

  /**
   * Grace window of {@link #rotate(KeyId)}: one hour, the longest acceptance
   * window a {@code ConsumePipeline} accepts by default
   * ({@code ConsumePipeline.DEFAULT_MAX_ACCEPTANCE_WINDOW}), so an envelope
   * signed just before the rotation can still be consumed.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Duration DEFAULT_ROTATION_GRACE = Duration.ofHours(1);

  private final SignatureAlgorithm algorithm;
  private final Supplier<Instant> clock;
  private final Map<KeyId, PublicKey> verificationKeys = new ConcurrentHashMap<>();
  private final Set<KeyId> revoked = ConcurrentHashMap.newKeySet();
  // SL159: rotated-out key -> end of its grace window (exclusive).
  private final Map<KeyId, Instant> retiredUntil = new ConcurrentHashMap<>();

  // null = not confined: every key of this single-party manager vouches for
  // any producer id (see the class Javadoc).
  private final Set<EventProducerId> boundProducers;
  private volatile CurrentKey current;

  /**
   * Creates a manager with a freshly generated initial key pair.
   *
   * @param algorithm the signature algorithm
   * @param initialKeyId the id of the initial signing key
   */
  public InMemoryKeyManagement(SignatureAlgorithm algorithm, KeyId initialKeyId) {
    this(algorithm, initialKeyId, null, false, Instant::now);
  }

  /**
   * Creates a manager with a freshly generated initial key pair whose grace
   * windows are measured against {@code clock}.
   *
   * @param algorithm the signature algorithm
   * @param initialKeyId the id of the initial signing key
   * @param clock the time source of the rotation grace windows
   * @since 00.87.00
   */
  public InMemoryKeyManagement(SignatureAlgorithm algorithm, KeyId initialKeyId,
      Supplier<Instant> clock) {
    this(algorithm, initialKeyId, null, false, clock);
  }

  /**
   * Creates a manager with a freshly generated initial key pair whose keys —
   * the initial one and every rotated one — may only vouch for the given
   * producers.
   *
   * @param algorithm the signature algorithm
   * @param initialKeyId the id of the initial signing key
   * @param boundProducers the producer ids the keys sign for; an empty set
   *     binds the keys to no producer, so every envelope is rejected
   * @since 00.84.00
   */
  public InMemoryKeyManagement(SignatureAlgorithm algorithm, KeyId initialKeyId,
      Set<EventProducerId> boundProducers) {
    this(algorithm, initialKeyId, boundProducers, Instant::now);
  }

  /**
   * Creates a manager whose keys may only vouch for the given producers and
   * whose grace windows are measured against {@code clock}.
   *
   * @param algorithm the signature algorithm
   * @param initialKeyId the id of the initial signing key
   * @param boundProducers the producer ids the keys sign for; an empty set
   *     binds the keys to no producer, so every envelope is rejected
   * @param clock the time source of the rotation grace windows
   * @since 00.87.00
   */
  public InMemoryKeyManagement(SignatureAlgorithm algorithm, KeyId initialKeyId,
      Set<EventProducerId> boundProducers, Supplier<Instant> clock) {
    this(algorithm, initialKeyId,
        Set.copyOf(Objects.requireNonNull(boundProducers, "boundProducers")), true, clock);
  }

  private InMemoryKeyManagement(SignatureAlgorithm algorithm, KeyId initialKeyId,
      Set<EventProducerId> boundProducers, boolean confined, Supplier<Instant> clock) {
    this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
    this.clock = Objects.requireNonNull(clock, "clock");
    Objects.requireNonNull(initialKeyId, "initialKeyId");
    this.boundProducers = confined ? boundProducers : null;
    KeyPair pair = algorithm.generateKeyPair();
    verificationKeys.put(initialKeyId, pair.getPublic());
    this.current = new CurrentKey(initialKeyId, pair);
  }

  @Override
  public KeyId currentKeyId() {
    return current.keyId();
  }

  @Override
  public PrivateKey currentSigningKey() {
    return current.keyPair().getPrivate();
  }

  @Override
  public SignatureAlgorithm currentAlgorithm() {
    return algorithm;
  }

  @Override
  public SigningKeySnapshot signingSnapshot() {
    // One volatile read — keyId and private key are guaranteed to belong to
    // the same key generation even while rotate() runs concurrently (R00).
    CurrentKey snapshot = current;
    return new SigningKeySnapshot(snapshot.keyId(), algorithm, snapshot.keyPair().getPrivate());
  }

  @Override
  public Optional<PublicKey> resolveVerificationKey(KeyId keyId) {
    return Optional.ofNullable(verificationKeys.get(Objects.requireNonNull(keyId, "keyId")));
  }

  /**
   * {@inheritDoc}
   *
   * <p>A rotated-out key is {@link KeyStatus#ACCEPTED_FOR_VERIFICATION} until
   * its grace window has passed and {@link KeyStatus#EXPIRED} from then on
   * (SL159). Its public key stays resolvable, so a consumer names the precise
   * cause ({@code KeyExpired}) instead of an unknown key.</p>
   */
  @Override
  public KeyStatus keyStatus(KeyId keyId) {
    Objects.requireNonNull(keyId, "keyId");
    if (revoked.contains(keyId)) {
      return KeyStatus.REVOKED;
    }
    if (!verificationKeys.containsKey(keyId)) {
      return KeyStatus.UNKNOWN;
    }
    if (keyId.equals(current.keyId())) {
      return KeyStatus.ACTIVE;
    }
    Instant graceEnd = retiredUntil.get(keyId);
    if (graceEnd == null || !clock.get().isBefore(graceEnd)) {
      // No recorded window is impossible for a rotated-out key; fail closed.
      return KeyStatus.EXPIRED;
    }
    return KeyStatus.ACCEPTED_FOR_VERIFICATION;
  }

  @Override
  public boolean mayVerify(KeyId keyId, EventProducerId producerId, TenantId tenantId) {
    Objects.requireNonNull(keyId, "keyId");
    Objects.requireNonNull(producerId, "producerId");
    Objects.requireNonNull(tenantId, "tenantId");
    if (!verificationKeys.containsKey(keyId)) {
      return false;
    }
    KeyStatus status = keyStatus(keyId);
    if (status == KeyStatus.EXPIRED || status == KeyStatus.REVOKED) {
      // SL159: a key past its grace window vouches for nobody any more; nor
      // does a revoked key (SL162, as JdkKeyStoreKeyManagement since SL161).
      return false;
    }
    return boundProducers == null || boundProducers.contains(producerId);
  }

  /**
   * Rotates to a freshly generated key. The previous key stays valid for
   * verification for {@link #DEFAULT_ROTATION_GRACE} and is
   * {@link KeyStatus#EXPIRED} afterwards — see
   * {@link #rotate(KeyId, Duration)}.
   *
   * <p>A rotation does not retire a compromised key at once: whoever holds
   * its private key can still sign accepted envelopes until the grace window
   * has passed. Call {@link #revoke(KeyId)} for a key that is known or
   * suspected to be compromised.</p>
   *
   * @param newKeyId the id of the new signing key
   * @throws IllegalArgumentException if {@code newKeyId} is the current key,
   *     a rotated-out key or a revoked key (since 00.87.00)
   */
  public void rotate(KeyId newKeyId) {
    rotate(newKeyId, DEFAULT_ROTATION_GRACE);
  }

  /**
   * Rotates to a freshly generated key. The previous key stays
   * {@link KeyStatus#ACCEPTED_FOR_VERIFICATION} for {@code grace} — long
   * enough for envelopes signed before the rotation to be consumed — and is
   * {@link KeyStatus#EXPIRED} afterwards (SL159). A key rotated out earlier
   * keeps its own window.
   *
   * <p>Revoke a compromised key with {@link #revoke(KeyId)} instead of
   * relying on the grace window.</p>
   *
   * @param newKeyId the id of the new signing key; it must not have been used
   *     by this manager before — a known id would silently replace the public
   *     key of in-flight envelopes, and a revoked id would yield a signer
   *     whose every envelope is rejected
   * @param grace how long the previous key is still accepted; zero retires
   *     it at once, a negative value is refused
   * @throws IllegalArgumentException if {@code newKeyId} is the current key,
   *     a rotated-out key or a revoked key, or if {@code grace} is negative
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public synchronized void rotate(KeyId newKeyId, Duration grace) {
    Objects.requireNonNull(newKeyId, "newKeyId");
    Objects.requireNonNull(grace, "grace");
    if (grace.isNegative()) {
      throw new IllegalArgumentException("grace must not be negative, was " + grace);
    }
    if (verificationKeys.containsKey(newKeyId) || revoked.contains(newKeyId)) {
      throw new IllegalArgumentException(
          "key id " + newKeyId.value() + " was already used by this key management");
    }
    KeyPair pair = algorithm.generateKeyPair();
    // Record the end of the outgoing key's window BEFORE it stops being the
    // current key, so no reader sees it rotated out without a window.
    KeyId outgoing = current.keyId();
    retiredUntil.put(outgoing, clock.get().plus(grace));
    // Publish the verification key BEFORE swapping the holder, so any reader
    // that already sees the new current key can also resolve it (R00). The
    // holder itself is swapped in a single volatile store.
    verificationKeys.put(newKeyId, pair.getPublic());
    this.current = new CurrentKey(newKeyId, pair);
  }

  /**
   * Revokes a key; subsequent {@link #keyStatus(KeyId)} reports
   * {@link KeyStatus#REVOKED}. Unlike the grace window of a
   * {@link #rotate(KeyId) rotation} this takes effect at once — the way to
   * retire a key that is known or suspected to be compromised. Revoking the
   * current key leaves the manager without a usable signing key until the
   * next rotation.
   *
   * @param keyId the key to revoke
   */
  public void revoke(KeyId keyId) {
    revoked.add(Objects.requireNonNull(keyId, "keyId"));
  }
}
