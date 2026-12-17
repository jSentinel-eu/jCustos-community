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
package eu.jsentinel.jcustos.credential.webauthn.store;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The challenge store of the WebAuthn ceremonies (Architecture 2.2, 3.5, 6.5 of 00.86.00) on a
 * {@link SingleUseTokenStore} (ER07-B, open point 15). It is the {@code WebAuthnCeremonyStore}
 * of the architecture; the storage SPI is {@code SingleUseTokenStore<CeremonyRecord>}, and this
 * class adds the rules of the ceremonies on top.
 *
 * <ul>
 *   <li>{@link #open} draws a 32-byte challenge and a 128-bit {@link CeremonyId} from
 *       {@link SecureRandom}, stores the {@link CeremonyRecord} under the hash of the id with
 *       the binding digest as owner, and refuses with {@link CeremonyError.Throttled} when the
 *       binding or the store is full - nothing is displaced. Ceremonies of one binding do not
 *       touch each other ({@link SiblingRule#NONE}); the bound per binding is the owner bound
 *       of the underlying store.</li>
 *   <li>{@link #consume} accepts a ceremony exactly once: in the tenant, binding and kind it
 *       was opened for, before its expiry. A presentation in another tenant, binding or kind is
 *       refused <em>without</em> consuming the ceremony, so a party that learned the id cannot
 *       burn the holder's ceremony; the claim itself is the store's atomic single-use step.</li>
 *   <li>A store that throws is answered with {@link CeremonyError.Unavailable}: the ceremony
 *       fails closed.</li>
 * </ul>
 *
 * <p>Thread-safe as far as the underlying store is; immutable itself.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class WebAuthnCeremonyStore implements HasLogger {

  /** Default lifetime of a ceremony (open point 6: 2 minutes). */
  public static final Duration DEFAULT_TTL = Duration.ofMinutes(2);
  /** Default bound on the pending ceremonies of one binding in {@link #inMemory(Clock)}. */
  public static final int DEFAULT_MAX_PENDING_PER_BINDING = 8;
  /** Length of a challenge in bytes. */
  public static final int CHALLENGE_LENGTH = 32;

  /** Domain separator of the lookup key, so that it never equals another hash of the id. */
  private static final byte[] LOOKUP_DOMAIN =
      "jcustos/webauthn-ceremony/v1\u0000".getBytes(StandardCharsets.UTF_8);
  private static final Duration MIN_RETRY_AFTER = Duration.ofSeconds(1);

  private final SingleUseTokenStore<CeremonyRecord> store;
  private final Duration ttl;
  private final Clock clock;
  private final SecureRandom random;

  /**
   * @param store  the storage; it bounds the pending ceremonies per owner (binding) and in
   *               total, see {@code WebAuthnCeremonyStoreContract}; non-null
   * @param ttl    the lifetime of a ceremony; strictly positive
   * @param clock  the time source; non-null
   * @param random the source of challenges and ids; non-null
   */
  public WebAuthnCeremonyStore(SingleUseTokenStore<CeremonyRecord> store, Duration ttl,
                               Clock clock, SecureRandom random) {
    this.store = Objects.requireNonNull(store, "store must not be null");
    this.ttl = Objects.requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.random = Objects.requireNonNull(random, "random must not be null");
  }

  /**
   * A store in memory: {@link CapacityBound#DEFAULT_MAX_ENTRIES} ceremonies,
   * {@value #DEFAULT_MAX_PENDING_PER_BINDING} per binding, {@link #DEFAULT_TTL}.
   *
   * @param clock the time source; non-null
   * @return the store
   */
  public static WebAuthnCeremonyStore inMemory(Clock clock) {
    return new WebAuthnCeremonyStore(
        new InMemorySingleUseTokenStore<>(CapacityBound.DEFAULT_MAX_ENTRIES,
            DEFAULT_MAX_PENDING_PER_BINDING),
        DEFAULT_TTL, clock, new SecureRandom());
  }

  /** @return the lifetime of a ceremony */
  public Duration ttl() {
    return ttl;
  }

  /**
   * Opens a ceremony: draws challenge and id and stores the record.
   *
   * @param tenant  the tenant; non-null
   * @param binding the session or transaction; non-null
   * @param spec    kind, RP ID, account, UV requirement, key class and key list; non-null
   * @return the id and the stored record; {@link CeremonyError.Throttled} when the binding or the
   *         store is full; {@link CeremonyError.Unavailable} when the store fails
   * @throws IllegalArgumentException when {@code spec} describes a combination a ceremony cannot
   *                                  have (see {@link CeremonyRecord})
   */
  public Result<OpenedCeremony, CeremonyError> open(TenantId tenant, CeremonyBinding binding,
                                                    CeremonySpec spec) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    Objects.requireNonNull(spec, "spec must not be null");
    Instant now = clock.instant();
    TokenOwner owner = ownerOf(tenant, binding);
    CeremonyId id = CeremonyId.random(random);
    byte[] challenge = new byte[CHALLENGE_LENGTH];
    random.nextBytes(challenge);
    CeremonyRecord record = new CeremonyRecord(TokenPurpose.WEBAUTHN_CEREMONY, owner,
        lookupKey(id), now, now.plus(ttl), SingleUseState.OPEN, 0L, spec.kind(), spec.rpId(),
        challenge, spec.subject(), spec.userHandle(), spec.userVerification(),
        spec.acceptedKeys(), spec.credentialIds());
    Result<Integer, TokenCapacityExceeded> stored;
    try {
      stored = store.issueReplacingOpen(owner, List.of(record), now, SiblingRule.NONE);
    } catch (RuntimeException e) {
      logger().warn("webauthn/ceremony-store-unavailable: open of a {} ceremony failed: {}",
          spec.kind(), e.getClass().getName());
      return Result.failure(new CeremonyError.Unavailable());
    }
    if (stored instanceof Result.Failure<Integer, TokenCapacityExceeded> refused) {
      return Result.failure(new CeremonyError.Throttled(retryAfter(owner, refused.error(), now)));
    }
    return Result.success(new OpenedCeremony(id, record));
  }

  /**
   * Consumes a ceremony: exactly once, in its tenant, binding and kind, before its expiry.
   *
   * @param tenant   the tenant of the request that finishes the ceremony; non-null
   * @param id       the handle the browser sent back; non-null
   * @param binding  the binding of that request; non-null
   * @param expected the kind the caller finishes; non-null
   * @return the consumed record; {@link CeremonyError.ChallengeUnknownOrUsed} for an unknown,
   *         used, retired or foreign-tenant ceremony or another kind;
   *         {@link CeremonyError.ChallengeExpired} after the expiry;
   *         {@link CeremonyError.BindingMismatch} for another binding;
   *         {@link CeremonyError.Unavailable} when the store fails
   */
  public Result<CeremonyRecord, CeremonyError> consume(TenantId tenant, CeremonyId id,
                                                       CeremonyBinding binding,
                                                       CeremonyKind expected) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(id, "id must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    Objects.requireNonNull(expected, "expected must not be null");
    String key = lookupKey(id);
    try {
      Optional<CeremonyRecord> found = store.find(TokenPurpose.WEBAUTHN_CEREMONY, key);
      if (found.isEmpty() || !found.get().owner().tenant().equals(tenant)) {
        return Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
      }
      CeremonyRecord record = found.get();
      if (!record.boundTo(binding.digest())) {
        return Result.failure(new CeremonyError.BindingMismatch());
      }
      if (record.kind() != expected) {
        return Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
      }
      // Claim exactly the record whose binding and kind were checked (RF08).
      ClaimOutcome<CeremonyRecord> outcome = store.claim(record, clock.instant(),
          SiblingRule.NONE);
      return switch (outcome) {
        case ClaimOutcome.Claimed<CeremonyRecord> claimed -> Result.success(claimed.record());
        case ClaimOutcome.Expired<CeremonyRecord> ignored ->
            Result.failure(new CeremonyError.ChallengeExpired());
        case ClaimOutcome.Unknown<CeremonyRecord> ignored ->
            Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
        case ClaimOutcome.AlreadyUsed<CeremonyRecord> ignored ->
            Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
        case ClaimOutcome.Retired<CeremonyRecord> ignored ->
            Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
        case ClaimOutcome.Stale<CeremonyRecord> ignored ->
            Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
      };
    } catch (RuntimeException e) {
      logger().warn("webauthn/ceremony-store-unavailable: consume of a {} ceremony failed: {}",
          expected, e.getClass().getName());
      return Result.failure(new CeremonyError.Unavailable());
    }
  }

  /**
   * The number of open, unexpired ceremonies of a binding.
   *
   * @param tenant  the tenant; non-null
   * @param binding the binding; non-null
   * @return the number of pending ceremonies
   */
  public int pending(TenantId tenant, CeremonyBinding binding) {
    return store.openFor(ownerOf(tenant, binding), TokenPurpose.WEBAUTHN_CEREMONY,
        clock.instant()).size();
  }

  /**
   * Removes the expired ceremonies; for a periodic clean-up.
   *
   * @return the number of records removed
   */
  public int purgeExpired() {
    return store.purgeExpired(clock.instant());
  }

  /**
   * The owner of the ceremonies of a binding: the tenant and the hex digest of the binding.
   *
   * @param tenant  the tenant; non-null
   * @param binding the binding; non-null
   * @return the owner
   */
  public static TokenOwner ownerOf(TenantId tenant, CeremonyBinding binding) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    return new TokenOwner(tenant, HexFormat.of().formatHex(binding.digest()));
  }

  /**
   * The lookup key of a ceremony id: the hex SHA-256 of the id, domain-separated.
   *
   * @param id the ceremony id; non-null
   * @return 64 lower-case hex characters
   */
  public static String lookupKey(CeremonyId id) {
    Objects.requireNonNull(id, "id must not be null");
    try {
      MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
      sha256.update(LOOKUP_DOMAIN);
      return HexFormat.of().formatHex(sha256.digest(id.value().getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /**
   * When a refused open may be retried: when the binding's oldest pending ceremony expires, or
   * after one lifetime when the store as a whole is full.
   */
  private Duration retryAfter(TokenOwner owner, TokenCapacityExceeded refusal, Instant now) {
    Duration retry = ttl;
    if (refusal.scope() == TokenCapacityExceeded.Scope.OWNER) {
      try {
        retry = store.openFor(owner, TokenPurpose.WEBAUTHN_CEREMONY, now).stream()
            .map(CeremonyRecord::expiresAt)
            .min(Instant::compareTo)
            .map(earliest -> Duration.between(now, earliest))
            .orElse(ttl);
      } catch (RuntimeException e) {
        retry = ttl;
      }
    }
    return retry.compareTo(MIN_RETRY_AFTER) < 0 ? MIN_RETRY_AFTER : retry;
  }
}
