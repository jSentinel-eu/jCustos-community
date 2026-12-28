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
 *   <li><strong>Two capacity budgets</strong> (since 00.87.00, WA-CAP, decision S4b-D3): the
 *       unauthenticated {@link CeremonyKind#PASSWORDLESS passwordless} sign-in is stored under
 *       {@link TokenPurpose#WEBAUTHN_PASSWORDLESS_CEREMONY}, every ceremony of a known account -
 *       registration, second factor, step-up, enrolment - under
 *       {@link TokenPurpose#WEBAUTHN_CEREMONY} ({@link #purposeOf(CeremonyKind)}). With the
 *       constructor that takes two stores, each budget has a store of its own, so anonymous
 *       starts that fill their store cannot refuse the second factor or the step-up of a
 *       signed-in person. The bound per binding applies within each budget.</li>
 *   <li>{@link #consume} accepts a ceremony exactly once: in the tenant, binding and kind it
 *       was opened for, before its expiry. A presentation in another tenant, binding or kind is
 *       refused <em>without</em> consuming the ceremony, so a party that learned the id cannot
 *       burn the holder's ceremony; the claim itself is the store's atomic single-use step. The
 *       binding is compared by its {@linkplain CeremonyBinding#digest() digest} - key, scope and,
 *       since 00.87.00 (SC052), the origin.</li>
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
  /**
   * The share of a total capacity, in percent, that {@link #defaultPasswordlessBudget(int)}
   * gives to the passwordless ceremonies.
   *
   * @since 00.87.00
   */
  public static final int DEFAULT_PASSWORDLESS_SHARE_PERCENT = 40;
  /** Length of a challenge in bytes. */
  public static final int CHALLENGE_LENGTH = 32;

  /** Domain separator of the lookup key, so that it never equals another hash of the id. */
  private static final byte[] LOOKUP_DOMAIN =
      "jcustos/webauthn-ceremony/v1\u0000".getBytes(StandardCharsets.UTF_8);
  private static final Duration MIN_RETRY_AFTER = Duration.ofSeconds(1);

  private final SingleUseTokenStore<CeremonyRecord> accountStore;
  private final SingleUseTokenStore<CeremonyRecord> passwordlessStore;
  private final Duration ttl;
  private final Clock clock;
  private final SecureRandom random;

  /**
   * A store on one storage for both capacity budgets. The passwordless ceremonies and those of
   * a known account are kept under different purposes ({@link #purposeOf(CeremonyKind)}); whether
   * they share the total bound depends on the storage: {@code InMemorySingleUseTokenStore}
   * bounds all its records together, the Eclipse Store bounds each purpose on its own. Use
   * {@link #WebAuthnCeremonyStore(SingleUseTokenStore, SingleUseTokenStore, Duration, Clock,
   * SecureRandom)} with two stores for a budget of its own on every storage.
   *
   * @param store  the storage; it bounds the pending ceremonies per owner (binding) and in
   *               total, see {@code WebAuthnCeremonyStoreContract}; non-null
   * @param ttl    the lifetime of a ceremony; strictly positive
   * @param clock  the time source; non-null
   * @param random the source of challenges and ids; non-null
   */
  public WebAuthnCeremonyStore(SingleUseTokenStore<CeremonyRecord> store, Duration ttl,
                               Clock clock, SecureRandom random) {
    this(store, store, ttl, clock, random);
  }

  /**
   * A store with a capacity budget of its own for the passwordless ceremonies (WA-CAP, decision
   * S4b-D3): the unauthenticated {@link CeremonyKind#PASSWORDLESS} sign-in opens its ceremonies
   * in {@code passwordlessStore}, every other kind in {@code accountStore}. A passwordless
   * ceremony presented as another kind, or the reverse, is unknown in the store that is asked.
   *
   * @param accountStore      the storage of the ceremonies of a known account - registration,
   *                          second factor, step-up and enrolment; it bounds them per owner
   *                          (binding) and in total; non-null
   * @param passwordlessStore the storage of the passwordless ceremonies, bounded the same way;
   *                          may be the same instance as {@code accountStore}; non-null
   * @param ttl               the lifetime of a ceremony; strictly positive
   * @param clock             the time source; non-null
   * @param random            the source of challenges and ids; non-null
   * @since 00.87.00
   */
  public WebAuthnCeremonyStore(SingleUseTokenStore<CeremonyRecord> accountStore,
                               SingleUseTokenStore<CeremonyRecord> passwordlessStore,
                               Duration ttl, Clock clock, SecureRandom random) {
    this.accountStore = Objects.requireNonNull(accountStore, "accountStore must not be null");
    this.passwordlessStore = Objects.requireNonNull(passwordlessStore,
        "passwordlessStore must not be null");
    this.ttl = Objects.requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.random = Objects.requireNonNull(random, "random must not be null");
  }

  /**
   * A store in memory: {@link CapacityBound#DEFAULT_MAX_ENTRIES} ceremonies in two budgets -
   * {@link #defaultPasswordlessBudget(int)} of them for the passwordless sign-in, the rest for
   * the ceremonies of a known account -, {@value #DEFAULT_MAX_PENDING_PER_BINDING} per binding
   * in each budget, {@link #DEFAULT_TTL}.
   *
   * @param clock the time source; non-null
   * @return the store
   */
  public static WebAuthnCeremonyStore inMemory(Clock clock) {
    int passwordless = defaultPasswordlessBudget(CapacityBound.DEFAULT_MAX_ENTRIES);
    return new WebAuthnCeremonyStore(
        new InMemorySingleUseTokenStore<>(CapacityBound.DEFAULT_MAX_ENTRIES - passwordless,
            DEFAULT_MAX_PENDING_PER_BINDING),
        new InMemorySingleUseTokenStore<>(passwordless, DEFAULT_MAX_PENDING_PER_BINDING),
        DEFAULT_TTL, clock, new SecureRandom());
  }

  /**
   * The default capacity budget of the passwordless ceremonies within a total capacity:
   * {@value #DEFAULT_PASSWORDLESS_SHARE_PERCENT} percent of it, at least one ceremony and at
   * least one less than the total, so that both budgets can hold a ceremony.
   *
   * @param total the capacity of both budgets together; at least 2
   * @return the passwordless budget; the ceremonies of a known account get the rest
   * @throws IllegalArgumentException when {@code total} is below 2
   * @since 00.87.00
   */
  public static int defaultPasswordlessBudget(int total) {
    if (total < 2) {
      throw new IllegalArgumentException("two capacity budgets need a total of at least 2, was "
          + total);
    }
    long share = (long) total * DEFAULT_PASSWORDLESS_SHARE_PERCENT / 100;
    return (int) Math.max(1, Math.min(share, total - 1L));
  }

  /**
   * The purpose a ceremony of a kind is stored under: {@link TokenPurpose#WEBAUTHN_PASSWORDLESS_CEREMONY}
   * for the passwordless sign-in, {@link TokenPurpose#WEBAUTHN_CEREMONY} for every kind that
   * names an account ({@link CeremonyKind#namesAccount()}).
   *
   * @param kind the kind; non-null
   * @return the purpose
   * @since 00.87.00
   */
  public static TokenPurpose purposeOf(CeremonyKind kind) {
    Objects.requireNonNull(kind, "kind must not be null");
    return kind.namesAccount()
        ? TokenPurpose.WEBAUTHN_CEREMONY
        : TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY;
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
   *         budget of the kind is full; {@link CeremonyError.Unavailable} when the store fails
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
    TokenPurpose purpose = purposeOf(spec.kind());
    SingleUseTokenStore<CeremonyRecord> store = storeFor(spec.kind());
    CeremonyRecord record = new CeremonyRecord(purpose, owner,
        lookupKey(id), now, now.plus(ttl), SingleUseState.OPEN, 0L, spec.kind(), spec.rpId(),
        challenge, spec.subject(), spec.userHandle(), spec.userVerification(),
        spec.acceptedKeys(), spec.credentialIds(), spec.removalEpoch());
    Result<Integer, TokenCapacityExceeded> stored;
    try {
      stored = store.issueReplacingOpen(owner, List.of(record), now, SiblingRule.NONE);
    } catch (RuntimeException e) {
      logger().warn("webauthn/ceremony-store-unavailable: open of a {} ceremony failed: {}",
          spec.kind(), e.getClass().getName());
      return Result.failure(new CeremonyError.Unavailable());
    }
    if (stored instanceof Result.Failure<Integer, TokenCapacityExceeded> refused) {
      return Result.failure(new CeremonyError.Throttled(
          retryAfter(store, purpose, owner, refused.error(), now)));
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
      // Looked up in the budget of the expected kind: a ceremony of the other budget is unknown
      SingleUseTokenStore<CeremonyRecord> store = storeFor(expected);
      Optional<CeremonyRecord> found = store.find(purposeOf(expected), key);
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
   * The number of open, unexpired ceremonies of a binding, in both budgets.
   *
   * @param tenant  the tenant; non-null
   * @param binding the binding; non-null
   * @return the number of pending ceremonies
   */
  public int pending(TenantId tenant, CeremonyBinding binding) {
    TokenOwner owner = ownerOf(tenant, binding);
    Instant now = clock.instant();
    return accountStore.openFor(owner, TokenPurpose.WEBAUTHN_CEREMONY, now).size()
        + passwordlessStore.openFor(owner, TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY, now)
        .size();
  }

  /**
   * Removes the expired ceremonies; for a periodic clean-up.
   *
   * @return the number of records removed
   */
  public int purgeExpired() {
    Instant now = clock.instant();
    int removed = accountStore.purgeExpired(now);
    if (passwordlessStore != accountStore) {
      removed += passwordlessStore.purgeExpired(now);
    }
    return removed;
  }

  /** The storage of the budget a kind belongs to. */
  private SingleUseTokenStore<CeremonyRecord> storeFor(CeremonyKind kind) {
    return kind.namesAccount() ? accountStore : passwordlessStore;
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
   * after one lifetime when the budget as a whole is full.
   */
  private Duration retryAfter(SingleUseTokenStore<CeremonyRecord> store, TokenPurpose purpose,
                              TokenOwner owner, TokenCapacityExceeded refusal, Instant now) {
    Duration retry = ttl;
    if (refusal.scope() == TokenCapacityExceeded.Scope.OWNER) {
      try {
        retry = store.openFor(owner, purpose, now).stream()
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
