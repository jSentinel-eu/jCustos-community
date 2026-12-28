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
package eu.jsentinel.jcustos.authentication;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.audit.TokenRotated;
import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHashers;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Access + rotating refresh token issuance on top of a
 * {@link RefreshTokenStore}.
 * <p>
 * Three operations:
 * <ol>
 *   <li>{@link #issue(SubjectId) issue(subject)} — issues a fresh
 *       {@link TokenPair} {@code (accessPlain, refreshPlain)}.
 *       Only the refresh token's hash reaches the store; the
 *       access token is returned to the caller verbatim and the
 *       framework does <strong>not</strong> persist it (apps that
 *       want stateless access tokens hand back a JWT, apps with
 *       a session-store cache it themselves).</li>
 *   <li>{@link #rotate(String) rotate(refreshPlain)} — claims the
 *       old refresh token and stores its successor in one store
 *       operation, {@link RefreshTokenStore#rotate rotate}, and then
 *       issues the fresh access + refresh pair, emitting
 *       {@link TokenRotated} (JS-SEC-071, CWE-367: two concurrent
 *       rotations of the same token yield exactly one pair;
 *       JS-SEC-129, CWE-367, CWE-613: a revocation cannot slip between
 *       the check, the claim and the storing of the successor).
 *       Returns empty on every failure mode
 *       (unknown, wrong tenant, revoked, replaced, expired) — the
 *       caller must <strong>not</strong> retry with a different
 *       reason. A token that was already consumed is a
 *       <em>replay</em> (CWE-294): the token family — every
 *       successor reachable through {@code replacedByHash} — is
 *       revoked and a {@link CredentialVerificationFailed} with
 *       {@link InternalAuditEventType#REFRESH_TOKEN_REPLAY} is
 *       emitted, so the legitimate holder is signed out and the
 *       incident is visible. When the family cannot be walked to its
 *       end, every refresh token of the subject is revoked instead
 *       (SB09, see "Family revocation" below). Operators who prefer the
 *       broader response in every case call
 *       {@link #revokeAll(SubjectId)}.</li>
 *   <li>{@link #revoke(String) revoke(refreshPlain)} — marks the
 *       refresh token revoked. When the token was already rotated,
 *       every successor reachable from it is revoked as well, so a
 *       logout that arrives just after a rotation still ends the
 *       chain (JS-SEC-129); with the same subject-wide fallback when
 *       the chain cannot be walked to its end (SB09).</li>
 * </ol>
 *
 * <p>Replay defence: when {@link #rotate rotate} is called with a
 * refresh token that already has
 * {@link RefreshTokenRecord#replacedByHash() replacedByHash}, that
 * is a strong signal of replay — the token was already rotated.
 * The service refuses the request and revokes the chain of successors.
 *
 * <h2>Family revocation (SB09, CWE-613, CWE-754)</h2>
 * <p>The family is found by walking {@code replacedByHash} from the
 * presented token to the newest successor. The walk is complete when it
 * reaches a record without a successor. It is <em>incomplete</em> when a
 * successor named by a link cannot be found in the store (purged, evicted or
 * deleted), when a hash appears a second time (a cyclic, corrupted store), or
 * when it reaches a safety bound of 10 000 hops - a holder
 * of a stolen token who rotates faster than that would otherwise keep the
 * head of the chain. An incomplete walk does not end silently: the service
 * fails closed and revokes every refresh token of the subject in this tenant
 * through {@link RefreshTokenStore#deleteBySubject(TenantId, SubjectId, Instant)},
 * which also leaves the "invalid before" mark, so a rotation running at the
 * same time cannot store a successor afterwards. It logs
 * {@code authentication/refresh-token-family-walk-incomplete} (without any
 * token hash) and emits a {@link CredentialVerificationFailed} with
 * {@link InternalAuditEventType#REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE}. The
 * subject's other devices are signed out as well; a legitimate client that
 * rotates at its regular pace never comes near the bound.</p>
 *
 * <p>{@link #revokeAll(SubjectId)} leaves an "invalid before" mark in the
 * store. {@link #issue} and {@link #rotate} hand the store records stamped
 * with the instant they read at their start; a record older than the mark
 * is refused, so an operation that began before the revocation cannot
 * finish after it (JS-SEC-129, CWE-613). A record stamped with the instant
 * of the mark itself is kept: within one tick of the clock the order of the
 * two cannot be told, and a sign-in that follows a revocation must work. The guarantees hold with a store
 * that implements the atomic operations — both shipped stores do. Since 00.87.00 (SC055) the
 * operations are abstract; a store that extends {@link LegacyRefreshTokenStore} keeps the former
 * non-atomic implementations, and the service logs
 * {@value LegacyRefreshTokenStore#NOT_ATOMIC_CODE} once per store class when it is built and
 * answers {@code false} from {@link #storeIsAtomic()}.
 *
 * <h2>Account state (SB08, CWE-613, CWE-285)</h2>
 * <p>The service judges a refresh token by its record alone. Without a gate it
 * does <strong>not</strong> look at the account the token was issued for: a
 * subject whose account was disabled, locked or marked compromised keeps
 * renewing its pair - and every rotation sets a new refresh expiry, so the
 * renewals have no end. A caller that runs the service without a gate checks
 * the account before it hands out a pair, or configures one with
 * {@link #withSignInGate(SubjectSignInGate)};
 * {@link eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate}
 * is the shipped gate over a credential store. With a gate:</p>
 * <ul>
 *   <li>{@link #issue} asks it first and throws an
 *       {@link IllegalStateException} with the code
 *       {@value #ACCOUNT_INACTIVE_CODE} when it refuses;</li>
 *   <li>{@link #rotate} asks it after the token checks and before the claim.
 *       A refusal revokes every refresh token of the subject
 *       ({@link #revokeAll}, which also leaves the "invalid before" mark),
 *       emits a {@link CredentialVerificationFailed} with
 *       {@link InternalAuditEventType#REFRESH_TOKEN_ACCOUNT_INACTIVE} and
 *       answers empty.</li>
 * </ul>
 * <p>A gate that cannot decide - its credential store is down or times out -
 * is not taken for a refusal (RF04, {@link SubjectSignInGate#judge}):
 * {@link #rotate} answers empty but revokes nothing and audits nothing, so the
 * same token rotates once the store answers again, and {@link #issue} throws
 * with the code {@value #SIGN_IN_GATE_UNAVAILABLE_CODE}. A store outage
 * therefore costs the renewals that fall into it, not every session of every
 * active user, and the audit trail keeps
 * {@code REFRESH_TOKEN_ACCOUNT_INACTIVE} for accounts that really are
 * inactive.</p>
 * <p>The gate is asked on each renewal; a status change takes effect at the
 * next one. To end the renewals at the moment of the change, wire a
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
 * into {@code CredentialLifecycleService} and {@code MassCredentialStatusChange}
 * as well, which revokes the subject's tokens when the account is disabled,
 * locked or marked compromised.</p>
 *
 * <h2>Store growth (SB05, CWE-770)</h2>
 * <p>Every rotation keeps the consumed record in the store as the replay
 * anchor and adds its successor; the anchor stays until the refresh-token
 * lifetime ({@code refreshTtl}, 30 days by default) has passed. The store
 * therefore grows by one record per rotation. Both shipped stores are bounded
 * - {@link InMemoryRefreshTokenStore} and the Eclipse-Store store drop expired
 * records first and the oldest record after that, and warn when a rotated,
 * unexpired record is dropped, because a replay of that token is then refused
 * as unknown instead of being recognised. A store without such a bound or
 * self-cleaning needs a regular call of {@link #purgeExpired()}; nothing in
 * jCustos schedules one.</p>
 *
 * <p>Bound to one {@link TenantId} at construction.
 */
@ExperimentalJCustosApi
public final class TokenService implements HasLogger {

  /** Default token entropy in bytes (256 bits). */
  public static final int DEFAULT_TOKEN_BYTES = 32;

  /**
   * Diagnostic code of the {@link IllegalStateException} that {@link #issue}
   * throws when a concurrent {@link #revokeAll} overtook it (JS-SEC-129).
   *
   * @since 00.84.00
   */
  public static final String SUPERSEDED_CODE = "authentication/refresh-token-superseded";

  /**
   * Diagnostic code of the {@link IllegalStateException} that {@link #issue}
   * throws when the {@link SubjectSignInGate} refuses the subject (SB08).
   *
   * @since 00.84.30
   */
  public static final String ACCOUNT_INACTIVE_CODE = "authentication/account-inactive";

  /**
   * Diagnostic code of the {@link IllegalStateException} that {@link #issue}
   * throws when the {@link SubjectSignInGate} could not decide whether the
   * subject may sign in (RF04) - its store failed, for example. The caller
   * treats it like a failed sign-in; nothing is stored or revoked.
   *
   * @since 00.84.30
   */
  public static final String SIGN_IN_GATE_UNAVAILABLE_CODE =
      "authentication/sign-in-gate-unavailable";

  private final RefreshTokenStore store;
  private final TokenHasher hasher;
  private final JCustosAuditService auditService;
  private final TenantId tenant;
  private final Clock clock;
  private final Supplier<String> tokenSource;
  private final Duration accessTtl;
  private final Duration refreshTtl;
  /** Asked before a pair is issued or rotated (SB08); allow-all by default. */
  private final SubjectSignInGate signInGate;
  /** ER33 (CWE-778): a failing sink is reported, not dropped without a trace. */
  private final SafeAuditPublisher audit = new SafeAuditPublisher(TokenService.class);
  /**
   * SC055: the store classes already reported as not atomic - once per class, not per service:
   * {@link #withSignInGate} copies the service, and applications may build one per request.
   * Bounded by the number of store classes.
   */
  private static final Set<Class<?>> REPORTED_NOT_ATOMIC = ConcurrentHashMap.newKeySet();

  /**
   * Convenience constructor: tenant {@link TenantId#DEFAULT},
   * system clock, 256-bit token source, 15-min access TTL, 30-day
   * refresh TTL.
   *
   * @param store        backing store; non-null
   * @param hasher       deterministic token hasher; non-null
   * @param auditService audit sink; non-null
   */
  public TokenService(RefreshTokenStore store,
                      TokenHasher hasher,
                      JCustosAuditService auditService) {
    this(store, hasher, auditService, TenantId.DEFAULT, Clock.systemUTC(),
        defaultTokenSource(),
        Duration.ofMinutes(15), Duration.ofDays(30));
  }

  /**
   * Full constructor.
   *
   * @param store        backing store; non-null
   * @param hasher       deterministic token hasher used to hash refresh
   *                     tokens for lookup; non-null
   * @param auditService audit sink; non-null
   * @param tenant       tenant scope; {@code null} becomes
   *                     {@link TenantId#DEFAULT}
   * @param clock        time source; non-null
   * @param tokenSource  plain-token supplier; non-null
   * @param accessTtl    access-token lifetime; strictly positive
   * @param refreshTtl   refresh-token lifetime; strictly positive
   */
  public TokenService(RefreshTokenStore store,
                      TokenHasher hasher,
                      JCustosAuditService auditService,
                      TenantId tenant,
                      Clock clock,
                      Supplier<String> tokenSource,
                      Duration accessTtl,
                      Duration refreshTtl) {
    this(store, hasher, auditService, tenant, clock, tokenSource, accessTtl, refreshTtl,
        SubjectSignInGate.allowAll());
  }

  private TokenService(RefreshTokenStore store,
                       TokenHasher hasher,
                       JCustosAuditService auditService,
                       TenantId tenant,
                       Clock clock,
                       Supplier<String> tokenSource,
                       Duration accessTtl,
                       Duration refreshTtl,
                       SubjectSignInGate signInGate) {
    this.store = requireNonNull(store, "store must not be null");
    this.hasher = requireNonNull(hasher, "hasher must not be null");
    this.auditService = requireNonNull(auditService, "auditService must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.tokenSource = requireNonNull(tokenSource, "tokenSource must not be null");
    this.accessTtl = requirePositive(accessTtl, "accessTtl");
    this.refreshTtl = requirePositive(refreshTtl, "refreshTtl");
    this.signInGate = requireNonNull(signInGate, "signInGate must not be null");
    if (!LegacyRefreshTokenStore.isAtomic(store)
        && REPORTED_NOT_ATOMIC.add(store.getClass())) {
      // SC055 (CWE-367, CWE-613): no token value and no subject in the line
      logger().warn("{}: the refresh-token store {} keeps a non-atomic implementation of "
              + "rotate, saveUnlessInvalidated or deleteBySubject(tenant, subject, "
              + "invalidBefore) from LegacyRefreshTokenStore; a revocation that races a rotation "
              + "or an issuance can be lost. Implement all three atomically and run "
              + "RefreshTokenStoreContract.", LegacyRefreshTokenStore.NOT_ATOMIC_CODE,
          store.getClass().getName());
    }
  }

  /**
   * Returns a copy of this service that asks {@code gate} whether the subject
   * may still be signed in before it issues or rotates a pair (SB08, CWE-613,
   * CWE-285) - see the class comment, section "Account state". The copy
   * shares the store, so tokens issued by either instance are the same tokens.
   *
   * @param gate the gate; non-null. {@link SubjectSignInGate#allowAll()}
   *             restores the behaviour without a gate
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  public TokenService withSignInGate(SubjectSignInGate gate) {
    return new TokenService(store, hasher, auditService, tenant, clock, tokenSource,
        accessTtl, refreshTtl, requireNonNull(gate, "gate must not be null"));
  }

  /**
   * @return {@code true} when a gate other than {@link SubjectSignInGate#allowAll()}
   *     is configured, so that issuing and rotating check the account (SB08)
   * @since 00.84.30
   */
  public boolean checksAccountState() {
    return signInGate != SubjectSignInGate.allowAll();
  }

  /**
   * Whether the store of this service implements the atomic operations itself (SC055, CWE-367):
   * {@code false} for a store that keeps a non-atomic implementation of
   * {@link LegacyRefreshTokenStore}. {@code true} does not prove atomicity - only
   * {@code RefreshTokenStoreContract} does - it says that the store did not choose the
   * non-atomic implementation. The bootstrap reads it for {@code dx/refresh-tokens-store-not-atomic}.
   *
   * @return {@code false} when a revocation that races a rotation can be lost
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean storeIsAtomic() {
    return LegacyRefreshTokenStore.isAtomic(store);
  }

  /**
   * @param store        backing store; non-null
   * @param hasher       <strong>deterministic</strong> password hasher; non-null
   * @param auditService audit sink; non-null
   * @deprecated since 00.75.10 — pass a {@link TokenHasher} (e.g.
   *     {@link eu.jsentinel.jcustos.credential.token.Sha256TokenHasher}).
   *     A {@link PasswordHasher} is accepted only when deterministic; a
   *     salted KDF is rejected at construction (CWE-208 / CWE-640).
   */
  @Deprecated(forRemoval = true)
  public TokenService(RefreshTokenStore store,
                      PasswordHasher hasher,
                      JCustosAuditService auditService) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService);
  }

  /**
   * @param store        backing store; non-null
   * @param hasher       <strong>deterministic</strong> password hasher; non-null
   * @param auditService audit sink; non-null
   * @param tenant       tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param clock        time source; non-null
   * @param tokenSource  plain-token supplier; non-null
   * @param accessTtl    access-token lifetime; strictly positive
   * @param refreshTtl   refresh-token lifetime; strictly positive
   * @deprecated since 00.75.10 — pass a {@link TokenHasher}; a salted
   *     {@link PasswordHasher} is rejected at construction.
   */
  @Deprecated(forRemoval = true)
  public TokenService(RefreshTokenStore store,
                      PasswordHasher hasher,
                      JCustosAuditService auditService,
                      TenantId tenant,
                      Clock clock,
                      Supplier<String> tokenSource,
                      Duration accessTtl,
                      Duration refreshTtl) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService, tenant, clock,
        tokenSource, accessTtl, refreshTtl);
  }

  /**
   * Issues a fresh access + refresh pair for a single-step sign-in, where the
   * authentication happened immediately before this call. Equivalent to
   * {@link #issue(SubjectId, Instant) issue(subjectId, clock.instant())}. A
   * sign-in in two steps (password, then a second factor) must call
   * {@link #issue(SubjectId, Instant)} with the instant of its first step:
   * this method judges the revocation against the instant of the call and
   * so serves a sign-in whose password step predates a password reset
   * (SC016).
   *
   * @param subjectId subject the new pair authenticates; non-null
   * @return issued pair
   * @throws IllegalStateException with the codes and in the cases of
   *     {@link #issue(SubjectId, Instant)}
   */
  public TokenPair issue(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    return issue(subjectId, clock.instant());
  }

  /**
   * Issues a fresh access + refresh pair for an authentication that happened
   * at {@code authenticatedAt}. The refresh token is persisted (hash-only);
   * the access token is returned verbatim and not persisted.
   *
   * <p>The stored record carries {@code authenticatedAt} as its
   * {@link RefreshTokenRecord#createdAt() createdAt}, which the store
   * compares with the subject's "invalid before" mark: an authentication
   * older than a {@link #revokeAll(SubjectId)} - a password change or reset
   * between the password step and the second factor - gets no pair (SC016,
   * CWE-613, CWE-367). An instant in the future is capped at the current
   * instant, never moved forward, so a clock running ahead cannot widen the
   * window. Both lifetimes count from the current instant: the access token
   * expires {@code accessTtl} and the refresh token {@code refreshTtl} after
   * issuance, as with {@link #issue(SubjectId)}. Pass the instant from the
   * same time source as this service's clock.
   *
   * @param subjectId       subject the new pair authenticates; non-null
   * @param authenticatedAt instant of the earliest authentication step that
   *                        led to this pair, for example the password check of
   *                        a sign-in in two steps; non-null
   * @return issued pair
   * @throws IllegalStateException with the code
   *     {@value #SUPERSEDED_CODE} when {@link #revokeAll(SubjectId)} for the
   *     same subject completed after {@code authenticatedAt} and before this
   *     call stored the token (JS-SEC-129, SC016): the authentication that led
   *     here predates the revocation, so no pair is handed out. The caller
   *     treats it like a failed sign-in; a new sign-in succeeds. "After" is
   *     judged by the clock: a revocation that read the same instant as the
   *     authentication does not refuse it - the store keeps a record created
   *     at the mark - so that a sign-in which follows a revocation within one
   *     clock tick is served. The window this leaves is one tick of the clock.
   * @throws IllegalStateException with the code {@value #ACCOUNT_INACTIVE_CODE}
   *     when the configured {@link SubjectSignInGate} refuses the subject
   *     (SB08); nothing is stored
   * @throws IllegalStateException with the code
   *     {@value #SIGN_IN_GATE_UNAVAILABLE_CODE} when the gate could not
   *     decide (RF04); nothing is stored
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public TokenPair issue(SubjectId subjectId, Instant authenticatedAt) {
    requireNonNull(subjectId, "subjectId must not be null");
    requireNonNull(authenticatedAt, "authenticatedAt must not be null");
    // The clock is read before the gate: a status change with revocation that
    // follows the gate's answer leaves a mark later than this instant, and the
    // store then refuses the record (JS-SEC-129).
    Instant now = clock.instant();
    // SC016: the record is stamped with the instant of the authentication, not of
    // this call; a future instant is capped, never honoured.
    Instant since = authenticatedAt.isAfter(now) ? now : authenticatedAt;
    SignInGateAnswer answer = askGate(subjectId);
    if (answer == SignInGateAnswer.REFUSED) {
      throw new IllegalStateException(ACCOUNT_INACTIVE_CODE
          + ": the subject's account does not admit a sign-in");
    }
    if (answer == SignInGateAnswer.UNDECIDABLE) {
      throw new IllegalStateException(SIGN_IN_GATE_UNAVAILABLE_CODE
          + ": the sign-in gate could not judge the subject's account");
    }
    String accessPlain = nextToken();
    String refreshPlain = nextToken();
    RefreshTokenRecord record = new RefreshTokenRecord(
        hasher.hash(refreshPlain.toCharArray()), tenant, subjectId,
        since, now.plus(refreshTtl),
        Optional.empty(), Optional.empty());
    // JS-SEC-129 (CWE-613): the store refuses a record that is older than the
    // subject's "invalid before" mark — revokeAll overtook the authentication.
    if (!store.saveUnlessInvalidated(record)) {
      throw new IllegalStateException(SUPERSEDED_CODE
          + ": the subject's refresh tokens were revoked after the authentication that led here");
    }
    return pairOf(record, accessPlain, refreshPlain, now);
  }

  private RefreshTokenRecord newRecord(String refreshHash, SubjectId subjectId, Instant now) {
    return new RefreshTokenRecord(
        refreshHash, tenant, subjectId,
        now, now.plus(refreshTtl),
        Optional.empty(), Optional.empty());
  }

  private TokenPair pairOf(RefreshTokenRecord record, String accessPlain,
                           String refreshPlain, Instant now) {
    return new TokenPair(
        accessPlain, now.plus(accessTtl),
        refreshPlain, record.expiresAt(),
        record.subjectId());
  }

  /**
   * Rotates the supplied refresh token. The old token is claimed and its
   * successor stored by one store operation
   * ({@link RefreshTokenStore#rotate}), so of two concurrent rotations
   * exactly one receives a pair (JS-SEC-071, CWE-367), and a
   * {@link #revoke} or {@link #revokeAll} either precedes the rotation —
   * which is then refused — or follows it and removes the successor
   * (JS-SEC-129, CWE-367, CWE-613). Returns empty on every
   * failure (unknown, wrong tenant, revoked, replaced, expired).
   * <p>
   * Presenting a token that was already consumed — sequentially or by
   * losing the race — is treated as a replay (CWE-294): every successor
   * reachable from it is revoked and a {@link CredentialVerificationFailed}
   * with {@link InternalAuditEventType#REFRESH_TOKEN_REPLAY} is emitted.
   * <p>
   * With a {@link SubjectSignInGate} (SB08), a token whose subject the gate
   * refuses is not rotated: every refresh token of the subject is revoked, a
   * {@link CredentialVerificationFailed} with
   * {@link InternalAuditEventType#REFRESH_TOKEN_ACCOUNT_INACTIVE} is emitted
   * and the result is empty. A gate that cannot decide (RF04) also yields
   * empty, but nothing is revoked or audited and the token stays usable.
   *
   * @param refreshPlain plain refresh token; null/blank yields empty
   * @return fresh pair on the successful transition
   */
  public Optional<TokenPair> rotate(String refreshPlain) {
    if (refreshPlain == null || refreshPlain.isBlank()) {
      return Optional.empty();
    }
    String oldHash = hasher.hash(refreshPlain.toCharArray());
    Optional<RefreshTokenRecord> match = store.findByHash(oldHash);
    if (match.isEmpty()) {
      return Optional.empty();
    }
    RefreshTokenRecord old = match.get();
    if (!old.tenant().equals(tenant)) {
      return Optional.empty();
    }
    Instant now = clock.instant();
    if (old.isReplaced()) {
      // JS-SEC-071 (CWE-294): a consumed token presented again is a replay.
      onReplay(old, now);
      return Optional.empty();
    }
    if (!old.isActive(now)) {
      return Optional.empty();
    }
    // SB08 (CWE-613, CWE-285): the token is sound; the account behind it may not
    // be. Asked after the clock was read, so a revocation that follows a stale
    // answer still refuses the successor through the "invalid before" mark.
    SignInGateAnswer answer = askGate(old.subjectId());
    if (answer == SignInGateAnswer.REFUSED) {
      onAccountInactive(old.subjectId(), now);
      return Optional.empty();
    }
    if (answer == SignInGateAnswer.UNDECIDABLE) {
      // RF04: an answer that could not be reached is no refusal - nothing is
      // revoked, and the same token rotates once the gate answers again.
      return Optional.empty();
    }
    // JS-SEC-071 (CWE-367): claim the old token first. Nothing is persisted
    // until the claim succeeded, so a lost race leaves no orphan successor.
    // JS-SEC-129 (CWE-367, CWE-613): the check above ran on a record read
    // earlier. The store repeats it inside the claim — not replaced, not
    // revoked, not expired, successor not older than the subject's "invalid
    // before" mark — and stores the successor in the same critical section, so
    // neither a logout nor a revokeAll can land between check, claim and save.
    String refreshPlainNew = nextToken();
    String newHash = hasher.hash(refreshPlainNew.toCharArray());
    RefreshTokenRecord successor = newRecord(newHash, old.subjectId(), now);
    if (!store.rotate(oldHash, successor, now)) {
      // Look again to tell the cases apart. A concurrent rotation consumed the
      // token between findByHash and the claim: the second presentation of the
      // same token is a replay. A token that was revoked, expired or deleted in
      // the meantime is simply refused.
      Optional<RefreshTokenRecord> current = store.findByHash(oldHash);
      if (current.isPresent() && current.get().isReplaced()) {
        onReplay(current.get(), now);
      }
      return Optional.empty();
    }
    TokenPair pair = pairOf(successor, nextToken(), refreshPlainNew, now);
    publishRotated(now, old.subjectId().value(), oldHash, newHash);
    return Optional.of(pair);
  }

  /**
   * Safety bound on the family walk (SB09). Reaching it does not end the walk
   * silently: the walk counts as incomplete and the service revokes every
   * refresh token of the subject. A cycle in a corrupted store is detected by
   * the set of visited hashes, not by this bound.
   */
  static final int MAX_FAMILY_HOPS = 10_000;
  /**
   * How often the walk re-reads a successor the winning rotation has claimed but
   * not yet persisted. Only a store that keeps the non-atomic default of
   * {@link RefreshTokenStore#rotate} can show a claim without its successor.
   */
  private static final int SUCCESSOR_LOOKUP_ATTEMPTS = 20;

  private void onReplay(RefreshTokenRecord replayed, Instant now) {
    try {
      revokeFamily(replayed, now);
    } finally {
      publishReplay(now, replayed.subjectId().value());
    }
  }

  /** How a family walk ended (SB09). */
  private enum WalkEnd {
    /** The walk reached a record without a successor. */
    COMPLETE,
    /** A link named a successor the store does not hold (any longer). */
    MISSING_SUCCESSOR,
    /** A hash appeared a second time: the store holds a cyclic chain. */
    CYCLE,
    /** The walk reached {@link #MAX_FAMILY_HOPS}. */
    HOP_LIMIT
  }

  /**
   * Outcome of a family walk.
   *
   * @param revoked number of successors the walk revoked
   * @param hops    number of links the walk followed
   * @param end     why the walk ended
   */
  private record FamilyWalk(int revoked, int hops, WalkEnd end) {
    boolean complete() {
      return end == WalkEnd.COMPLETE;
    }
  }

  /**
   * Revokes the token family that follows {@code start}: every successor
   * reachable through {@code replacedByHash}. When the walk cannot reach the
   * end of the chain, every refresh token of the subject is revoked instead
   * (SB09, fail closed) - see the class comment, section "Family revocation".
   *
   * @return number of records revoked or removed
   */
  private int revokeFamily(RefreshTokenRecord start, Instant now) {
    FamilyWalk walk = walkFamily(start, now);
    if (walk.complete()) {
      return walk.revoked();
    }
    String subject = start.subjectId().value();
    logger().warn("authentication/refresh-token-family-walk-incomplete: the walk along a refresh "
            + "token family of subject '{}' ended early ({}) after {} hops; every refresh token "
            + "of the subject is revoked",
        LogFieldScrubber.scrub(subject), walk.end(), walk.hops());
    // The mark must not predate the instant the walk began; a fresh reading also
    // covers a rotation that read its clock while the walk was running.
    Instant later = clock.instant();
    Instant invalidBefore = later.isAfter(now) ? later : now;
    try {
      return walk.revoked() + store.deleteBySubject(tenant, start.subjectId(), invalidBefore);
    } finally {
      publishRefusal(now, subject, InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE);
    }
  }

  /**
   * Revokes every still-active successor reachable from {@code start} through
   * {@code replacedByHash} and reports whether the walk reached the end of the
   * chain. With a store whose rotation is not atomic, a successor that was
   * claimed by a concurrent rotation a moment ago may not be persisted yet; the
   * lookup is retried a bounded number of times before the walk gives up on
   * that hop, which then counts as incomplete.
   *
   * <p>JS-SEC-129 (CWE-367): each record is read again <em>after</em> it was
   * revoked. A rotation that claimed it between the walk's read and the walk's
   * revoke has linked a further successor; the walk before 00.84.00 judged the
   * record by its first read, saw no successor and stopped one hop short of the
   * live token.</p>
   *
   * <p>SB09 (CWE-754): before 00.84.30 the walk stopped silently at the hop
   * bound and at a missing successor, so a chain rotated more than
   * 10 000 times kept its head alive.</p>
   */
  private FamilyWalk walkFamily(RefreshTokenRecord start, Instant now) {
    int revoked = 0;
    int hops = 0;
    Set<String> visited = new HashSet<>();
    visited.add(start.tokenHash());
    RefreshTokenRecord current = start;
    while (current.replacedByHash().isPresent()) {
      if (hops >= MAX_FAMILY_HOPS) {
        return new FamilyWalk(revoked, hops, WalkEnd.HOP_LIMIT);
      }
      String successorHash = current.replacedByHash().get();
      if (!visited.add(successorHash)) {
        return new FamilyWalk(revoked, hops, WalkEnd.CYCLE);
      }
      hops++;
      Optional<RefreshTokenRecord> next = awaitSuccessor(successorHash);
      if (next.isEmpty()) {
        return new FamilyWalk(revoked, hops, WalkEnd.MISSING_SUCCESSOR);
      }
      RefreshTokenRecord successor = next.get();
      // The successor may have been persisted by a concurrent rotation whose clock
      // reading is later than ours; a revocation instant must not predate createdAt.
      Instant revokedAt = now.isBefore(successor.createdAt()) ? successor.createdAt() : now;
      if (successor.isActive(now) && store.markRevoked(successor.tokenHash(), revokedAt)) {
        revoked++;
      }
      // Re-read after the revoke: the link to a further successor may be newer
      // than the record this hop started from.
      current = store.findByHash(successor.tokenHash()).orElse(successor);
    }
    return new FamilyWalk(revoked, hops, WalkEnd.COMPLETE);
  }

  private Optional<RefreshTokenRecord> awaitSuccessor(String successorHash) {
    for (int attempt = 0; attempt < SUCCESSOR_LOOKUP_ATTEMPTS; attempt++) {
      Optional<RefreshTokenRecord> found = store.findByHash(successorHash);
      if (found.isPresent()) {
        return found;
      }
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
    }
    return Optional.empty();
  }

  private void publishReplay(Instant at, String subjectId) {
    publishRefusal(at, subjectId, InternalAuditEventType.REFRESH_TOKEN_REPLAY);
  }

  private void publishRefusal(Instant at, String subjectId, InternalAuditEventType type) {
    // sinks must not block the refusal; SafeAuditPublisher reports a failure (ER33)
    audit.publish(auditService, () -> new CredentialVerificationFailed(at, subjectId, null, type));
  }

  /**
   * SB08, RF04: asks the gate; a gate that fails is undecidable, not a
   * refusal.
   */
  private SignInGateAnswer askGate(SubjectId subjectId) {
    return SignInGateAnswer.ask(signInGate, tenant, subjectId);
  }

  /**
   * SB08 (CWE-613): the subject's account no longer admits a sign-in. Every
   * refresh token of the subject is revoked - with the mark, so a rotation that
   * passed the gate a moment earlier cannot store its successor afterwards -
   * and the refusal is audited.
   */
  private void onAccountInactive(SubjectId subjectId, Instant now) {
    try {
      revokeAll(subjectId);
    } catch (RuntimeException storeFailure) {
      // The rotation is refused either way; the next presentation tries again.
      logger().warn("authentication/refresh-token-account-inactive-revoke-failed: the refresh "
          + "tokens of subject '{}' could not be revoked: {}",
          LogFieldScrubber.scrub(subjectId.value()), LogFieldScrubber.scrubCause(storeFailure));
    }
    publishRefusal(now, subjectId.value(), InternalAuditEventType.REFRESH_TOKEN_ACCOUNT_INACTIVE);
  }

  /**
   * Marks the refresh token revoked. No-op for unknown and already
   * revoked tokens.
   *
   * <p>When the token was rotated before the revocation reached the store,
   * the successors reachable from it are revoked too (JS-SEC-129, CWE-613):
   * a logout names the token the client held when it was sent, and a
   * rotation that completed a moment earlier must not leave the session's
   * newer token alive. When that chain cannot be walked to its end - a
   * successor is missing, the chain is cyclic or longer than the safety bound
   * - every refresh token of the subject is revoked instead and the event is
   * audited (SB09); see the class comment, section "Family revocation".</p>
   *
   * @param refreshPlain plain refresh token; null/blank → false
   * @return {@code true} when a not-yet-revoked record was just
   *         marked revoked
   */
  public boolean revoke(String refreshPlain) {
    if (refreshPlain == null || refreshPlain.isBlank()) {
      return false;
    }
    String hash = hasher.hash(refreshPlain.toCharArray());
    Instant now = clock.instant();
    boolean revoked = store.markRevoked(hash, now);
    // JS-SEC-129: read after the revoke, so a rotation that won the claim just
    // before is visible, and follow the chain it started.
    Optional<RefreshTokenRecord> current = store.findByHash(hash);
    if (current.isPresent() && current.get().isReplaced()
        && current.get().tenant().equals(tenant)) {
      revokeFamily(current.get(), now);
    }
    return revoked;
  }

  /**
   * Drops every refresh token issued to {@code subjectId} in this
   * service's tenant and marks the subject's tokens invalid before the
   * current instant (JS-SEC-129, CWE-613): an {@link #issue} or
   * {@link #rotate} that read its clock earlier cannot store a token for
   * the subject afterwards.
   *
   * @param subjectId subject; non-null
   * @return number of records removed
   */
  public int revokeAll(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    return store.deleteBySubject(tenant, subjectId, clock.instant());
  }

  /**
   * Drops every refresh token issued to {@code subjectId} in {@code tenant} -
   * which need not be this service's tenant - and leaves the "invalid before"
   * mark of {@code (tenant, subjectId)} at the current instant, as
   * {@link #revokeAll(SubjectId)} does for this service's tenant (SC002,
   * CWE-613). It reaches the tokens of {@code tenant} only when the services
   * of that tenant share this service's store; the
   * {@code RevokingCredentialChangeListener} uses it for a credential change
   * in another tenant than the one this service was built for.
   *
   * @param tenant    tenant of the subject; non-null
   * @param subjectId subject; non-null
   * @return number of records removed
   * @since 00.87.00
   */
  public int revokeAll(TenantId tenant, SubjectId subjectId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    return store.deleteBySubject(tenant, subjectId, clock.instant());
  }

  /**
   * @return the tenant this service issues and revokes tokens in
   * @since 00.87.00
   */
  public TenantId tenant() {
    return tenant;
  }

  /**
   * Purges every expired record. Spans all tenants.
   *
   * <p>Nothing in jCustos calls this method on a schedule. A store that does
   * not bound itself or shed expired records on its own needs a regular call;
   * see "Store growth" in the class comment (SB05).</p>
   *
   * @return number of records purged
   */
  public int purgeExpired() {
    return store.purgeExpired(clock.instant());
  }

  private String nextToken() {
    String t = tokenSource.get();
    if (t == null || t.isBlank()) {
      throw new IllegalStateException("tokenSource produced a blank token");
    }
    return t;
  }

  private void publishRotated(Instant at, String subjectId,
                              String oldHash, String newHash) {
    // sinks must not block rotation; SafeAuditPublisher reports a failure (ER33)
    audit.publish(auditService, () -> new TokenRotated(at, subjectId, oldHash, newHash));
  }

  private static Duration requirePositive(Duration d, String name) {
    requireNonNull(d, name + " must not be null");
    if (d.isZero() || d.isNegative()) {
      throw new IllegalArgumentException(name + " must be strictly positive");
    }
    return d;
  }

  private static Supplier<String> defaultTokenSource() {
    SecureRandom rng = new SecureRandom();
    return () -> {
      byte[] bytes = new byte[DEFAULT_TOKEN_BYTES];
      rng.nextBytes(bytes);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    };
  }

  /**
   * Returned from {@link #issue issue} / {@link #rotate rotate}.
   * Apps deliver both plain tokens to the client (typically in a
   * JSON body) and discard them server-side.
   *
   * @param accessToken      plain access token
   * @param accessExpiresAt  access-token expiry
   * @param refreshToken     plain refresh token
   * @param refreshExpiresAt refresh-token expiry
   * @param subjectId        subject the pair authenticates
   */
  public record TokenPair(
      String accessToken,
      Instant accessExpiresAt,
      String refreshToken,
      Instant refreshExpiresAt,
      SubjectId subjectId
  ) {
    /** Validates the components. */
    public TokenPair {
      if (accessToken == null || accessToken.isBlank()) {
        throw new IllegalArgumentException("accessToken must not be blank");
      }
      requireNonNull(accessExpiresAt, "accessExpiresAt must not be null");
      if (refreshToken == null || refreshToken.isBlank()) {
        throw new IllegalArgumentException("refreshToken must not be blank");
      }
      requireNonNull(refreshExpiresAt, "refreshExpiresAt must not be null");
      requireNonNull(subjectId, "subjectId must not be null");
    }

    /**
     * Masks both plain tokens; the compiler-generated {@code toString()} would
     * print two reusable bearer credentials into any log line that stringifies
     * the pair (JS-SEC-127, CWE-532).
     *
     * @return a description without token values
     */
    @Override
    public String toString() {
      return "TokenPair[accessToken=***, accessExpiresAt=" + accessExpiresAt
          + ", refreshToken=***, refreshExpiresAt=" + refreshExpiresAt
          + ", subjectId=" + subjectId + "]";
    }
  }
}
