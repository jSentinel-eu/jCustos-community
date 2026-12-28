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
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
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
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * "Remember me" / persistent-login service built on top of a
 * {@link RememberMeTokenStore} and a {@link PasswordHasher}.
 * <p>
 * The plain token is generated server-side at {@link #issue} time,
 * returned to the caller exactly once (intended to ship in an
 * {@code HttpOnly; Secure} cookie or equivalent), and immediately
 * dropped — only the hash reaches the store. {@link #validate}
 * hashes the candidate the same way and queries the store by hash;
 * an attacker who exfiltrates the store cannot impersonate the
 * subject without the cookie value.
 *
 * <h2>Rotation and theft detection (JS-SEC-128, CWE-613)</h2>
 * <p>{@link #rotate(String)} is the way to redeem a token: it validates the
 * token, retires it and returns a successor, so that a cookie value works
 * exactly once. A token that was already exchanged and is presented again
 * has been copied — by whoever holds the other copy. The service answers
 * with the pattern of JS-SEC-071: it refuses the token and revokes every
 * remember-me token of the subject, which signs out the thief and the owner
 * alike and makes the incident visible. A second presentation within
 * {@link #ROTATION_RACE_TOLERANCE} of the rotation is refused without that
 * consequence, because a browser sends parallel requests with the same
 * cookie. Replay detection needs a store that keeps the trail of rotated
 * tokens ({@link RememberMeTokenStore#findRotated}); with a store that does
 * not, rotation still works and a replayed token is simply unknown. Since
 * 00.87.00 (SC055) such a store is a visible choice - it extends
 * {@link LegacyRememberMeTokenStore} - and the service logs
 * {@value LegacyRememberMeTokenStore#NO_TRAIL_CODE} once per store class and
 * answers {@code false} from {@link #storeKeepsRotationTrail()}.</p>
 *
 * <p>The replay is audited: a {@link SessionInvalidated} event with the reason
 * {@value #REASON_TOKEN_REPLAY} and the subject whose remembered logins were
 * revoked, without a session id - the event stands for every remembered login
 * of the subject, not for one servlet session. It goes to the audit service
 * handed to the constructor, or to
 * {@link JCustosServiceResolver#securityAuditService()} when none was.</p>
 *
 * <p>{@link #validate(String)} stays for callers that only need to look at a
 * token; it does not rotate.</p>
 *
 * <h2>Revocation during a rotation (JS-SEC-129, CWE-367, CWE-613)</h2>
 * <p>{@link #rotate(String)} hands claim, trail and successor to the store in
 * one call, {@link RememberMeTokenStore#rotate}, and {@link #revokeAll} leaves
 * an "invalid before" mark that {@link #issue} and {@link #rotate} respect.
 * Until 00.84.00 the service retired the token and stored its successor in two
 * calls; a {@code revokeAll} - the logout everywhere, the revocation after a
 * password change - that landed between them was undone by the successor, and
 * an {@code issue} that began before the revocation stored its token after it.
 * The guarantees hold with a store that implements the atomic operations; both
 * shipped stores do. A store that keeps the non-atomic implementations of
 * {@link LegacyRememberMeTokenStore} is logged as
 * {@value LegacyRememberMeTokenStore#NOT_ATOMIC_CODE} once per store class
 * (SC055) and answers {@code false} from {@link #storeIsAtomic()}.</p>
 *
 * <h2>Account state (SB08, CWE-613, CWE-285)</h2>
 * <p>The service judges a token by its record alone. Without a gate it does
 * <strong>not</strong> look at the account the token was issued for: a
 * subject whose account was disabled, locked or marked compromised is still
 * signed in by its cookie until the cookie expires. A caller that runs the
 * service without a gate checks the account before it establishes a session
 * from {@link #validate} or {@link #rotate}, or configures one with
 * {@link #withSignInGate(SubjectSignInGate)};
 * {@link eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate}
 * is the shipped gate over a credential store. With a gate, {@link #issue}
 * throws an {@link IllegalStateException} with the code
 * {@value #ACCOUNT_INACTIVE_CODE} when the gate refuses the subject, and
 * {@link #validate} and {@link #rotate} answer empty, revoke every remember-me
 * token of the subject and audit a {@link SessionInvalidated} with the reason
 * {@value #REASON_ACCOUNT_INACTIVE}. A gate that cannot decide - its credential
 * store is down or times out - is not taken for a refusal (RF04,
 * {@link SubjectSignInGate#judge}): {@link #validate} and {@link #rotate}
 * answer empty but revoke nothing and audit nothing, so the same cookie works
 * once the store answers again, and {@link #issue} throws with the code
 * {@value #SIGN_IN_GATE_UNAVAILABLE_CODE}. To revoke the tokens at the moment
 * of the status change, wire a
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
 * into {@code CredentialLifecycleService} and {@code MassCredentialStatusChange}
 * as well.</p>
 *
 * <p>Bound to one {@link TenantId} at construction. Multi-tenant
 * deployments instantiate one service per tenant.
 *
 * <p>Token entropy: 256 bits from a {@link SecureRandom}, encoded
 * as URL-safe base64 (no padding). Override via the
 * {@code tokenSource} constructor argument if a different format
 * is required by the carrier (cookie, header, query parameter).
 */
@ExperimentalJCustosApi
public final class StoreBackedRememberMeService implements HasLogger {

  /** Default token entropy in bytes (256 bits). */
  public static final int DEFAULT_TOKEN_BYTES = 32;

  /**
   * How long after a rotation a second presentation of the consumed token is
   * treated as a concurrent request of the same client rather than as a replay
   * (JS-SEC-128). The token is refused either way; within this window the
   * subject's other tokens are left alone.
   *
   * @since 00.84.00
   */
  public static final Duration ROTATION_RACE_TOLERANCE = Duration.ofSeconds(5);

  /**
   * Safety bound on the walk along a rotation chain in {@link #revoke(String)}: {@value}
   * links. Reaching it revokes every token of the subject (SL020).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_REVOKE_HOPS = 10_000;

  /**
   * Reason key of the {@link SessionInvalidated} event that records a replayed
   * remember-me token and the revocation that followed (JS-SEC-128, CWE-294).
   *
   * @since 00.84.00
   */
  public static final String REASON_TOKEN_REPLAY = "RememberMeTokenReplay";

  /**
   * Diagnostic code of the {@link IllegalStateException} that {@link #issue}
   * throws when a concurrent {@link #revokeAll} overtook it (JS-SEC-129).
   *
   * @since 00.84.00
   */
  public static final String SUPERSEDED_CODE = "authentication/remember-me-token-superseded";

  /**
   * Reason key of the {@link SessionInvalidated} event that records a
   * remember-me token refused because the subject's account no longer admits
   * a sign-in, and the revocation that followed (SB08, CWE-613).
   *
   * @since 00.84.30
   */
  public static final String REASON_ACCOUNT_INACTIVE = "RememberMeAccountInactive";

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

  private final RememberMeTokenStore store;
  private final TokenHasher hasher;
  private final TenantId tenant;
  private final Clock clock;
  private final Supplier<String> tokenSource;
  /** Audit sink for replays; {@code null} resolves the registered service per event. */
  private final JCustosAuditService auditService;
  /** Asked before a token is issued, accepted or rotated (SB08); allow-all by default. */
  private final SubjectSignInGate signInGate;
  /**
   * SC055: the store classes already reported - once per class and code, not per service:
   * {@link #withSignInGate} copies the service. Bounded by the number of store classes.
   */
  private static final Set<Class<?>> REPORTED_NOT_ATOMIC = ConcurrentHashMap.newKeySet();
  private static final Set<Class<?>> REPORTED_NO_TRAIL = ConcurrentHashMap.newKeySet();

  /**
   * Convenience constructor: binds to {@link TenantId#DEFAULT},
   * uses a system {@link Clock} and the default 256-bit token source.
   *
   * @param store  backing token store; non-null
   * @param hasher deterministic {@link TokenHasher} (e.g. {@code Sha256TokenHasher})
   *               used to hash tokens before persisting them; non-null
   */
  public StoreBackedRememberMeService(RememberMeTokenStore store,
                                      TokenHasher hasher) {
    this(store, hasher, TenantId.DEFAULT, Clock.systemUTC(), defaultTokenSource());
  }

  /**
   * Full constructor.
   *
   * @param store       backing token store; non-null
   * @param hasher      deterministic {@link TokenHasher} used to hash tokens
   *                    before persisting them; non-null
   * @param tenant      tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param clock       time source; non-null
   * @param tokenSource supplier producing the plain token strings issued to
   *                    clients; non-null and must return non-blank values
   */
  public StoreBackedRememberMeService(RememberMeTokenStore store,
                                      TokenHasher hasher,
                                      TenantId tenant,
                                      Clock clock,
                                      Supplier<String> tokenSource) {
    this(store, hasher, tenant, clock, tokenSource, null);
  }

  /**
   * Full constructor with an explicit audit sink.
   *
   * @param store        backing token store; non-null
   * @param hasher       deterministic {@link TokenHasher} used to hash tokens
   *                     before persisting them; non-null
   * @param tenant       tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param clock        time source; non-null
   * @param tokenSource  supplier producing the plain token strings issued to
   *                     clients; non-null and must return non-blank values
   * @param auditService sink for the replay event (see the class comment), or
   *                     {@code null} to resolve
   *                     {@link JCustosServiceResolver#securityAuditService()}
   *                     per event
   * @since 00.84.00
   */
  public StoreBackedRememberMeService(RememberMeTokenStore store,
                                      TokenHasher hasher,
                                      TenantId tenant,
                                      Clock clock,
                                      Supplier<String> tokenSource,
                                      JCustosAuditService auditService) {
    this(store, hasher, tenant, clock, tokenSource, auditService, SubjectSignInGate.allowAll());
  }

  private StoreBackedRememberMeService(RememberMeTokenStore store,
                                       TokenHasher hasher,
                                       TenantId tenant,
                                       Clock clock,
                                       Supplier<String> tokenSource,
                                       JCustosAuditService auditService,
                                       SubjectSignInGate signInGate) {
    this.store = requireNonNull(store, "store must not be null");
    this.hasher = requireNonNull(hasher, "hasher must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.tokenSource = requireNonNull(tokenSource, "tokenSource must not be null");
    this.auditService = auditService;
    this.signInGate = requireNonNull(signInGate, "signInGate must not be null");
    reportLegacyStore(store);
  }

  /** SC055 (CWE-367, CWE-613, CWE-294): names the store class, never a token or a subject. */
  private void reportLegacyStore(RememberMeTokenStore store) {
    Class<?> type = store.getClass();
    if (!LegacyRememberMeTokenStore.isAtomic(store) && REPORTED_NOT_ATOMIC.add(type)) {
      logger().warn("{}: the remember-me store {} keeps a non-atomic implementation of rotate, "
              + "saveUnlessInvalidated or deleteBySubject(tenant, subject, invalidBefore) from "
              + "LegacyRememberMeTokenStore; a revocation that races a rotation or an issuance "
              + "can be lost. Implement all three atomically and run "
              + "RememberMeTokenStoreContract.", LegacyRememberMeTokenStore.NOT_ATOMIC_CODE,
          type.getName());
    }
    if (!LegacyRememberMeTokenStore.keepsRotationTrail(store) && REPORTED_NO_TRAIL.add(type)) {
      logger().warn("{}: the remember-me store {} keeps no rotation trail (markRotated and "
              + "findRotated of LegacyRememberMeTokenStore); a replayed remember-me token is not "
              + "recognised, so a theft is neither revoked nor audited. Implement both and run "
              + "RememberMeTokenStoreContract.", LegacyRememberMeTokenStore.NO_TRAIL_CODE,
          type.getName());
    }
  }

  /**
   * Returns a copy of this service that asks {@code gate} whether the subject
   * may still be signed in before it issues, accepts or rotates a token (SB08,
   * CWE-613, CWE-285) - see the class comment, section "Account state". The
   * copy shares the store.
   *
   * @param gate the gate; non-null. {@link SubjectSignInGate#allowAll()}
   *             restores the behaviour without a gate
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  public StoreBackedRememberMeService withSignInGate(SubjectSignInGate gate) {
    return new StoreBackedRememberMeService(store, hasher, tenant, clock, tokenSource,
        auditService, requireNonNull(gate, "gate must not be null"));
  }

  /**
   * @return {@code true} when a gate other than {@link SubjectSignInGate#allowAll()}
   *     is configured, so that the service checks the account (SB08)
   * @since 00.84.30
   */
  public boolean checksAccountState() {
    return signInGate != SubjectSignInGate.allowAll();
  }

  /**
   * Whether the store of this service implements rotation and revocation atomically itself
   * (SC055, CWE-367): {@code false} for a store that keeps a non-atomic implementation of
   * {@link LegacyRememberMeTokenStore}. {@code true} does not prove atomicity - only
   * {@code RememberMeTokenStoreContract} does.
   *
   * @return {@code false} when a revocation that races a rotation can be lost
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean storeIsAtomic() {
    return LegacyRememberMeTokenStore.isAtomic(store);
  }

  /**
   * Whether the store of this service keeps the trail of rotated tokens (SC055, CWE-294):
   * {@code false} for a store that keeps the trail-less {@code markRotated} or
   * {@code findRotated} of {@link LegacyRememberMeTokenStore}; a replayed token is then not
   * recognised.
   *
   * @return {@code false} when replay detection cannot work
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean storeKeepsRotationTrail() {
    return LegacyRememberMeTokenStore.keepsRotationTrail(store);
  }

  /**
   * JS-SEC-057 (CWE-665): deprecated {@link PasswordHasher} overload. A remember-me token is looked
   * up by its hash, so the hasher MUST be deterministic; a salted KDF would make {@code validate}
   * recompute a different hash and silently fail every cookie. This routes through
   * {@link TokenHashers#fromPasswordHasher(PasswordHasher)}, which rejects a non-deterministic hasher
   * loudly at construction instead of a silent runtime outage — bringing this service to parity with
   * the four V00.75.10 token services (ApiKey / Token / PasswordReset / EmailVerification).
   *
   * @deprecated pass a {@link TokenHasher} (e.g. {@code Sha256TokenHasher}) instead.
   */
  @Deprecated(since = "00.79.41", forRemoval = true)
  public StoreBackedRememberMeService(RememberMeTokenStore store,
                                      PasswordHasher hasher) {
    this(store, TokenHashers.fromPasswordHasher(hasher),
        TenantId.DEFAULT, Clock.systemUTC(), defaultTokenSource());
  }

  /**
   * JS-SEC-057 (CWE-665): deprecated {@link PasswordHasher} full-constructor overload — see
   * {@link #StoreBackedRememberMeService(RememberMeTokenStore, PasswordHasher)}.
   *
   * @deprecated pass a {@link TokenHasher} instead.
   */
  @Deprecated(since = "00.79.41", forRemoval = true)
  public StoreBackedRememberMeService(RememberMeTokenStore store,
                                      PasswordHasher hasher,
                                      TenantId tenant,
                                      Clock clock,
                                      Supplier<String> tokenSource) {
    this(store, TokenHashers.fromPasswordHasher(hasher), tenant, clock, tokenSource);
  }

  /**
   * Issues a new token for {@code subjectId} with the given TTL.
   * The plain token is returned exactly once — callers ship it to
   * the client (cookie / header) and discard it.
   *
   * @param subjectId subject the token authenticates; non-null
   * @param ttl       lifetime; must be strictly positive
   * @return issued token (plain value + record metadata)
   * @throws IllegalStateException with the code {@value #SUPERSEDED_CODE} when
   *     {@link #revokeAll(SubjectId)} for the same subject completed after this
   *     call read its clock and before it stored the token (JS-SEC-129): the
   *     login that led here predates the revocation, so no token is handed out.
   *     A revocation that read the same instant as this call does not count as
   *     later. The caller treats it like a failed sign-in.
   * @throws IllegalStateException with the code {@value #ACCOUNT_INACTIVE_CODE}
   *     when the configured {@link SubjectSignInGate} refuses the subject
   *     (SB08); nothing is stored
   * @throws IllegalStateException with the code
   *     {@value #SIGN_IN_GATE_UNAVAILABLE_CODE} when the gate could not
   *     decide (RF04); nothing is stored
   */
  public IssuedToken issue(SubjectId subjectId, Duration ttl) {
    requireNonNull(subjectId, "subjectId must not be null");
    requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
    String plain = tokenSource.get();
    if (plain == null || plain.isBlank()) {
      throw new IllegalStateException("tokenSource produced a blank token");
    }
    // Clock before gate: a revocation that follows a stale answer leaves a later
    // mark, and the store refuses the record (JS-SEC-129).
    Instant now = clock.instant();
    SignInGateAnswer answer = SignInGateAnswer.ask(signInGate, tenant, subjectId);
    if (answer == SignInGateAnswer.REFUSED) {
      throw new IllegalStateException(ACCOUNT_INACTIVE_CODE
          + ": the subject's account does not admit a sign-in");
    }
    if (answer == SignInGateAnswer.UNDECIDABLE) {
      throw new IllegalStateException(SIGN_IN_GATE_UNAVAILABLE_CODE
          + ": the sign-in gate could not judge the subject's account");
    }
    String hash = hasher.hash(plain.toCharArray());
    RememberMeTokenRecord record = new RememberMeTokenRecord(
        hash, tenant, subjectId, now, now.plus(ttl));
    // JS-SEC-129 (CWE-613): the store refuses a record that is older than the
    // subject's "invalid before" mark - revokeAll overtook this call.
    if (!store.saveUnlessInvalidated(record)) {
      throw new IllegalStateException(SUPERSEDED_CODE
          + ": the subject's remember-me tokens were revoked while this token was being issued");
    }
    return new IssuedToken(plain, record);
  }

  /**
   * Validates the supplied plain token. Returns the matching
   * record only when the hash is known, the record is in the
   * configured tenant, and the token has not expired. Expired
   * matches are removed from the store as a side effect. With a
   * {@link SubjectSignInGate}, a token whose subject the gate refuses is
   * not returned; every remember-me token of the subject is revoked (SB08).
   * A gate that cannot decide withholds the record but revokes nothing
   * (RF04).
   *
   * @param plainToken plain token from the carrier; null/blank
   *                   yields {@code Optional.empty()}
   * @return matching record, if valid
   */
  public Optional<RememberMeTokenRecord> validate(String plainToken) {
    if (plainToken == null || plainToken.isBlank()) {
      return Optional.empty();
    }
    String hash = hasher.hash(plainToken.toCharArray());
    Instant now = clock.instant();
    return findLive(hash, now).filter(record -> admitted(record, now));
  }

  /**
   * Redeems the supplied plain token: validates it like {@link #validate},
   * retires it and issues a successor for the same subject (JS-SEC-128,
   * CWE-613). The caller replaces the client's cookie with
   * {@link IssuedToken#plainToken()} of the result.
   *
   * <p>The successor keeps the expiry of the token it replaces; rotation
   * does not extend the lifetime of a remembered login. Of two concurrent
   * calls with the same token exactly one receives a successor. A token that
   * was rotated earlier and is presented again is a replay — see the class
   * comment for what follows.</p>
   *
   * <p>With a {@link SubjectSignInGate}, a token whose subject the gate refuses
   * is not rotated: every remember-me token of the subject is revoked and the
   * result is empty (SB08). A gate that cannot decide also yields empty, but
   * revokes nothing (RF04).</p>
   *
   * @param plainToken plain token from the carrier; null/blank yields empty
   * @return the successor, or empty when the token is unknown, expired,
   *     from another tenant, already rotated or lost a concurrent rotation
   * @since 00.84.00
   */
  public Optional<IssuedToken> rotate(String plainToken) {
    if (plainToken == null || plainToken.isBlank()) {
      return Optional.empty();
    }
    String hash = hasher.hash(plainToken.toCharArray());
    Instant now = clock.instant();
    Optional<RememberMeTokenRecord> live = findLive(hash, now)
        .filter(record -> admitted(record, now));
    if (live.isEmpty()) {
      return Optional.empty();
    }
    RememberMeTokenRecord old = live.get();
    String plain = tokenSource.get();
    if (plain == null || plain.isBlank()) {
      throw new IllegalStateException("tokenSource produced a blank token");
    }
    RememberMeTokenRecord successor = new RememberMeTokenRecord(
        hasher.hash(plain.toCharArray()), tenant, old.subjectId(), now, old.expiresAt());
    // JS-SEC-071: of two concurrent presentations one wins the claim, and nothing
    // is stored for the other. JS-SEC-129 (CWE-367, CWE-613): claim, trail and
    // successor are one store operation, so a revokeAll either precedes the
    // rotation - which is then refused - or follows it and removes the successor.
    if (!store.rotate(hash, successor, now)) {
      // Another presentation of the same token won a moment ago, or the token
      // was revoked, expired or overtaken by a revocation in the meantime.
      onRotatedTokenPresented(hash, now);
      return Optional.empty();
    }
    return Optional.of(new IssuedToken(plain, successor));
  }

  /**
   * @return the live record for {@code hash} in this tenant; expired matches
   *     are removed, and a hash that was consumed by a rotation is handled as
   *     a replay
   */
  private Optional<RememberMeTokenRecord> findLive(String hash, Instant now) {
    Optional<RememberMeTokenRecord> match = store.findByHash(hash);
    if (match.isEmpty()) {
      onRotatedTokenPresented(hash, now);
      return Optional.empty();
    }
    RememberMeTokenRecord record = match.get();
    if (!record.tenant().equals(tenant)) {
      return Optional.empty();
    }
    if (record.isExpired(now)) {
      store.deleteByHash(hash);
      return Optional.empty();
    }
    return Optional.of(record);
  }

  /**
   * SB08 (CWE-613, CWE-285): whether the account behind a live token still
   * admits a sign-in. A refusal revokes every remember-me token of the subject,
   * with the mark, and is audited. A gate that cannot decide refuses the token
   * at hand only (RF04).
   */
  private boolean admitted(RememberMeTokenRecord record, Instant now) {
    SignInGateAnswer answer = SignInGateAnswer.ask(signInGate, tenant, record.subjectId());
    if (answer == SignInGateAnswer.ADMITTED) {
      return true;
    }
    if (answer == SignInGateAnswer.UNDECIDABLE) {
      // RF04: an answer that could not be reached is no refusal.
      return false;
    }
    try {
      int revoked = store.deleteBySubject(tenant, record.subjectId(), now);
      logger().info("authentication/remember-me-account-inactive: a remember-me token of "
          + "subject '{}' was refused because the account does not admit a sign-in; "
          + "revoked {} token(s)", LogFieldScrubber.scrub(record.subjectId().value()), revoked);
    } catch (RuntimeException storeFailure) {
      logger().warn("authentication/remember-me-account-inactive-revoke-failed: the "
          + "remember-me tokens of subject '{}' could not be revoked: {}",
          LogFieldScrubber.scrub(record.subjectId().value()),
          LogFieldScrubber.scrubCause(storeFailure));
    }
    publishInvalidated(now, record.subjectId(), REASON_ACCOUNT_INACTIVE);
    return false;
  }

  /**
   * JS-SEC-128 (CWE-613, CWE-294): a hash that is not live but was consumed by
   * a rotation means the token exists in two places. Outside the tolerance for
   * parallel requests every remember-me token of the subject is revoked — the
   * successor the other holder obtained included — and the incident is audited.
   */
  private void onRotatedTokenPresented(String hash, Instant now) {
    Optional<RememberMeTokenStore.RotatedToken> trail = store.findRotated(hash);
    if (trail.isEmpty()) {
      return;
    }
    RememberMeTokenRecord consumed = trail.get().record();
    if (!consumed.tenant().equals(tenant)) {
      return;
    }
    if (now.isBefore(trail.get().rotatedAt().plus(ROTATION_RACE_TOLERANCE))) {
      return;
    }
    // with a mark: a rotation of the other holder that read its clock earlier
    // cannot store a successor after this revocation (JS-SEC-129)
    int revoked = store.deleteBySubject(tenant, consumed.subjectId(), now);
    logger().warn("authentication/remember-me-replay: a remember-me token that was "
        + "already rotated was presented again; revoked {} token(s) of subject '{}'",
        revoked, LogFieldScrubber.scrub(consumed.subjectId().value()));
    publishInvalidated(now, consumed.subjectId(), REASON_TOKEN_REPLAY);
  }

  /**
   * JS-SEC-128 (CWE-778): a replay is a security incident and belongs in the
   * audit trail, not only in the application log - the log line above is not
   * what a SIEM or the audit view reads. Published after the revocation, so
   * the event states what has already happened. The same holds for the
   * refusal of an inactive account (SB08).
   */
  private void publishInvalidated(Instant at, SubjectId subjectId, String reason) {
    try {
      JCustosAuditService sink = auditService != null
          ? auditService
          : JCustosServiceResolver.securityAuditService();
      sink.publish(new SessionInvalidated(at, subjectId.value(), null, reason));
    } catch (RuntimeException sinkFailure) {
      // The tokens are revoked; a failing sink must not turn the refusal into an error.
      String code = REASON_TOKEN_REPLAY.equals(reason)
          ? "authentication/remember-me-replay-not-audited"
          : "authentication/remember-me-account-inactive-not-audited";
      // SC051 (CWE-117, CWE-532; SB23, ER33-D1): a failing audit sink is reported with its
      // exception class only - its message may echo the event, the subject id included
      logger().warn("{}: the audit sink failed for the {} event: {}",
          code, reason, sinkFailure.getClass().getName());
    }
  }

  /**
   * Revokes the supplied plain token. Idempotent — unknown tokens
   * return {@code false} rather than throwing.
   *
   * <p>A sign-out names the token the client held when it sent the request, and a rotation
   * that completed just before - a parallel tab, a page request racing the click on "sign out"
   * - must not leave the newer token of that remembered sign-in alive (SL020, CWE-613; the
   * remember-me counterpart of JS-SEC-129 in {@code TokenService.revoke}). Since 00.87.00, when
   * {@code plainToken} is no longer live but was consumed by a rotation in this service's
   * tenant, the service follows the successors the rotation trails name
   * ({@link RememberMeTokenStore.RotatedToken#successorHash()}), re-reading the store at every
   * step, and revokes the live head of the chain. When a trail names no successor (a trail left
   * before 00.87.00 or by a store that does not record it), the chain breaks or the walk reaches
   * {@link #MAX_REVOKE_HOPS}, the service revokes every remember-me token of the subject in its
   * tenant instead ({@link RememberMeTokenStore#deleteBySubject(TenantId, SubjectId, Instant)},
   * which also refuses a rotation still under way) and logs
   * {@code authentication/remember-me-revoke-chain-incomplete} - fail closed. Until 00.87.00
   * such a sign-out returned {@code false} and the successor stayed valid until it expired.</p>
   *
   * @param plainToken plain token; null/blank returns {@code false}
   * @return {@code true} when a record was removed - the token itself, the live head of its
   *         rotation chain, or, in the fallback, any token of the subject
   */
  public boolean revoke(String plainToken) {
    if (plainToken == null || plainToken.isBlank()) {
      return false;
    }
    String hash = hasher.hash(plainToken.toCharArray());
    if (store.deleteByHash(hash)) {
      return true;
    }
    return revokeRotationChain(hash);
  }

  /** SL020 (CWE-613): the token was rotated away - revoke the live head of its chain. */
  private boolean revokeRotationChain(String hash) {
    Optional<RememberMeTokenStore.RotatedToken> trail = store.findRotated(hash);
    if (trail.isEmpty() || !trail.get().record().tenant().equals(tenant)) {
      return false;
    }
    SubjectId subject = trail.get().record().subjectId();
    Set<String> seen = new HashSet<>();
    seen.add(hash);
    RememberMeTokenStore.RotatedToken current = trail.get();
    for (int hops = 0; hops < MAX_REVOKE_HOPS; hops++) {
      Optional<String> successor = current.successor();
      if (successor.isEmpty() || !seen.add(successor.get())) {
        break;
      }
      if (store.deleteByHash(successor.get())) {
        return true;
      }
      // read again: the successor may have been rotated in the meantime
      Optional<RememberMeTokenStore.RotatedToken> next = store.findRotated(successor.get());
      if (next.isEmpty() || !next.get().record().tenant().equals(tenant)
          || !next.get().record().subjectId().equals(subject)) {
        break;
      }
      current = next.get();
    }
    // fail closed: the chain could not be followed to its live head
    int revoked = store.deleteBySubject(tenant, subject, clock.instant());
    logger().warn("authentication/remember-me-revoke-chain-incomplete: a revoked remember-me "
        + "token had been rotated and its successor could not be followed; revoked all {} "
        + "token(s) of subject '{}'", revoked, LogFieldScrubber.scrub(subject.value()));
    return revoked > 0;
  }

  /**
   * Revokes every token issued to {@code subjectId} in this
   * service's tenant and marks the subject's tokens invalid before the
   * current instant (JS-SEC-129, CWE-613): an {@link #issue} or
   * {@link #rotate} that read its clock earlier cannot store a token for the
   * subject afterwards.
   *
   * @param subjectId subject; non-null
   * @return number of tokens removed
   */
  public int revokeAll(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    return store.deleteBySubject(tenant, subjectId, clock.instant());
  }

  /**
   * Drops every remember-me token issued to {@code subjectId} in {@code tenant} -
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
   * @return number of tokens removed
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
   * Purges every expired token in the backing store. Spans all
   * tenants — call once globally rather than per-tenant.
   *
   * @return number of tokens purged
   */
  public int purgeExpired() {
    return store.purgeExpired(clock.instant());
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
   * Tuple returned from {@link #issue}: the plain token (caller
   * passes it to the client carrier and drops it) and the
   * persisted record (handy for tests / audit hooks).
   *
   * @param plainToken plain token value
   * @param record     persisted record (hash + metadata)
   */
  public record IssuedToken(String plainToken, RememberMeTokenRecord record) {
    /** Validates the components. */
    public IssuedToken {
      if (plainToken == null || plainToken.isBlank()) {
        throw new IllegalArgumentException("plainToken must not be blank");
      }
      requireNonNull(record, "record must not be null");
    }

    /**
     * Masks the plain token; the compiler-generated {@code toString()} would
     * print a reusable secret into any log line that stringifies the tuple
     * (JS-SEC-127, CWE-532). The record carries the hash only and stays readable.
     *
     * @return a description without the plain token
     */
    @Override
    public String toString() {
      return "IssuedToken[plainToken=***, record=" + record + "]";
    }
  }
}
