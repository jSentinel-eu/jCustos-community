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
package eu.jsentinel.jcustos.accountlifecycle;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.PasswordResetCompleted;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authentication.PasswordHasher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHashers;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Password-reset workflow over a {@link PasswordResetTokenStore}.
 * <p>
 * Three-step lifecycle:
 * <ol>
 *   <li>{@link #request(SubjectId, Duration, String) request(subject, ttl, clientAddress)}
 *       — asks the throttle, if one is configured, generates a fresh
 *       plain token, persists only its hash as the subject's only token
 *       (JS-SEC-074, CWE-640: only the newest link works; the earlier
 *       tokens go only once the new one is stored),
 *       publishes a {@link PasswordResetRequested} audit event, and
 *       hands the plain token to the {@link JCustosNotificationSender}
 *       so the application can deliver it (mail, SMS, log).</li>
 *   <li>{@link #validate(String) validate(plain)} — looks the token
 *       up by its hash and returns the record only when it exists,
 *       is in the configured tenant, has not expired, and has not
 *       been consumed.</li>
 *   <li>{@link #consume(String) consume(plain)} — marks the record
 *       consumed exactly once, retires every other token of the
 *       subject and publishes a {@link PasswordResetCompleted} audit
 *       event. Subsequent attempts on the same token return empty.</li>
 * </ol>
 *
 * <p>The plain token is generated server-side, returned exactly
 * once from {@link #request request}, and never persisted — only
 * the hash reaches the store. An attacker who exfiltrates the
 * store cannot derive the plain token.
 *
 * <p>Bound to one {@link TenantId} at construction. Multi-tenant
 * deployments instantiate one service per tenant.
 *
 * <h2>What the adapter owes (SB17)</h2>
 * <p>A request for a link is usually unauthenticated, and every accepted
 * request retires the link the subject holds. Without a throttle, anybody
 * who knows a subject id can therefore keep that subject's delivered links
 * dead and flood its mailbox (CWE-799, CWE-640), and invented subject ids
 * fill the bounded token store (CWE-770). The service takes a resolved
 * {@link SubjectId} and does not check that the account exists. An adapter
 * that exposes a "forgot password" endpoint on this service must
 * therefore</p>
 * <ul>
 *   <li>resolve the subject id from an existing account before it calls
 *       {@link #request(SubjectId, Duration, String) request} and end a
 *       request for an unknown account with the same public response,
 *       without calling the service, and</li>
 *   <li>configure a throttle with
 *       {@link #withAbuseDetection(AbuseDetectionService)} and pass the
 *       resolved client address - or throttle per subject and per client
 *       address itself before it calls the service.</li>
 * </ul>
 * <p>The answer to the client is the same for an issued link and for every
 * {@link TokenRequestRefusal} (CWE-203). For a "forgot password" flow over
 * a credential store, prefer
 * {@link eu.jsentinel.jcustos.credential.reset.PasswordResetService}, which
 * resolves the account itself.</p>
 */
@ExperimentalJCustosApi
public final class PasswordResetService implements HasLogger {

  /** Default token entropy in bytes (256 bits). */
  public static final int DEFAULT_TOKEN_BYTES = 32;

  private final PasswordResetTokenStore store;
  private final TokenHasher hasher;
  private final JCustosAuditService auditService;
  private final JCustosNotificationSender notificationSender;
  private final TenantId tenant;
  private final Clock clock;
  private final Supplier<String> tokenSource;
  /** Throttle asked before a token is issued (SB17); {@code null} when none is configured. */
  private final AbuseDetectionService abuseDetection;

  /**
   * Convenience constructor: tenant {@link TenantId#DEFAULT},
   * system clock, 256-bit token source.
   *
   * @param store              backing token store; non-null
   * @param hasher             deterministic token hasher; non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   */
  public PasswordResetService(PasswordResetTokenStore store,
                              TokenHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender) {
    this(store, hasher, auditService, notificationSender,
        TenantId.DEFAULT, Clock.systemUTC(), defaultTokenSource());
  }

  /**
   * Full constructor.
   *
   * @param store              backing token store; non-null
   * @param hasher             deterministic token hasher used to hash tokens
   *                           before persistence; non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @param tenant             tenant scope; {@code null} becomes
   *                           {@link TenantId#DEFAULT}
   * @param clock              time source; non-null
   * @param tokenSource        supplier producing plain token strings
   *                           handed to the notification sender;
   *                           non-null, must return non-blank values
   */
  public PasswordResetService(PasswordResetTokenStore store,
                              TokenHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender,
                              TenantId tenant,
                              Clock clock,
                              Supplier<String> tokenSource) {
    this(store, hasher, auditService, notificationSender, tenant, clock, tokenSource, null);
  }

  private PasswordResetService(PasswordResetTokenStore store,
                               TokenHasher hasher,
                               JCustosAuditService auditService,
                               JCustosNotificationSender notificationSender,
                               TenantId tenant,
                               Clock clock,
                               Supplier<String> tokenSource,
                               AbuseDetectionService abuseDetection) {
    this.store = requireNonNull(store, "store must not be null");
    this.hasher = requireNonNull(hasher, "hasher must not be null");
    this.auditService = requireNonNull(auditService, "auditService must not be null");
    this.notificationSender = requireNonNull(notificationSender,
        "notificationSender must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.tokenSource = requireNonNull(tokenSource, "tokenSource must not be null");
    this.abuseDetection = abuseDetection;
  }

  /**
   * @param store              backing token store; non-null
   * @param hasher             <strong>deterministic</strong> password hasher;
   *                           non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @deprecated since 00.75.10 — pass a {@link TokenHasher} (e.g.
   *     {@link eu.jsentinel.jcustos.credential.token.Sha256TokenHasher}).
   *     A salted KDF is rejected at construction (CWE-208 / CWE-640).
   */
  @Deprecated(forRemoval = true)
  public PasswordResetService(PasswordResetTokenStore store,
                              PasswordHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService, notificationSender);
  }

  /**
   * @param store              backing token store; non-null
   * @param hasher             <strong>deterministic</strong> password hasher;
   *                           non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @param tenant             tenant scope; {@code null} becomes
   *                           {@link TenantId#DEFAULT}
   * @param clock              time source; non-null
   * @param tokenSource        plain-token supplier; non-null
   * @deprecated since 00.75.10 — pass a {@link TokenHasher}; a salted
   *     {@link PasswordHasher} is rejected at construction.
   */
  @Deprecated(forRemoval = true)
  public PasswordResetService(PasswordResetTokenStore store,
                              PasswordHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender,
                              TenantId tenant,
                              Clock clock,
                              Supplier<String> tokenSource) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService, notificationSender,
        tenant, clock, tokenSource);
  }

  /**
   * Returns a copy of this service that asks {@code abuseDetection} before it
   * issues a token (SB17, CWE-799).
   *
   * <p>Every request is admitted as {@link AbuseAttemptType#RESET_REQUEST}
   * with the subject id as user name, the client address handed to
   * {@link #request(SubjectId, Duration, String)} and this service's tenant,
   * <em>before</em> the store is touched. {@link AbuseDecision.Block} and
   * {@link AbuseDecision.RequireAdditionalCheck} refuse the request with
   * {@link TokenRequestRefusal.Throttled}: no token is minted, the subject's
   * open link stays valid, nothing is audited and nothing is sent. The
   * service cannot run a step-up itself, so it fails closed.
   * {@link AbuseDecision.Delay} lets the request pass; the pause is the
   * adapter's to apply. The service reports every admitted request back
   * through {@link AbuseDetectionService#complete} (or
   * {@link AbuseDetectionService#abandon} for a step-up refusal), so the
   * adapter must not record {@code RESET_REQUEST} a second time. With
   * {@code InMemoryAbuseDetectionService} the per-subject counter of
   * {@code RESET_REQUEST} counts every request, accepted ones included.</p>
   *
   * @param abuseDetection the throttle; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public PasswordResetService withAbuseDetection(AbuseDetectionService abuseDetection) {
    return new PasswordResetService(store, hasher, auditService, notificationSender, tenant,
        clock, tokenSource, requireNonNull(abuseDetection, "abuseDetection must not be null"));
  }

  /**
   * Issues a new reset token. Returns the plain token exactly once
   * (also delivered to the notification sender).
   *
   * <p>Equivalent to {@link #request(SubjectId, Duration, String)} without a
   * client address, with the refusal turned into an exception: a throttle
   * configured through {@link #withAbuseDetection(AbuseDetectionService)}
   * still applies (per subject), and a refused request throws. Adapters that
   * serve unauthenticated callers use the overload with the client address -
   * see the class comment for what they owe (SB17).</p>
   *
   * @param subjectId subject the reset is for; non-null
   * @param ttl       lifetime; must be strictly positive
   * @return issued token (plain value + persisted record)
   * @throws IllegalStateException when the request is refused; the message
   *     starts with {@link TokenRequestRefusal#code()}, for a full store
   *     {@code accountlifecycle/password-reset-token-store-capacity-exceeded}
   */
  public IssuedToken request(SubjectId subjectId, Duration ttl) {
    return request(subjectId, ttl, null).getOrElse(refusal -> {
      throw new IllegalStateException(refusal.code());
    });
  }

  /**
   * Issues a new reset token for a request that came from
   * {@code clientAddress}, or says why it issued none (SB17).
   *
   * <p>When a throttle is configured
   * ({@link #withAbuseDetection(AbuseDetectionService)}), it is asked before
   * anything is touched; a refusal is
   * {@link TokenRequestRefusal.Throttled}. The token is then stored as the
   * subject's only token through
   * {@link PasswordResetTokenStore#replaceForSubject}: the earlier tokens go
   * only once the new one is stored, and a store full of other open links
   * answers {@link TokenRequestRefusal.CapacityExceeded} instead of throwing.
   * A refused request changes nothing: no token, no audit event, no
   * notification, and the subject's open link stays valid.</p>
   *
   * <p>The service does not check that the subject exists - resolve it from
   * an existing account first and answer the client the same way for every
   * outcome (CWE-203).</p>
   *
   * @param subjectId     subject the reset is for, resolved from an existing
   *                      account; non-null
   * @param ttl           lifetime; must be strictly positive
   * @param clientAddress resolved client address for the per-address
   *                      throttle, or {@code null} when unknown
   * @return the issued token, or why none was issued
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public Result<IssuedToken, TokenRequestRefusal> request(SubjectId subjectId, Duration ttl,
                                                          String clientAddress) {
    requireNonNull(subjectId, "subjectId must not be null");
    requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
    if (abuseDetection == null) {
      return issue(subjectId, ttl);
    }
    // SB17 (CWE-799, CWE-640): ask the throttle before anything is touched. A
    // refused request must neither mint a token nor retire the link the
    // subject holds - otherwise repeating the request keeps every delivered
    // link dead. admit decides and counts in one step (SB02).
    AbuseAttemptContext attempt = new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST,
        Optional.of(subjectId.value()), Optional.ofNullable(clientAddress), tenant,
        clock.instant());
    AbuseDecision decision = abuseDetection.admit(attempt);
    if (decision instanceof AbuseDecision.Block) {
      return Result.failure(new TokenRequestRefusal.Throttled());
    }
    if (decision instanceof AbuseDecision.RequireAdditionalCheck) {
      // The service cannot run a step-up: refused, and the admission given back.
      abandonAttempt(attempt);
      return Result.failure(new TokenRequestRefusal.Throttled());
    }
    // An exception between admission and outcome counts as a failure.
    AttemptOutcome outcome = AttemptOutcome.FAILURE;
    try {
      Result<IssuedToken, TokenRequestRefusal> result = issue(subjectId, ttl);
      if (result.isSuccess()) {
        outcome = AttemptOutcome.SUCCESS;
      }
      return result;
    } finally {
      completeAttempt(attempt, outcome);
    }
  }

  /** Mints, stores, audits and announces the token of an admitted request. */
  private Result<IssuedToken, TokenRequestRefusal> issue(SubjectId subjectId, Duration ttl) {
    String plain = tokenSource.get();
    if (plain == null || plain.isBlank()) {
      throw new IllegalStateException("tokenSource produced a blank token");
    }
    Instant now = clock.instant();
    String hash = hasher.hash(plain.toCharArray());
    PasswordResetTokenRecord record = new PasswordResetTokenRecord(
        hash, tenant, subjectId, now, now.plus(ttl), Optional.empty());
    // JS-SEC-074 (CWE-640): only the newest link may work - an older
    // intercepted link dies the moment the subject asks again. SB17: it dies
    // only once the new one is stored; a full store refuses and keeps it.
    Result<Integer, TokenRequestRefusal.CapacityExceeded> stored = store.replaceForSubject(record);
    if (stored.isFailure()) {
      TokenRequestRefusal refusal = stored.fold(retired -> null, capacity -> capacity);
      return Result.failure(refusal);
    }
    publishRequested(now, subjectId, hash);
    notify(JCustosNotification.Kind.PASSWORD_RESET_REQUESTED,
        subjectId, now,
        java.util.Map.of(
            "tokenPlain", plain,
            "expiresAt", record.expiresAt().toString()));
    return Result.success(new IssuedToken(plain, record));
  }

  /** Reports the outcome of an admitted request to the throttle (SB02, SB17). */
  private void completeAttempt(AbuseAttemptContext attempt, AttemptOutcome outcome) {
    try {
      abuseDetection.complete(attempt, outcome);
    } catch (RuntimeException failure) {
      // The request itself is decided; a counter that could not be updated
      // must not turn an issued link into an error.
      logger().warn("accountlifecycle/reset-throttle-record-failed: {}", failure.toString());
    }
  }

  /** Gives an admitted request that was refused after all back to the throttle (SB02, SB17). */
  private void abandonAttempt(AbuseAttemptContext attempt) {
    try {
      abuseDetection.abandon(attempt);
    } catch (RuntimeException failure) {
      logger().warn("accountlifecycle/reset-throttle-abandon-failed: {}", failure.toString());
    }
  }

  /**
   * Validates a candidate plain token. Returns the record only
   * when it is known, in this service's tenant, not expired and
   * not yet consumed. Expired records are purged from the store
   * as a side effect.
   *
   * @param plainToken plain token from the carrier; null/blank
   *                   yields {@link Optional#empty()}
   * @return matching live record, if any
   */
  public Optional<PasswordResetTokenRecord> validate(String plainToken) {
    if (plainToken == null || plainToken.isBlank()) {
      return Optional.empty();
    }
    String hash = hasher.hash(plainToken.toCharArray());
    Optional<PasswordResetTokenRecord> match = store.findByHash(hash);
    if (match.isEmpty()) {
      return Optional.empty();
    }
    PasswordResetTokenRecord record = match.get();
    if (!record.tenant().equals(tenant)) {
      return Optional.empty();
    }
    if (record.isConsumed()) {
      return Optional.empty();
    }
    if (record.isExpired(clock.instant())) {
      // single-use semantics still apply — leave the record in place
      // so a later consume() sees "already used / expired".
      return Optional.empty();
    }
    return Optional.of(record);
  }

  /**
   * Marks the supplied plain token consumed and publishes a
   * {@link PasswordResetCompleted} audit + a
   * {@link JCustosNotification.Kind#PASSWORD_RESET_COMPLETED}
   * notification. Returns the consumed record exactly once;
   * subsequent calls on the same token yield empty.
   *
   * @param plainToken plain token; null/blank yields empty
   * @return consumed record on the successful transition, empty
   *         otherwise (unknown token, wrong tenant, already
   *         consumed, expired)
   */
  public Optional<PasswordResetTokenRecord> consume(String plainToken) {
    Optional<PasswordResetTokenRecord> validated = validate(plainToken);
    if (validated.isEmpty()) {
      return Optional.empty();
    }
    PasswordResetTokenRecord record = validated.get();
    Instant now = clock.instant();
    if (!store.markConsumed(record.tokenHash(), now)) {
      // Concurrent caller already consumed it.
      return Optional.empty();
    }
    // JS-SEC-074 (CWE-640): the reset is done; retire every other token of the
    // subject but keep the consumed record as the single-use marker.
    retireSiblings(record.withConsumedAt(now));
    publishCompleted(now, record.subjectId(), record.tokenHash());
    notify(JCustosNotification.Kind.PASSWORD_RESET_COMPLETED,
        record.subjectId(), now, java.util.Map.of());
    return Optional.of(record.withConsumedAt(now));
  }

  /**
   * Drops every token issued to {@code subjectId} in this service's
   * tenant.
   *
   * @param subjectId subject; non-null
   * @return number of tokens removed
   */
  public int revokeAll(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    return store.deleteBySubject(tenant, subjectId);
  }

  /**
   * Removes every token of the consumed record's subject and re-saves the
   * consumed record, so siblings are gone while the single-use marker stays.
   */
  private void retireSiblings(PasswordResetTokenRecord consumed) {
    // SB17: one atomic step; the consumed record is already stored, so a full
    // store cannot refuse it.
    store.replaceForSubject(consumed).peekFailure(refusal -> logger().warn(
        "accountlifecycle/reset-retire-siblings-refused: {}", refusal.code()));
  }

  /**
   * Purges every expired record in the backing store. Spans all
   * tenants — call once globally rather than per-tenant.
   *
   * @return number of records purged
   */
  public int purgeExpired() {
    return store.purgeExpired(clock.instant());
  }

  private void publishRequested(Instant at, SubjectId subjectId, String hash) {
    try {
      auditService.publish(new PasswordResetRequested(at, subjectId.value(), hash));
    } catch (RuntimeException e) {
      // sinks must not block the lifecycle flow — surface for diagnostics
      logger().warn("audit sink failed during PasswordResetRequested publish", e);
    }
  }

  private void publishCompleted(Instant at, SubjectId subjectId, String hash) {
    try {
      auditService.publish(new PasswordResetCompleted(at, subjectId.value(), hash));
    } catch (RuntimeException e) {
      logger().warn("audit sink failed during PasswordResetCompleted publish", e);
    }
  }

  private void notify(JCustosNotification.Kind kind,
                      SubjectId subjectId,
                      Instant at,
                      java.util.Map<String, String> attributes) {
    try {
      notificationSender.send(new JCustosNotification(
          kind, subjectId, tenant, at, attributes));
    } catch (RuntimeException e) {
      logger().warn("notification sender failed during {} dispatch", kind, e);
    }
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
   * Tuple returned from {@link #request request}: the plain token
   * (caller forwards it to the user via the notification sender)
   * and the persisted record (handy for tests / audit hooks).
   *
   * @param plainToken plain token value
   * @param record     persisted record (hash + metadata)
   */
  public record IssuedToken(String plainToken, PasswordResetTokenRecord record) {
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
