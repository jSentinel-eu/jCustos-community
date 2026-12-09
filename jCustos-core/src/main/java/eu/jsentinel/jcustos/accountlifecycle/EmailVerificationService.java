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
import eu.jsentinel.jcustos.audit.EmailVerificationRequested;
import eu.jsentinel.jcustos.audit.EmailVerified;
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
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Email-verification workflow over an
 * {@link EmailVerificationTokenStore}.
 * <p>
 * Mirrors {@link PasswordResetService} but carries the verified
 * email address on the record (a password-reset record has no such
 * field). Three-step lifecycle:
 * <ol>
 *   <li>{@link #request(SubjectId, String, Duration, String) request(subject, email, ttl, clientAddress)}
 *       — asks the throttle, if one is configured, generates a plain
 *       token, persists only its hash with the email it confirms as the
 *       subject's only token (JS-SEC-074, CWE-640; the earlier tokens go
 *       only once the new one is stored), emits
 *       {@link EmailVerificationRequested}, hands the plain token
 *       to the {@link JCustosNotificationSender}.</li>
 *   <li>{@link #validate(String) validate(plain)} — looks the
 *       token up; returns the record only when live, in this
 *       tenant, not consumed, not expired.</li>
 *   <li>{@link #consume(String) consume(plain)} — marks the token
 *       consumed exactly once, retires every other token of the
 *       subject and emits {@link EmailVerified}.</li>
 * </ol>
 *
 * <p>Bound to one {@link TenantId} at construction.
 *
 * <h2>What the adapter owes (SB17)</h2>
 * <p>Every accepted request retires the link the subject holds. A "send the
 * confirmation mail again" endpoint that anybody can call therefore lets a
 * caller who knows a subject id keep that subject's links dead and flood
 * the mailbox (CWE-799, CWE-640), and invented subject ids fill the bounded
 * token store (CWE-770). The service takes a resolved {@link SubjectId} and
 * does not check that the account exists. An adapter must therefore resolve
 * the subject id from an existing account before it calls
 * {@link #request(SubjectId, String, Duration, String) request} (an unknown
 * account ends with the same public response, without calling the
 * service) and configure a throttle with
 * {@link #withAbuseDetection(AbuseDetectionService)} - or throttle per
 * subject and per client address itself. The answer to the client is the
 * same for an issued link and for every {@link TokenRequestRefusal}
 * (CWE-203).</p>
 */
@ExperimentalJCustosApi
public final class EmailVerificationService implements HasLogger {

  /** Default token entropy in bytes (256 bits). */
  public static final int DEFAULT_TOKEN_BYTES = 32;

  private final EmailVerificationTokenStore store;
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
  public EmailVerificationService(EmailVerificationTokenStore store,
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
   * @param hasher             deterministic token hasher used to hash tokens;
   *                           non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @param tenant             tenant scope; {@code null} becomes
   *                           {@link TenantId#DEFAULT}
   * @param clock              time source; non-null
   * @param tokenSource        plain-token supplier; non-null, non-blank
   */
  public EmailVerificationService(EmailVerificationTokenStore store,
                                  TokenHasher hasher,
                                  JCustosAuditService auditService,
                                  JCustosNotificationSender notificationSender,
                                  TenantId tenant,
                                  Clock clock,
                                  Supplier<String> tokenSource) {
    this(store, hasher, auditService, notificationSender, tenant, clock, tokenSource, null);
  }

  private EmailVerificationService(EmailVerificationTokenStore store,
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
  public EmailVerificationService(EmailVerificationTokenStore store,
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
   * @param tokenSource        plain-token supplier; non-null, non-blank
   * @deprecated since 00.75.10 — pass a {@link TokenHasher}; a salted
   *     {@link PasswordHasher} is rejected at construction.
   */
  @Deprecated(forRemoval = true)
  public EmailVerificationService(EmailVerificationTokenStore store,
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
   * <p>Every request is admitted as
   * {@link AbuseAttemptType#VERIFICATION_REQUEST} - its own budget, so a wave
   * of verification requests does not use up the reset budget of the same
   * subject - with the subject id as user name, the client address handed to
   * {@link #request(SubjectId, String, Duration, String)} and this service's
   * tenant, <em>before</em> the store is touched. {@link AbuseDecision.Block}
   * and {@link AbuseDecision.RequireAdditionalCheck} refuse the request with
   * {@link TokenRequestRefusal.Throttled}: no token is minted, the subject's
   * open link stays valid, nothing is audited and nothing is sent.
   * {@link AbuseDecision.Delay} lets the request pass; the pause is the
   * adapter's to apply. The service reports every admitted request back
   * through {@link AbuseDetectionService#complete} (or
   * {@link AbuseDetectionService#abandon}), so the adapter must not record
   * {@code VERIFICATION_REQUEST} a second time.</p>
   *
   * @param abuseDetection the throttle; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public EmailVerificationService withAbuseDetection(AbuseDetectionService abuseDetection) {
    return new EmailVerificationService(store, hasher, auditService, notificationSender, tenant,
        clock, tokenSource, requireNonNull(abuseDetection, "abuseDetection must not be null"));
  }

  /**
   * Issues a verification token for {@code subjectId} / {@code email}.
   *
   * <p>Equivalent to {@link #request(SubjectId, String, Duration, String)}
   * without a client address, with the refusal turned into an exception: a
   * throttle configured through
   * {@link #withAbuseDetection(AbuseDetectionService)} still applies (per
   * subject), and a refused request throws (SB17).</p>
   *
   * @param subjectId subject whose email is being verified; non-null
   * @param email     email address being verified; non-blank
   * @param ttl       token lifetime; strictly positive
   * @return issued token (plain value + persisted record)
   * @throws IllegalStateException when the request is refused; the message
   *     starts with {@link TokenRequestRefusal#code()}, for a full store
   *     {@code accountlifecycle/email-verification-token-store-capacity-exceeded}
   */
  public IssuedToken request(SubjectId subjectId, String email, Duration ttl) {
    return request(subjectId, email, ttl, null).getOrElse(refusal -> {
      throw new IllegalStateException(refusal.code());
    });
  }

  /**
   * Issues a verification token for a request that came from
   * {@code clientAddress}, or says why it issued none (SB17).
   *
   * <p>When a throttle is configured
   * ({@link #withAbuseDetection(AbuseDetectionService)}), it is asked before
   * anything is touched; a refusal is
   * {@link TokenRequestRefusal.Throttled}. The token is then stored as the
   * subject's only token through
   * {@link EmailVerificationTokenStore#replaceForSubject}: the earlier tokens
   * go only once the new one is stored, and a store full of other open links
   * answers {@link TokenRequestRefusal.CapacityExceeded} instead of throwing.
   * A refused request changes nothing: no token, no audit event, no
   * notification, and the subject's open link stays valid.</p>
   *
   * @param subjectId     subject whose email is being verified, resolved
   *                      from an existing account; non-null
   * @param email         email address being verified; non-blank
   * @param ttl           token lifetime; strictly positive
   * @param clientAddress resolved client address for the per-address
   *                      throttle, or {@code null} when unknown
   * @return the issued token, or why none was issued
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public Result<IssuedToken, TokenRequestRefusal> request(SubjectId subjectId, String email,
                                                          Duration ttl, String clientAddress) {
    requireNonNull(subjectId, "subjectId must not be null");
    if (email == null || email.isBlank()) {
      throw new IllegalArgumentException("email must not be blank");
    }
    requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
    if (abuseDetection == null) {
      return issue(subjectId, email, ttl);
    }
    // SB17 (CWE-799, CWE-640): ask the throttle before anything is touched. A
    // refused request must neither mint a token nor retire the link the
    // subject holds. admit decides and counts in one step (SB02).
    AbuseAttemptContext attempt = new AbuseAttemptContext(AbuseAttemptType.VERIFICATION_REQUEST,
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
      Result<IssuedToken, TokenRequestRefusal> result = issue(subjectId, email, ttl);
      if (result.isSuccess()) {
        outcome = AttemptOutcome.SUCCESS;
      }
      return result;
    } finally {
      completeAttempt(attempt, outcome);
    }
  }

  /** Mints, stores, audits and announces the token of an admitted request. */
  private Result<IssuedToken, TokenRequestRefusal> issue(SubjectId subjectId, String email,
                                                         Duration ttl) {
    String plain = tokenSource.get();
    if (plain == null || plain.isBlank()) {
      throw new IllegalStateException("tokenSource produced a blank token");
    }
    Instant now = clock.instant();
    String hash = hasher.hash(plain.toCharArray());
    EmailVerificationTokenRecord record = new EmailVerificationTokenRecord(
        hash, tenant, subjectId, email, now, now.plus(ttl), Optional.empty());
    // JS-SEC-074 (CWE-640): only the newest link may work - an older
    // intercepted link dies the moment the subject asks again. SB17: it dies
    // only once the new one is stored; a full store refuses and keeps it.
    Result<Integer, TokenRequestRefusal.CapacityExceeded> stored = store.replaceForSubject(record);
    if (stored.isFailure()) {
      TokenRequestRefusal refusal = stored.fold(retired -> null, capacity -> capacity);
      return Result.failure(refusal);
    }
    publishRequested(now, subjectId, email, hash);
    notify(JCustosNotification.Kind.EMAIL_VERIFICATION_REQUESTED,
        subjectId, now,
        Map.of(
            "tokenPlain", plain,
            "email", email,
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
      logger().warn("accountlifecycle/verification-throttle-record-failed: {}",
          failure.toString());
    }
  }

  /** Gives an admitted request that was refused after all back to the throttle (SB02, SB17). */
  private void abandonAttempt(AbuseAttemptContext attempt) {
    try {
      abuseDetection.abandon(attempt);
    } catch (RuntimeException failure) {
      logger().warn("accountlifecycle/verification-throttle-abandon-failed: {}",
          failure.toString());
    }
  }

  /**
   * Validates a candidate plain token. Live records only.
   *
   * @param plainToken plain token; null/blank yields empty
   * @return matching live record, if any
   */
  public Optional<EmailVerificationTokenRecord> validate(String plainToken) {
    if (plainToken == null || plainToken.isBlank()) {
      return Optional.empty();
    }
    String hash = hasher.hash(plainToken.toCharArray());
    Optional<EmailVerificationTokenRecord> match = store.findByHash(hash);
    if (match.isEmpty()) {
      return Optional.empty();
    }
    EmailVerificationTokenRecord record = match.get();
    if (!record.tenant().equals(tenant)) {
      return Optional.empty();
    }
    if (record.isConsumed()) {
      return Optional.empty();
    }
    if (record.isExpired(clock.instant())) {
      return Optional.empty();
    }
    return Optional.of(record);
  }

  /**
   * Marks the token consumed exactly once, emits {@link EmailVerified}
   * and a {@link JCustosNotification.Kind#EMAIL_VERIFIED}
   * notification.
   *
   * @param plainToken plain token; null/blank yields empty
   * @return consumed record on the successful transition, empty
   *         otherwise
   */
  public Optional<EmailVerificationTokenRecord> consume(String plainToken) {
    Optional<EmailVerificationTokenRecord> validated = validate(plainToken);
    if (validated.isEmpty()) {
      return Optional.empty();
    }
    EmailVerificationTokenRecord record = validated.get();
    Instant now = clock.instant();
    if (!store.markConsumed(record.tokenHash(), now)) {
      return Optional.empty();
    }
    // JS-SEC-074 (CWE-640): verification is done; retire every other token of
    // the subject but keep the consumed record as the single-use marker.
    retireSiblings(record.withConsumedAt(now));
    publishVerified(now, record.subjectId(), record.email(), record.tokenHash());
    notify(JCustosNotification.Kind.EMAIL_VERIFIED,
        record.subjectId(), now,
        Map.of("email", record.email()));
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
  private void retireSiblings(EmailVerificationTokenRecord consumed) {
    // SB17: one atomic step; the consumed record is already stored, so a full
    // store cannot refuse it.
    store.replaceForSubject(consumed).peekFailure(refusal -> logger().warn(
        "accountlifecycle/verification-retire-siblings-refused: {}", refusal.code()));
  }

  /**
   * Purges every expired record in the backing store. Spans all
   * tenants.
   *
   * @return number of records purged
   */
  public int purgeExpired() {
    return store.purgeExpired(clock.instant());
  }

  private void publishRequested(Instant at, SubjectId subjectId, String email, String hash) {
    try {
      auditService.publish(new EmailVerificationRequested(at, subjectId.value(), email, hash));
    } catch (RuntimeException e) {
      // sinks must not block the flow — surface the failure for diagnostics
      logger().warn("audit sink failed during EmailVerificationRequested publish", e);
    }
  }

  private void publishVerified(Instant at, SubjectId subjectId, String email, String hash) {
    try {
      auditService.publish(new EmailVerified(at, subjectId.value(), email, hash));
    } catch (RuntimeException e) {
      logger().warn("audit sink failed during EmailVerified publish", e);
    }
  }

  private void notify(JCustosNotification.Kind kind,
                      SubjectId subjectId,
                      Instant at,
                      Map<String, String> attributes) {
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
   * (caller forwards it via the notification sender) and the
   * persisted record (handy for tests / audit hooks).
   *
   * @param plainToken plain token value
   * @param record     persisted record (hash + metadata)
   */
  public record IssuedToken(String plainToken, EmailVerificationTokenRecord record) {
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
