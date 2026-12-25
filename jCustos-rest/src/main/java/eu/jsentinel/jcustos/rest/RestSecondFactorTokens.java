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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.credential.change.PendingSignInRetirer;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.OpaqueHashTokenFormat;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The interim token of a two-factor sign-in over REST (00.86.00, S10a; Architecture-WebAuthn
 * 7.2): the password was right, the account needs a second factor, and the client receives a
 * short-lived, single-use token that opens the second-factor endpoints only - never a bearer
 * token for resources.
 *
 * <p><strong>Flow.</strong> The application's password login verifies the password (on the
 * password path of its {@code SignInPathPolicies}), sees that the account needs a second factor
 * and, instead of a token pair, calls {@link #issue(SubjectId, String)} and answers with
 * {@link #writeChallenge(RestResponse, Issued, Set)}: {@code 401} with
 * {@code WWW-Authenticate: StepUp method="MFA"} and a JSON body carrying the token. The client
 * presents the token in the body of the second-factor endpoints - {@code jCustos-webauthn-rest}
 * for a security key, the TOTP handler for a code. An endpoint looks at the token with
 * {@link #peek(String)} while the factor is being verified and takes it with
 * {@link #redeem(String)} once the factor is proved; only then does the client receive its
 * token pair.</p>
 *
 * <p><strong>Limits.</strong> A token is valid</p>
 * <ul>
 *   <li>until it expires - {@link #DEFAULT_TTL} (two minutes, the challenge lifetime of open
 *       point 6, as {@code SecondFactorLogin} in Vaadin), at most {@link #MAX_TTL};</li>
 *   <li>for one redemption ({@link SingleUseTokenStore#claim}; of concurrent redemptions exactly
 *       one succeeds);</li>
 *   <li>for at most {@link #MAX_FAILURES} failed second-factor attempts
 *       ({@link #recordFailure}); the last one uses the token up. The count lives in the same
 *       store as the token (under {@link #FAILURE_PURPOSE}), so the bound holds across every
 *       node that shares the store and across a restart of a persistent store. The bound across
 *       sign-ins is the login-attempt policy of the factor's sign-in path, which every factor
 *       endpoint consults.</li>
 * </ul>
 * <p>Only the SHA-256 of a token is stored ({@link OpaqueHashTokenFormat}); a token of another
 * tenant, an unknown, used, expired or retired token are refused alike with
 * {@value #CODE_REJECTED}, so the answer tells nothing about the account.</p>
 *
 * <p><strong>Credential changes.</strong> A token stands for a password that was right when it
 * was issued. After a password change or reset, or when the account is locked, disabled or its
 * second factor reset, the subject's open tokens are retired: wire the service into the
 * credential-change listener with
 * {@code RevokingCredentialChangeListener.builder().pendingSignIns(interimTokens)}, or call
 * {@link #retireOpen(SubjectId)} (SC016, since 00.87.00). A retired token is refused with
 * {@value #CODE_REJECTED}. Independently of that, the handlers issue the token pair with the
 * instant of the password step ({@link Pending#passwordVerifiedAt()}), so a
 * {@code TokenService} whose refresh tokens of the subject were revoked after the password step
 * refuses the pair. The clock of this service ({@link Builder#clock(Clock)}) and the clock of
 * that {@code TokenService} must be the same time source.</p>
 *
 * <p><strong>Audit.</strong> {@link #recordFailure} publishes
 * {@link SecondFactorFailedAfterPassword} (Architecture 5.2, 6.9): a right password followed by
 * a wrong second factor is a sign that the password is known to someone else. The session
 * reference of the event is the {@link SessionRef} of the interim token, never the token
 * itself.</p>
 *
 * <p>The tokens live in a {@link SingleUseTokenStore} under the purpose {@link #PURPOSE}, their
 * failure counts under {@link #FAILURE_PURPOSE}; the default is in memory and per node (open
 * point 14), a shared store serves several nodes. Instances are thread-safe.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class RestSecondFactorTokens implements PendingSignInRetirer, HasLogger {

  /** The purpose under which the interim tokens are stored. */
  public static final TokenPurpose PURPOSE = new TokenPurpose("rest-second-factor");

  /** How long an interim token is valid unless configured otherwise: two minutes. */
  public static final Duration DEFAULT_TTL = Duration.ofMinutes(2);

  /** The longest an interim token may be valid: ten minutes. */
  public static final Duration MAX_TTL = Duration.ofMinutes(10);

  /**
   * The purpose under which the failed attempts of an interim token are counted, in the same
   * store as the token: one record per failure, keyed by the token's lookup key and the number
   * of the attempt, expiring with the token.
   */
  public static final TokenPurpose FAILURE_PURPOSE = new TokenPurpose("rest-second-factor-failure");

  /** Failed second-factor attempts after which an interim token is used up. */
  public static final int MAX_FAILURES = 5;

  /** Error code of the challenge: the password was right, a second factor is required. */
  public static final String CODE_SECOND_FACTOR_REQUIRED = "authentication/second-factor-required";

  /** Error code of an interim token that is unknown, used, expired or of another tenant. */
  public static final String CODE_REJECTED = "authentication/interim-token-rejected";

  /** Error code when no interim token could be issued or read: store full or failing. */
  public static final String CODE_UNAVAILABLE = "authentication/interim-token-unavailable";

  /** JSON field of the challenge and of the second-factor requests that carries the token. */
  public static final String FIELD_INTERIM_TOKEN = "interimToken";

  /** JSON field of the challenge: when the interim token expires. */
  public static final String FIELD_EXPIRES_AT = "expiresAt";

  /** JSON field of the challenge: the second factors the account may use, as sign-in path codes. */
  public static final String FIELD_FACTORS = "factors";

  /** The step-up method the challenge names. */
  public static final String CHALLENGE_METHOD = "MFA";

  static final String FIELD_CODE = "code";
  static final String HEADER_CONTENT_TYPE = "Content-Type";
  static final String HEADER_CACHE_CONTROL = "Cache-Control";
  static final String NO_STORE = "no-store";

  private final TenantId tenant;
  private final SingleUseTokenStore<BasicSingleUseToken> store;
  private final SingleUseTokenService<BasicSingleUseToken> tokens;
  private final Duration ttl;
  private final Clock clock;
  private final Supplier<JCustosAuditService> audit;

  private RestSecondFactorTokens(Builder builder) {
    this.tenant = builder.tenant;
    this.store = builder.store;
    this.ttl = builder.ttl;
    this.clock = builder.clock;
    this.audit = builder.audit;
    this.tokens = new SingleUseTokenService<>(store, PURPOSE, SiblingRule.NONE,
        new OpaqueHashTokenFormat(new Sha256TokenHasher(), builder.random), clock);
  }

  /**
   * Interim tokens of the default tenant, in memory, with the defaults.
   *
   * @return the service
   */
  public static RestSecondFactorTokens inMemory() {
    return builder().build();
  }

  /**
   * Starts a configuration.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /** @return the tenant the tokens are issued and redeemed in */
  public TenantId tenant() {
    return tenant;
  }

  /** @return how long an interim token is valid */
  public Duration ttl() {
    return ttl;
  }

  /**
   * Issues an interim token for an account whose password was just verified.
   *
   * @param subject       the account; non-null
   * @param clientAddress the client address of the password login, or {@code null}
   * @return the token; {@value #CODE_UNAVAILABLE} when the store is full or fails
   */
  public Result<Issued, String> issue(SubjectId subject, String clientAddress) {
    Objects.requireNonNull(subject, "subject must not be null");
    Result<SingleUseTokenService.IssuedToken<BasicSingleUseToken>, IssueRefusal> issued;
    try {
      issued = tokens.issue(new TokenOwner(tenant, subject.value()), ttl, clientAddress,
          BasicSingleUseToken::of);
    } catch (RuntimeException storeFailure) {
      logger().warn("{}: the interim token could not be stored ({})", CODE_UNAVAILABLE,
          storeFailure.getClass().getName());
      return Result.failure(CODE_UNAVAILABLE);
    }
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<BasicSingleUseToken>,
        IssueRefusal> refused) {
      logger().warn("{}: the interim token was refused ({})", CODE_UNAVAILABLE,
          refused.error().code());
      return Result.failure(CODE_UNAVAILABLE);
    }
    SingleUseTokenService.IssuedToken<BasicSingleUseToken> token = issued.getOrThrow();
    return Result.success(new Issued(token.token(), subject, token.record().expiresAt()));
  }

  /**
   * Looks at an interim token without using it up - while the second factor is being started
   * or verified.
   *
   * @param presented the token as the client sent it; may be {@code null} (refused)
   * @return the pending sign-in; {@value #CODE_REJECTED} for a token that is not open in this
   *         tenant, {@value #CODE_UNAVAILABLE} when the store fails
   */
  public Result<Pending, String> peek(String presented) {
    if (presented == null || presented.isBlank()) {
      return Result.failure(CODE_REJECTED);
    }
    Result<BasicSingleUseToken, RedeemRefusal<BasicSingleUseToken>> valid;
    try (SecretValue secret = SecretValue.ofString(presented)) {
      valid = tokens.validate(tenant, secret);
    } catch (RuntimeException storeFailure) {
      logger().warn("{}: the interim token could not be read ({})", CODE_UNAVAILABLE,
          storeFailure.getClass().getName());
      return Result.failure(CODE_UNAVAILABLE);
    }
    return valid.fold(record -> Result.success(pendingOf(record, presented)),
        refusal -> Result.failure(CODE_REJECTED));
  }

  /**
   * Uses an interim token up after its second factor was proved. Of concurrent redemptions of
   * one token exactly one succeeds.
   *
   * @param presented the token as the client sent it; may be {@code null} (refused)
   * @return the pending sign-in it stood for; {@value #CODE_REJECTED} when it is not open any
   *         more, {@value #CODE_UNAVAILABLE} when the store fails
   */
  public Result<Pending, String> redeem(String presented) {
    if (presented == null || presented.isBlank()) {
      return Result.failure(CODE_REJECTED);
    }
    Result<BasicSingleUseToken, RedeemRefusal<BasicSingleUseToken>> redeemed;
    try (SecretValue secret = SecretValue.ofString(presented)) {
      redeemed = tokens.redeem(tenant, secret);
    } catch (RuntimeException storeFailure) {
      logger().warn("{}: the interim token could not be redeemed ({})", CODE_UNAVAILABLE,
          storeFailure.getClass().getName());
      return Result.failure(CODE_UNAVAILABLE);
    }
    return redeemed.fold(record -> Result.success(pendingOf(record, presented)),
        refusal -> Result.failure(CODE_REJECTED));
  }

  /**
   * Retires the subject's open interim tokens in this service's tenant, together with their
   * failure counts (SC016, CWE-613): the sign-ins they stand for can no longer be finished, and
   * {@link #peek} and {@link #redeem} refuse them with {@value #CODE_REJECTED}. For a password
   * change or reset, a locked, disabled or compromised account and a reset second factor - the
   * credential-change listener calls it through
   * {@code RevokingCredentialChangeListener.Builder.pendingSignIns(...)}.
   *
   * @param subject the account; non-null
   * @return the number of interim tokens retired; {@value #CODE_UNAVAILABLE} when the store fails
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public Result<Integer, String> retireOpen(SubjectId subject) {
    return retireOpen(tenant, subject);
  }

  /**
   * As {@link #retireOpen(SubjectId)}, for the account in {@code tenant} - the tenant of the
   * change (SC002). The store is keyed by tenant and account, so a shared store serves every
   * tenant.
   *
   * @param tenant  the tenant of the account; non-null
   * @param subject the account; non-null
   * @return the number of interim tokens retired; {@value #CODE_UNAVAILABLE} when the store fails
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public Result<Integer, String> retireOpen(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    TokenOwner owner = new TokenOwner(tenant, subject.value());
    try {
      int retired = tokens.retireOpen(owner);
      store.retireOpen(owner, FAILURE_PURPOSE, clock.instant());
      return Result.success(retired);
    } catch (RuntimeException storeFailure) {
      logger().warn("{}: the interim tokens could not be retired ({})", CODE_UNAVAILABLE,
          storeFailure.getClass().getName());
      return Result.failure(CODE_UNAVAILABLE);
    }
  }

  /**
   * Counts a failed second-factor attempt against an interim token and publishes
   * {@link SecondFactorFailedAfterPassword}. The {@value #MAX_FAILURES}th failure uses the token
   * up, as does a failure that cannot be counted - a full or failing store (fail closed,
   * CWE-770).
   *
   * <p>The count is kept in the token's store: the failure stores a record under
   * {@link #FAILURE_PURPOSE} for the first attempt number not yet taken.
   * {@link SingleUseTokenStore#issueReplacingOpen} refuses a lookup key that is already stored,
   * atomically, so concurrent failures - on this node or on another node of a shared store -
   * each take a number of their own, and the token is used up after the
   * {@value #MAX_FAILURES}th failure in total.</p>
   *
   * <p>Report a factor that was checked and refused. A throttle, an unavailable store, a locked
   * account and a stale, used or foreign ceremony judged no factor (for a security key:
   * {@code CeremonyError.countsAsFailedFactor()}): counting them would use up the token for a
   * refusal the factor had no part in and report the password as known to someone else; the
   * bound across attempts is then the login-attempt policy of the factor's sign-in path.</p>
   *
   * @param pending       the pending sign-in the factor was tried for; non-null
   * @param factor        the factor that failed: {@code SECURITY_KEY}, {@code TOTP} or
   *                      {@code RECOVERY_CODE}; non-null
   * @param failureCode   the stable code of the refusal, such as
   *                      {@code webauthn/signature-invalid}; non-blank
   * @param clientAddress the client address, or {@code null}
   * @return {@code true} when the token is used up now
   */
  public boolean recordFailure(Pending pending, ProofMethod factor, String failureCode,
                               String clientAddress) {
    Objects.requireNonNull(pending, "pending must not be null");
    Objects.requireNonNull(factor, "factor must not be null");
    Objects.requireNonNull(failureCode, "failureCode must not be null");
    Instant now = clock.instant();
    publish(pending.tenant(), new SecondFactorFailedAfterPassword(now,
        pending.subject().value(), factor, failureCode, clientAddress, pending.reference()));
    boolean usedUp = countFailure(pending, now);
    if (usedUp) {
      burn(pending, now);
    }
    return usedUp;
  }

  /**
   * Stores the failure under the first free attempt number of the token.
   *
   * @return {@code true} when the token is used up: the {@value #MAX_FAILURES}th failure, an
   *         expired token, or a failure that could not be counted (fail closed)
   */
  private boolean countFailure(Pending pending, Instant now) {
    if (!pending.expiresAt().isAfter(now)) {
      return true;
    }
    TokenOwner owner = new TokenOwner(pending.tenant(), pending.subject().value());
    for (int attempt = 1; attempt <= MAX_FAILURES; attempt++) {
      String key = failureKey(pending.lookupKey(), attempt);
      BasicSingleUseToken failure = new BasicSingleUseToken(FAILURE_PURPOSE, owner, key,
          new byte[0], now, pending.expiresAt(), SingleUseState.OPEN, 0L);
      Result<Integer, TokenCapacityExceeded> stored;
      try {
        stored = store.issueReplacingOpen(owner, List.of(failure), now, SiblingRule.NONE);
      } catch (IllegalStateException taken) {
        if (failureStored(key)) {
          // this attempt number is counted already, here or on another node: the next one
          continue;
        }
        return uncounted(taken);
      } catch (RuntimeException storeFailure) {
        return uncounted(storeFailure);
      }
      if (stored instanceof Result.Failure<Integer, TokenCapacityExceeded> full) {
        // CWE-770: no room to count - the token is used up rather than left uncounted
        logger().warn("{}: a failed second factor could not be counted ({}); the interim "
            + "token is used up", CODE_UNAVAILABLE, full.error().code());
        return true;
      }
      return attempt >= MAX_FAILURES;
    }
    return true;
  }

  private boolean failureStored(String key) {
    try {
      return store.find(FAILURE_PURPOSE, key).isPresent();
    } catch (RuntimeException storeFailure) {
      return false;
    }
  }

  private boolean uncounted(RuntimeException storeFailure) {
    logger().warn("{}: a failed second factor could not be counted ({}); the interim token is "
        + "used up", CODE_UNAVAILABLE, storeFailure.getClass().getName());
    return true;
  }

  /** The lookup key of the {@code attempt}th failure of the token with {@code lookupKey}. */
  static String failureKey(String lookupKey, int attempt) {
    return lookupKey + "#" + attempt;
  }

  /**
   * Answers a password login whose account needs a second factor: {@code 401} with
   * {@code WWW-Authenticate: StepUp method="MFA"}, {@code Cache-Control: no-store} and the JSON
   * object {@code {"code": "authentication/second-factor-required", "interimToken": ...,
   * "expiresAt": ..., "factors": [...]}}. The token stays usable; the caller may destroy its
   * {@link SecretValue} afterwards.
   *
   * @param response the response; non-null
   * @param issued   the interim token; non-null, not destroyed
   * @param factors  the second factors the account may use; non-null
   */
  public void writeChallenge(RestResponse response, Issued issued, Set<SignInPath> factors) {
    Objects.requireNonNull(response, "response must not be null");
    Objects.requireNonNull(issued, "issued must not be null");
    Objects.requireNonNull(factors, "factors must not be null");
    StringBuilder json = new StringBuilder("{");
    field(json, FIELD_CODE, CODE_SECOND_FACTOR_REQUIRED).append(',');
    char[] token = issued.token().asChars();
    try {
      json.append('"').append(FIELD_INTERIM_TOKEN).append("\":\"").append(token).append('"');
    } finally {
      java.util.Arrays.fill(token, '\0');
    }
    json.append(',');
    field(json, FIELD_EXPIRES_AT, issued.expiresAt().toString()).append(',');
    json.append('"').append(FIELD_FACTORS).append("\":[");
    boolean first = true;
    for (SignInPath factor : SignInPath.values()) {
      if (factors.contains(factor)) {
        json.append(first ? "" : ",").append('"').append(factor.code()).append('"');
        first = false;
      }
    }
    json.append("]}");
    response.header(HEADER_CACHE_CONTROL, NO_STORE);
    response.header(RestHeaders.WWW_AUTHENTICATE,
        HttpStatusDecisionMapper.STEP_UP_SCHEME + " method=\"" + CHALLENGE_METHOD + "\"");
    response.header(HEADER_CONTENT_TYPE, MediaType.APPLICATION_JSON.withCharsetUtf8());
    response.status(HttpStatus.UNAUTHORIZED);
    response.body(json.toString());
  }

  /**
   * Removes expired records from the store - interim tokens and their failure counts; for a
   * periodic clean-up.
   *
   * @return the number of records removed
   */
  public int purgeExpired() {
    return tokens.purgeExpired();
  }

  /**
   * Closes the interim token the pending sign-in was read from. The claim is bound to that
   * record (RF08): when its lookup key names another record by now - the token was purged and
   * the key issued again - the newer record stays open and the outcome is
   * {@link ClaimOutcome.Stale}.
   */
  private void burn(Pending pending, Instant now) {
    try {
      ClaimOutcome<BasicSingleUseToken> outcome =
          store.claim(pending.record, now, SiblingRule.NONE);
      logger().info("{}: interim token used up after failed second factors ({})",
          CODE_REJECTED, outcome.getClass().getSimpleName());
    } catch (RuntimeException storeFailure) {
      logger().warn("{}: the used-up interim token could not be closed ({})",
          CODE_UNAVAILABLE, storeFailure.getClass().getName());
    }
  }

  private Pending pendingOf(BasicSingleUseToken record, String presented) {
    return new Pending(record.owner().tenant(), SubjectId.of(record.owner().key()),
        record.issuedAt(), record.expiresAt(), SessionRef.of(presented), record);
  }

  private void publish(TenantId tenant, SecondFactorFailedAfterPassword event) {
    try {
      // SC022: the record carries the tenant of the account to consumers such as the bus bridge
      AuditTenant.run(tenant, () -> audit.get().publish(event));
    } catch (RuntimeException sinkFailure) {
      logger().warn("SecondFactorFailedAfterPassword could not be audited: {}",
          sinkFailure.getClass().getName());
    }
  }

  private static StringBuilder field(StringBuilder json, String name, String value) {
    json.append('"').append(name).append("\":\"");
    RestLockoutAdministrationHandler.escape(json, value);
    return json.append('"');
  }

  /**
   * A freshly issued interim token. {@link #toString()} does not show the token.
   *
   * @param token     the token to hand to the client; its holder may finish the sign-in
   * @param subject   the account
   * @param expiresAt when the token expires
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record Issued(SecretValue token, SubjectId subject, Instant expiresAt) {

    /** Validates the components. */
    public Issued {
      Objects.requireNonNull(token, "token must not be null");
      Objects.requireNonNull(subject, "subject must not be null");
      Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }

    @Override
    public String toString() {
      return "Issued[token=<redacted>, subject=" + subject.value() + ", expiresAt=" + expiresAt
          + "]";
    }
  }

  /**
   * A sign-in whose password was verified and whose second factor is outstanding, as an
   * interim token stands for it.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Pending {

    private final TenantId tenant;
    private final SubjectId subject;
    private final Instant passwordVerifiedAt;
    private final Instant expiresAt;
    private final String reference;
    /** The record the interim token was verified against; never shown (RF08). */
    private final BasicSingleUseToken record;

    private Pending(TenantId tenant, SubjectId subject, Instant passwordVerifiedAt,
                    Instant expiresAt, String reference, BasicSingleUseToken record) {
      this.tenant = tenant;
      this.subject = subject;
      this.passwordVerifiedAt = passwordVerifiedAt;
      this.expiresAt = expiresAt;
      this.reference = reference;
      this.record = record;
    }

    /** @return the tenant of the account */
    public TenantId tenant() {
      return tenant;
    }

    /** @return the account whose password was verified */
    public SubjectId subject() {
      return subject;
    }

    /**
     * When the password was verified - the instant the interim token was issued; the date of
     * the {@code PASSWORD} proof of the session that the sign-in opens.
     *
     * @return the instant
     */
    public Instant passwordVerifiedAt() {
      return passwordVerifiedAt;
    }

    /** @return when the interim token expires */
    public Instant expiresAt() {
      return expiresAt;
    }

    /**
     * The {@link SessionRef} of the interim token: the reference of the sign-in transaction
     * in audit events, never the token.
     *
     * @return the reference
     */
    public String reference() {
      return reference;
    }

    /** @return the lookup key of the interim token in the store; never the token */
    String lookupKey() {
      return record.lookupKey();
    }

    @Override
    public String toString() {
      return "Pending[tenant=" + tenant.value() + ", subject=" + subject.value()
          + ", passwordVerifiedAt=" + passwordVerifiedAt + ", expiresAt=" + expiresAt
          + ", reference=" + reference + "]";
    }
  }

  /**
   * Configures a {@link RestSecondFactorTokens}. Not thread-safe.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private TenantId tenant = TenantId.DEFAULT;
    private SingleUseTokenStore<BasicSingleUseToken> store;
    private Duration ttl = DEFAULT_TTL;
    private Clock clock = Clock.systemUTC();
    private SecureRandom random;
    private Supplier<JCustosAuditService> audit = JCustosServiceResolver::securityAuditService;

    private Builder() {
    }

    /**
     * @param tenant the tenant the tokens are issued and redeemed in; non-null; default
     *               {@link TenantId#DEFAULT}
     * @return this builder
     */
    public Builder tenant(TenantId tenant) {
      this.tenant = Objects.requireNonNull(tenant, "tenant must not be null");
      return this;
    }

    /**
     * @param store the store of the interim tokens - a shared one for several nodes without
     *              session affinity; non-null; default an {@link InMemorySingleUseTokenStore}
     * @return this builder
     */
    public Builder store(SingleUseTokenStore<BasicSingleUseToken> store) {
      this.store = Objects.requireNonNull(store, "store must not be null");
      return this;
    }

    /**
     * @param ttl how long an interim token is valid; positive, at most {@link #MAX_TTL};
     *            default {@link #DEFAULT_TTL}
     * @return this builder
     */
    public Builder ttl(Duration ttl) {
      Objects.requireNonNull(ttl, "ttl must not be null");
      if (ttl.isZero() || ttl.isNegative() || ttl.compareTo(MAX_TTL) > 0) {
        throw new IllegalArgumentException("ttl must be positive and at most " + MAX_TTL);
      }
      this.ttl = ttl;
      return this;
    }

    /**
     * @param clock the time source; non-null; default the UTC system clock. It dates the
     *              password step of every token ({@link Pending#passwordVerifiedAt()}), with
     *              which the handlers issue the token pair: use the same time source as the
     *              {@code TokenService} of the sign-in (SC016)
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock must not be null");
      return this;
    }

    /**
     * @param random the source of the tokens; non-null; default a new {@link SecureRandom}
     * @return this builder
     */
    public Builder random(SecureRandom random) {
      this.random = Objects.requireNonNull(random, "random must not be null");
      return this;
    }

    /**
     * @param auditService receives {@link SecondFactorFailedAfterPassword}; non-null; default
     *                     the registered audit service
     * @return this builder
     */
    public Builder audit(JCustosAuditService auditService) {
      Objects.requireNonNull(auditService, "auditService must not be null");
      this.audit = () -> auditService;
      return this;
    }

    /** @return the service */
    public RestSecondFactorTokens build() {
      if (store == null) {
        store = new InMemorySingleUseTokenStore<>();
      }
      if (random == null) {
        random = new SecureRandom();
      }
      return new RestSecondFactorTokens(this);
    }
  }
}
