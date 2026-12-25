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
import eu.jsentinel.jcustos.audit.ApiKeyDenied;
import eu.jsentinel.jcustos.audit.ApiKeyUsed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHashers;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Authentication facade for long-lived API keys, sitting on top of
 * an {@link ApiKeyStore} + {@link PasswordHasher}.
 * <p>
 * {@link #authenticate(String) authenticate(plainKey)} hashes the
 * candidate with the {@link PasswordHasher} (the same shape works:
 * {@code hash(char[]) → String}), looks the record up in the
 * store, applies the lifecycle invariants
 * ({@link ApiKeyRecord#isActive isActive}) and:
 * <ul>
 *   <li>on success: updates {@code lastUsedAt}, publishes
 *       {@link ApiKeyUsed}, returns the record;</li>
 *   <li>on failure: publishes {@link ApiKeyDenied} with a short
 *       reason ({@code "Unknown"}, {@code "ForeignTenant"},
 *       {@code "Revoked"}, {@code "Expired"},
 *       {@value #REASON_ACCOUNT_INACTIVE}) and returns
 *       {@link Optional#empty()}.</li>
 * </ul>
 *
 * <p><strong>Account state</strong> (SC007, since 00.87.00, CWE-613,
 * CWE-285). Without a gate the service judges a key by its record alone: a
 * key of an account that is disabled, locked or marked compromised still
 * authenticates, and since an expiry is optional it may do so for good. Wire
 * {@link #withSignInGate(SubjectSignInGate)} with the shipped
 * {@code CredentialStatusSignInGate} over the credential store (with
 * {@code withSubjectResolver(...)} when the keys are issued for subject ids
 * that are not user names, such as service accounts): a key whose account the
 * gate refuses is denied with {@value #REASON_ACCOUNT_INACTIVE} and stays in
 * the store - a refused state may be temporary ({@code MUST_CHANGE},
 * {@code RESET_PENDING}, a lock that is lifted), and the lasting revocation
 * belongs to the {@code RevokingCredentialChangeListener} with
 * {@code Builder.apiKeys(...)}. A gate that cannot decide (its store fails)
 * refuses the key at hand without an audit of the account and revokes nothing
 * ({@code authentication/sign-in-gate-failed}, RF04). {@link #checksAccountState()}
 * tells whether a gate is configured; the DX bootstrap warns about a recorded
 * service without one ({@code dx/api-keys-without-account-check}).</p>
 *
 * <p>The caller (REST adapter / app code) reads the returned
 * record's {@link ApiKeyRecord#scopes() scopes} and treats them as
 * the permission set granted by the request. The framework does
 * not narrow the subject's standing permissions further — scopes
 * are the entire authorization surface of an API-key request.
 *
 * <p>Bound to one {@link TenantId} at construction. Multi-tenant
 * deployments instantiate one service per tenant.
 *
 * <p>Failures of the audit sink and of {@link ApiKeyStore#markUsed} never turn
 * an authentication into a denial or the reverse. Until 00.87.00 both were
 * dropped without a trace; since then a failing sink is reported through a
 * {@link SafeAuditPublisher} ({@code audit/sink-failure}), a failing
 * {@code markUsed} as WARN {@value #MARK_USED_FAILED_CODE} with the first
 * {@value #HASH_PREFIX_LENGTH} characters of the key hash only - each at most
 * once per {@link SafeAuditPublisher#WARNING_INTERVAL} (ER33, CWE-778).
 */
@ExperimentalJCustosApi
public final class ApiKeyAuthenticationService implements HasLogger {

  /**
   * Key of the WARN line logged when {@link ApiKeyStore#markUsed} fails.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String MARK_USED_FAILED_CODE = "authentication/api-key-mark-used-failed";

  /**
   * Reason of the {@link ApiKeyDenied} published when the sign-in gate refuses
   * the account of the key (SC007).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_ACCOUNT_INACTIVE = "AccountInactive";

  /** Characters of the key hash the {@value #MARK_USED_FAILED_CODE} line shows. */
  static final int HASH_PREFIX_LENGTH = 8;

  private final ApiKeyStore store;
  private final TokenHasher hasher;
  private final JCustosAuditService auditService;
  private final TenantId tenant;
  private final Clock clock;
  private final SubjectSignInGate signInGate;
  private final SafeAuditPublisher audit = new SafeAuditPublisher(ApiKeyAuthenticationService.class);
  private final RateLimitedWarning markUsedWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /**
   * Convenience constructor: tenant {@link TenantId#DEFAULT},
   * system clock.
   *
   * @param store        API-key store; non-null
   * @param hasher       deterministic token hasher; non-null
   * @param auditService audit sink; non-null
   */
  public ApiKeyAuthenticationService(ApiKeyStore store,
                                     TokenHasher hasher,
                                     JCustosAuditService auditService) {
    this(store, hasher, auditService, TenantId.DEFAULT, Clock.systemUTC());
  }

  /**
   * Full constructor.
   *
   * @param store        API-key store; non-null
   * @param hasher       deterministic token hasher used to hash plain keys for
   *                     lookup; non-null
   * @param auditService audit sink; non-null
   * @param tenant       tenant scope; {@code null} becomes
   *                     {@link TenantId#DEFAULT}
   * @param clock        time source; non-null
   */
  public ApiKeyAuthenticationService(ApiKeyStore store,
                                     TokenHasher hasher,
                                     JCustosAuditService auditService,
                                     TenantId tenant,
                                     Clock clock) {
    this(store, hasher, auditService, tenant, clock, SubjectSignInGate.allowAll());
  }

  private ApiKeyAuthenticationService(ApiKeyStore store,
                                      TokenHasher hasher,
                                      JCustosAuditService auditService,
                                      TenantId tenant,
                                      Clock clock,
                                      SubjectSignInGate signInGate) {
    this.store = requireNonNull(store, "store must not be null");
    this.hasher = requireNonNull(hasher, "hasher must not be null");
    this.auditService = requireNonNull(auditService, "auditService must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.signInGate = requireNonNull(signInGate, "signInGate must not be null");
  }

  /**
   * Returns a copy of this service that asks {@code gate} whether the account
   * of a key may still sign in before the key authenticates (SC007) - see the
   * class comment, section "Account state". The copy shares the store.
   *
   * @param gate the gate; non-null. {@link SubjectSignInGate#allowAll()}
   *             restores the behaviour without a gate
   * @return a new service; this instance is unchanged
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public ApiKeyAuthenticationService withSignInGate(SubjectSignInGate gate) {
    return new ApiKeyAuthenticationService(store, hasher, auditService, tenant, clock,
        requireNonNull(gate, "gate must not be null"));
  }

  /**
   * @return {@code true} when a gate other than {@link SubjectSignInGate#allowAll()}
   *     is configured, so that a key of an inactive account is denied (SC007)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean checksAccountState() {
    return signInGate != SubjectSignInGate.allowAll();
  }

  /**
   * @param store        API-key store; non-null
   * @param hasher       <strong>deterministic</strong> password hasher; non-null
   * @param auditService audit sink; non-null
   * @deprecated since 00.75.10 — pass a {@link TokenHasher} (e.g.
   *     {@link eu.jsentinel.jcustos.credential.token.Sha256TokenHasher}).
   *     A salted KDF is rejected at construction (CWE-208 / CWE-640).
   */
  @Deprecated(forRemoval = true)
  public ApiKeyAuthenticationService(ApiKeyStore store,
                                     PasswordHasher hasher,
                                     JCustosAuditService auditService) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService);
  }

  /**
   * @param store        API-key store; non-null
   * @param hasher       <strong>deterministic</strong> password hasher; non-null
   * @param auditService audit sink; non-null
   * @param tenant       tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param clock        time source; non-null
   * @deprecated since 00.75.10 — pass a {@link TokenHasher}; a salted
   *     {@link PasswordHasher} is rejected at construction.
   */
  @Deprecated(forRemoval = true)
  public ApiKeyAuthenticationService(ApiKeyStore store,
                                     PasswordHasher hasher,
                                     JCustosAuditService auditService,
                                     TenantId tenant,
                                     Clock clock) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService, tenant, clock);
  }

  /**
   * Authenticates the supplied plain key.
   *
   * @param plainKey plain key value (from a header / cookie);
   *                 null/blank yields empty
   * @return active record on success, empty on every failure mode
   */
  public Optional<ApiKeyRecord> authenticate(String plainKey) {
    if (plainKey == null || plainKey.isBlank()) {
      return Optional.empty();
    }
    String hash = hasher.hash(plainKey.toCharArray());
    Optional<ApiKeyRecord> match = store.findByHash(hash);
    if (match.isEmpty()) {
      publishDenied(hash, "", "Unknown");
      return Optional.empty();
    }
    ApiKeyRecord record = match.get();
    if (!record.tenant().equals(tenant)) {
      publishDenied(hash, record.subjectId().value(), "ForeignTenant");
      return Optional.empty();
    }
    Instant now = clock.instant();
    if (record.isRevoked()) {
      publishDenied(hash, record.subjectId().value(), "Revoked");
      return Optional.empty();
    }
    if (record.isExpired(now)) {
      publishDenied(hash, record.subjectId().value(), "Expired");
      return Optional.empty();
    }
    // SC007: the account of the key, after the record's own checks and before the use is
    // recorded; a refusal is not a revocation - the listener step revokes for good
    SignInGateAnswer account = SignInGateAnswer.ask(signInGate, tenant, record.subjectId());
    if (account == SignInGateAnswer.REFUSED) {
      publishDenied(hash, record.subjectId().value(), REASON_ACCOUNT_INACTIVE);
      return Optional.empty();
    }
    if (account != SignInGateAnswer.ADMITTED) {
      // undecidable (RF04): this key is refused, nothing is audited or revoked
      return Optional.empty();
    }
    // Touch last-used; persist via store. Failure here must not
    // turn a successful authentication into a denial.
    try {
      store.markUsed(hash, now);
    } catch (RuntimeException storeFailure) {
      // store hiccup; carry on with the in-memory record - but say so (ER33)
      markUsedFailed(hash, storeFailure);
    }
    publishUsed(now, record);
    return Optional.of(record.withLastUsedAt(now));
  }

  private void publishUsed(Instant at, ApiKeyRecord record) {
    // sinks must not block authentication; SafeAuditPublisher reports a failure (ER33)
    audit.publish(auditService, () -> new ApiKeyUsed(
        at, record.subjectId().value(), record.name(), record.keyHash()));
  }

  private void publishDenied(String hash, String subjectId, String reason) {
    audit.publish(auditService, () -> new ApiKeyDenied(
        clock.instant(), subjectId, hash, reason));
  }

  /**
   * ER33 (CWE-778): a {@code markUsed} that fails leaves {@code lastUsedAt} stale in the store,
   * which an operator who retires unused keys relies on. Logged rate-limited, with a hash
   * prefix and the exception class only - never the subject, the key name, the full hash or the
   * exception message, which a store may fill with them (decision ER33-D1).
   */
  private void markUsedFailed(String hash, RuntimeException failure) {
    markUsedWarnings.occurred(failed -> {
      String prefix = hash.length() > HASH_PREFIX_LENGTH ? hash.substring(0, HASH_PREFIX_LENGTH) : hash;
      logger().warn("{}: the API-key store {} could not record the use of key {}... ({} failure(s)"
              + " so far); the authentication succeeded, lastUsedAt is stale: {}",
          MARK_USED_FAILED_CODE, store.getClass().getName(), LogFieldScrubber.scrub(prefix), failed,
          failure.getClass().getName());
    });
  }
}
