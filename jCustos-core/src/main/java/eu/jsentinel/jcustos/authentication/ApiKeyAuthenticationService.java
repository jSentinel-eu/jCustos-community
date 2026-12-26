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
import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHashers;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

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
 *   <li>on failure: publishes {@link ApiKeyDenied} - bundled, see below - with a short
 *       reason ({@value #REASON_UNKNOWN}, {@value #REASON_FOREIGN_TENANT},
 *       {@value #REASON_REVOKED}, {@value #REASON_EXPIRED},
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
 *
 * <p><strong>Bundled refusals (SL011, since 00.87.00, CWE-779, CWE-400).</strong> A request with
 * an unknown key needs no authentication, so before 00.87.00 every such request added one
 * {@link ApiKeyDenied} and a client could fill a bounded audit sink, an event store or an audit
 * chain at its own pace. The refusals are now throttled like {@code RateLimitExceeded} (the
 * technique of RF11): per reason at most one event per key and
 * {@link RefusalAuditThrottle#INTERVAL}, carrying in {@link ApiKeyDenied#refusalCount()} the refusals
 * it stands for. An unknown key is counted under the client address the adapter passes to
 * {@link #authenticate(String, String)}, or under one collective key with
 * {@link #authenticate(String)}; every other reason is counted under the key hash, so that the
 * refusals of a known key stay attributed to its subject. The first refusal of a key is
 * published at once, with the hash of the presented key. An event that bundles two or more
 * refusals of unknown keys carries {@link ApiKeyDenied#UNATTRIBUTED_KEY_HASH} and no subject -
 * they presented different keys -, a bundle of a known key its hash and subject. Per reason the
 * counts of at most {@value #MAX_TRACKED_REFUSAL_KEYS} keys are kept; beyond that they are
 * counted in one event with {@link ApiKeyDenied#UNATTRIBUTED_KEY_HASH}. Counts held back within the second are
 * published by the next refusal of the same key, by the first call of {@code authenticate} a
 * second or more after the previous sweep - at most
 * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events, on the thread of that call - or by
 * {@link #publishDueRefusalAudit()}. They live in memory: call {@link #flushRefusalAudit()} when
 * the product shuts down, or the last second's counts are lost. The event of the request's own
 * key carries its correlation id; those of a sweep and of the aggregate carry none. A copy made
 * with {@link #withSignInGate(SubjectSignInGate)} shares the counts. An adapter should pass the
 * client address of the registered {@code ClientAddressResolver}; in front of the subject
 * resolution a rate limit per client address bounds the hashing and the store lookups as
 * well.</p>
 */
@ExperimentalJCustosApi
public final class ApiKeyAuthenticationService implements HasLogger {

  /**
   * Keys - client addresses or key hashes - whose refusal counts are kept individually per
   * reason (SL011, CWE-779); beyond that they are counted in one event of the reason.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_TRACKED_REFUSAL_KEYS = 1024;

  /**
   * Reason of the {@link ApiKeyDenied} for a key the store does not know.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_UNKNOWN = "Unknown";

  /**
   * Reason of the {@link ApiKeyDenied} for a key of another tenant.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_FOREIGN_TENANT = "ForeignTenant";

  /**
   * Reason of the {@link ApiKeyDenied} for a revoked key.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_REVOKED = "Revoked";

  /**
   * Reason of the {@link ApiKeyDenied} for an expired key.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_EXPIRED = "Expired";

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
  /** SL011: the refusal counts, shared with the copies of {@link #withSignInGate}. */
  private final RefusalAudit refusalAudit;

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
    this(store, hasher, auditService, tenant, clock, SubjectSignInGate.allowAll(),
        new RefusalAudit());
  }

  private ApiKeyAuthenticationService(ApiKeyStore store,
                                      TokenHasher hasher,
                                      JCustosAuditService auditService,
                                      TenantId tenant,
                                      Clock clock,
                                      SubjectSignInGate signInGate,
                                      RefusalAudit refusalAudit) {
    this.store = requireNonNull(store, "store must not be null");
    this.hasher = requireNonNull(hasher, "hasher must not be null");
    this.auditService = requireNonNull(auditService, "auditService must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.signInGate = requireNonNull(signInGate, "signInGate must not be null");
    this.refusalAudit = refusalAudit;
  }

  /**
   * Returns a copy of this service that asks {@code gate} whether the account
   * of a key may still sign in before the key authenticates (SC007) - see the
   * class comment, section "Account state". The copy shares the store and the refusal counts
   * (SL011).
   *
   * @param gate the gate; non-null. {@link SubjectSignInGate#allowAll()}
   *             restores the behaviour without a gate
   * @return a new service; this instance is unchanged
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public ApiKeyAuthenticationService withSignInGate(SubjectSignInGate gate) {
    return new ApiKeyAuthenticationService(store, hasher, auditService, tenant, clock,
        requireNonNull(gate, "gate must not be null"), refusalAudit);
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
   * Authenticates the supplied plain key. A refusal of an unknown key is counted under one
   * collective key; an adapter that knows the client address passes it to
   * {@link #authenticate(String, String)} instead (SL011).
   *
   * @param plainKey plain key value (from a header / cookie);
   *                 null/blank yields empty
   * @return active record on success, empty on every failure mode
   */
  public Optional<ApiKeyRecord> authenticate(String plainKey) {
    return authenticate(plainKey, null);
  }

  /**
   * Authenticates the supplied plain key; the refusal of an unknown key is counted under
   * {@code clientAddress} (SL011, CWE-779): at most one {@link ApiKeyDenied} per address, reason
   * and {@link RefusalAuditThrottle#INTERVAL}. The address only bundles the audit; it is not
   * recorded in the event and does not change the outcome.
   *
   * @param plainKey      plain key value (from a header / cookie); null/blank yields empty
   * @param clientAddress the client address of the request, as the registered
   *                      {@code ClientAddressResolver} resolves it; {@code null} or blank counts
   *                      under the collective key of {@link #authenticate(String)}
   * @return active record on success, empty on every failure mode
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<ApiKeyRecord> authenticate(String plainKey, String clientAddress) {
    if (plainKey == null || plainKey.isBlank()) {
      return Optional.empty();
    }
    String hash = hasher.hash(plainKey.toCharArray());
    Optional<ApiKeyRecord> match = store.findByHash(hash);
    if (match.isEmpty()) {
      String client = clientAddress == null || clientAddress.isBlank() ? "" : clientAddress;
      publishDenied(hash, "", REASON_UNKNOWN, client);
      return Optional.empty();
    }
    ApiKeyRecord record = match.get();
    if (!record.tenant().equals(tenant)) {
      publishDenied(hash, record.subjectId().value(), REASON_FOREIGN_TENANT, hash);
      return Optional.empty();
    }
    Instant now = clock.instant();
    if (record.isRevoked()) {
      publishDenied(hash, record.subjectId().value(), REASON_REVOKED, hash);
      return Optional.empty();
    }
    if (record.isExpired(now)) {
      publishDenied(hash, record.subjectId().value(), REASON_EXPIRED, hash);
      return Optional.empty();
    }
    // SC007: the account of the key, after the record's own checks and before the use is
    // recorded; a refusal is not a revocation - the listener step revokes for good
    SignInGateAnswer account = SignInGateAnswer.ask(signInGate, tenant, record.subjectId());
    if (account == SignInGateAnswer.REFUSED) {
      publishDenied(hash, record.subjectId().value(), REASON_ACCOUNT_INACTIVE, hash);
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

  /**
   * Publishes the held-back refusals whose second is over, one {@link ApiKeyDenied} per reason
   * and key (SL011). Calls of {@code authenticate} do this themselves at most once a second and
   * for at most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events; a service that may see
   * no further call - a quiet system after a burst - needs this scheduled, for instance once a
   * minute. It publishes every due count before it returns: call it on a thread of its own.
   *
   * @return the number of events published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int publishDueRefusalAudit() {
    return flushRefusals(clock.instant(), false, Integer.MAX_VALUE);
  }

  /**
   * Publishes every counted refusal, whether its second is over or not (SL011). The counts live
   * in memory only: call it when the product shuts down, after the last request, or the refusals
   * counted since the last event of their key are lost with the process.
   *
   * @return the number of events published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int flushRefusalAudit() {
    return flushRefusals(clock.instant(), true, Integer.MAX_VALUE);
  }

  /**
   * SL011 (CWE-779, CWE-400): counts one refusal and publishes what the throttle of
   * {@code reason} releases - after the throttle's lock is released. The event of the request's
   * own key keeps its correlation id; it carries the hash of the presented key unless it bundles
   * refusals of unknown keys, see {@code ownDenial}. An event for the refusals of other requests
   * carries no correlation id.
   *
   * @param bundleKey the key the refusal is counted under: the client address (or the empty
   *                  collective key) for an unknown key, the key hash otherwise
   */
  private void publishDenied(String hash, String subjectId, String reason, String bundleKey) {
    Instant now = clock.instant();
    RefusalKey key = new RefusalKey(bundleKey, subjectId, reason.equals(REASON_UNKNOWN) ? "" : hash);
    for (RefusalAuditThrottle.Publication<RefusalKey> publication
        : refusalAudit.throttle(reason).refused(key, now)) {
      switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<RefusalKey> ofKey ->
            audit.publish(auditService, () -> ownDenial(now, hash, reason, ofKey));
        case RefusalAuditThrottle.Publication.Aggregate<RefusalKey> aggregate ->
            publishUncorrelated(denial(now, reason, null, aggregate.refusals()));
      }
    }
    sweepIfDue(now);
  }

  /**
   * Publishes the held-back refusals whose second is over, at most once per
   * {@link RefusalAuditThrottle#INTERVAL} - or at once when {@code now} lies before the previous
   * sweep - and at most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events. One call
   * sweeps; concurrent ones skip.
   */
  private void sweepIfDue(Instant now) {
    Instant last = refusalAudit.lastSweep.get();
    boolean due = last == null
        || Duration.between(last, now).compareTo(RefusalAuditThrottle.INTERVAL) >= 0
        || now.isBefore(last);
    if (!due || !refusalAudit.lastSweep.compareAndSet(last, now)) {
      return;
    }
    flushRefusals(now, false, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP);
  }

  /**
   * Publishes what the refusal throttles release - only what is due unless {@code all}; stops
   * once {@code maxEvents} events are published unless {@code all}. Every event stands for
   * refusals of other requests and carries no correlation id.
   */
  private int flushRefusals(Instant now, boolean all, int maxEvents) {
    int published = 0;
    for (Map.Entry<String, RefusalAuditThrottle<RefusalKey>> entry
        : refusalAudit.throttles.entrySet()) {
      if (!all && published >= maxEvents) {
        break;
      }
      List<RefusalAuditThrottle.Publication<RefusalKey>> publications = all
          ? entry.getValue().flushAll(now)
          : entry.getValue().flushDue(now, maxEvents - published);
      List<ApiKeyDenied> events = new ArrayList<>(publications.size());
      for (RefusalAuditThrottle.Publication<RefusalKey> publication : publications) {
        RefusalKey key =
            publication instanceof RefusalAuditThrottle.Publication.OfKey<RefusalKey> ofKey
                ? ofKey.key() : null;
        events.add(denial(now, entry.getKey(), key, publication.refusals()));
      }
      events.forEach(this::publishUncorrelated);
      published += publications.size();
    }
    return published;
  }

  /**
   * The event of the request's own key (SL011). A known key carries its hash, also for a bundle:
   * every refusal it stands for presented that key. A bundle of unknown keys counted under one
   * client address carries {@link ApiKeyDenied#UNATTRIBUTED_KEY_HASH} instead - the hash of this
   * request's key would attribute to it the refusals of keys it did not present; a single refusal
   * of an unknown key keeps the hash of the presented key.
   */
  private static ApiKeyDenied ownDenial(Instant now, String hash, String reason,
                                        RefusalAuditThrottle.Publication.OfKey<RefusalKey> ofKey) {
    RefusalKey key = ofKey.key();
    if (key.keyHash().isEmpty() && ofKey.refusals() > 1) {
      return denial(now, reason, null, ofKey.refusals());
    }
    return new ApiKeyDenied(now, key.subjectId(), hash, reason, ofKey.refusals());
  }

  private static ApiKeyDenied denial(Instant now, String reason, RefusalKey key, int refusals) {
    if (key == null || key.keyHash().isEmpty()) {
      // the aggregate, or a bundle of unknown keys: no single key and no subject
      return new ApiKeyDenied(now, "", ApiKeyDenied.UNATTRIBUTED_KEY_HASH, reason, refusals);
    }
    return new ApiKeyDenied(now, key.subjectId(), key.keyHash(), reason, refusals);
  }

  private void publishUncorrelated(ApiKeyDenied event) {
    AuditCorrelation.withoutCorrelation(() -> audit.publish(auditService, event));
  }

  /**
   * What a refusal is counted under (SL011): the client address or the key hash, with the
   * subject and the key hash an event of the key carries; the hash is empty for unknown keys.
   */
  private record RefusalKey(String bundleKey, String subjectId, String keyHash) {
  }

  /** The refusal throttles per reason and the instant of the last sweep (SL011). */
  private static final class RefusalAudit {
    private final Map<String, RefusalAuditThrottle<RefusalKey>> throttles;
    private final AtomicReference<Instant> lastSweep = new AtomicReference<>();

    private RefusalAudit() {
      Map<String, RefusalAuditThrottle<RefusalKey>> byReason = new LinkedHashMap<>();
      for (String reason : List.of(REASON_UNKNOWN, REASON_FOREIGN_TENANT, REASON_REVOKED,
          REASON_EXPIRED, REASON_ACCOUNT_INACTIVE)) {
        byReason.put(reason,
            new RefusalAuditThrottle<>(RefusalAuditThrottle.INTERVAL, MAX_TRACKED_REFUSAL_KEYS));
      }
      this.throttles = Collections.unmodifiableMap(byReason);
    }

    private RefusalAuditThrottle<RefusalKey> throttle(String reason) {
      return throttles.get(reason);
    }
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
