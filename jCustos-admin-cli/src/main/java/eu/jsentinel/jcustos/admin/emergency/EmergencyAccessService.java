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
package eu.jsentinel.jcustos.admin.emergency;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptCounter;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptDecision;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptLimit;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukRecord;
import eu.jsentinel.jcustos.credential.webauthn.emergency.PukCheck;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * The emergency access for the last administrator (Architecture-WebAuthn 8 of 00.86.00,
 * decision WebAuthn-7 a, S12): with access to the host and the PUK, an operator obtains a
 * single-use enrolment link for exactly one named administrator. Nobody is signed in.
 *
 * <p>The service lives in {@code jCustos-admin-cli} on purpose: no web adapter depends on this
 * module, so the emergency access is reachable only through the host command
 * ({@code JCustosAdminCli}) and never over the network.</p>
 *
 * <p><strong>{@link #issueEmergencyLink}</strong> runs these steps in order:</p>
 * <ol>
 *   <li>The PUK is read ({@link EmergencyPukFormat#canonical}); a misread one is refused as
 *       {@link EmergencyAccessError.Malformed} before anything is counted.</li>
 *   <li>The attempt is counted for the tenant and host ({@link EmergencyAccessStore#admitAttempt},
 *       {@link EmergencyAttemptLimit#DEFAULT}: three per hour, 24 hours lockout after five wrong
 *       PUKs in a row); a refused attempt is {@link EmergencyAccessError.Throttled}.</li>
 *   <li>The PUK is checked against the stored hash with one KDF run - a dummy run when none is
 *       stored - like a password (constant cost); a wrong PUK extends the run of failures.</li>
 *   <li>The named account must exist, hold the administration permission
 *       ({@link #DEFAULT_ADMIN_PERMISSION}) and a role whose effective rule is a hardware
 *       requirement; otherwise {@link EmergencyAccessError.NotEligible}, and the PUK stays
 *       valid.</li>
 *   <li>The PUK is replaced by a fresh one through compare-and-set; of two concurrent commands
 *       with the same PUK exactly one goes on, the other is refused before it issues
 *       anything. When the store fails so that it is unknown whether the replacement was
 *       written, {@link EmergencyAccessError.PukUncertain} carries the candidate PUK, so that
 *       the operator keeps it beside the old one instead of losing a PUK that may be in
 *       effect. The same holds when the store fails but the replacement reads back: it is not
 *       known to survive a crash, so no link is issued on it.</li>
 *   <li>An enrolment link of purpose {@link EnrolmentLinkPurpose#EMERGENCY} is issued, valid for
 *       {@link #MAX_LINK_TTL} (30 minutes), replacing the account's open link. Should the link
 *       store fail now, {@link EmergencyAccessError.LinkFailed} carries the new PUK, so that it
 *       is still shown.</li>
 *   <li>{@link EmergencyAccessIssued} is audited and the {@link EmergencyAlarm} raised.</li>
 * </ol>
 * <p>Every refusal is audited as {@link EmergencyAccessRejected} and raises the alarm - the
 * misread PUK of step 1, every later refusal, and every {@link EmergencyAccessError.Unavailable},
 * {@link EmergencyAccessError.PukUncertain} and {@link EmergencyAccessError.LinkFailed} (reasons
 * {@code UNAVAILABLE}, {@code PUK_UNCERTAIN}, {@code LINK_FAILED}). Audit and log carry the
 * selector of the link, never the PUK or the link token; the account name is logged only
 * through {@link LogFieldScrubber}.</p>
 *
 * <p><strong>Attribution of refusals</strong> (SC066, since 00.87.00). The command runs outside
 * any session or request, so the host takes the place of the correlation id: every refusal
 * names the host ({@code host}) and the account name the operator gave
 * ({@code requestedAccount}, scrubbed and bounded) - also the refusals before the PUK check and
 * for an account that does not exist. {@code subjectId} stays {@code null} until the account is
 * resolved, so a name nobody has never appears as an account. A name that reads as a PUK is
 * recorded as {@value #PUK_SHAPED_ACCOUNT}. Until 00.87.00 the records named neither, and PUK
 * guesses could not be tied to a node or to the account they aimed at.</p>
 *
 * <p><strong>Tenant of the audit</strong> (SC011, since 00.87.00). Every record carries the
 * tenant it was made in and goes to the audit service of that tenant: the one
 * {@link #withTenantAudit} resolves for it, or the one service of {@link #withAudit}. An
 * application that binds its audit path per tenant therefore uses {@link #withTenantAudit}, so
 * that the emergency access of one tenant never lands in the audit trail of another.</p>
 *
 * <p>Redeeming the link - which retires the open recovery codes, revokes every key, session,
 * token and step-up assurance of the account and demands new keys before the role takes
 * effect - is the task of the application's {@code EnrolmentLinkRedemption} with
 * {@code withEmergencyRevocation}, {@code withChangeListener}, {@code withStepUp} and
 * {@code withRecoveryCodes} or {@code withoutRecoveryCodes} (SC040, since 00.87.00).</p>
 *
 * <p>Immutable and thread-safe as far as the stores are; the {@code with…} methods return a
 * configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class EmergencyAccessService implements HasLogger {

  /** The lifetime of an emergency link, and the longest one {@link #withLinkTtl} accepts. */
  public static final Duration MAX_LINK_TTL = EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL;

  /** The administration permission an eligible account holds by default. */
  public static final PermissionName DEFAULT_ADMIN_PERMISSION =
      new PermissionName(SecurityKeyAdministration.PERMISSION);

  /** Longest account name accepted. */
  public static final int MAX_ACCOUNT_NAME_LENGTH = 256;

  /**
   * What a refusal records as the requested account when the account name the operator gave
   * reads as a PUK (SC066): a PUK typed into {@code --account} by mistake must not reach the
   * alarm, the SIEM or a webhook.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String PUK_SHAPED_ACCOUNT = "<puk-shaped>";

  /**
   * Log code of a record whose audit service could not be resolved for its tenant (SC011).
   *
   * @since 00.87.00
   */
  public static final String AUDIT_UNRESOLVED = "emergency/audit-unresolved";

  private final EmergencyAccessStore store;
  private final EnrolmentLinkStore links;
  private final EmergencyPukHasher hasher;
  private final EmergencyAccountLookup accounts;
  private final SecurityKeyPolicyEvaluator policy;
  private final String rpId;
  private final Clock clock;
  /** The audit service of a tenant, resolved per record (SC011). */
  private final Function<TenantId, JCustosAuditService> audit;
  private final EmergencyAlarm alarm;
  private final EmergencyAttemptLimit limit;
  private final Duration linkTtl;
  private final PermissionName adminPermission;
  private final SecureRandom random;

  /**
   * A service with the UTC system clock, the registered audit service, no alarm beyond the
   * audit trail, {@link EmergencyAttemptLimit#DEFAULT}, links of {@link #MAX_LINK_TTL} and
   * {@link #DEFAULT_ADMIN_PERMISSION}.
   *
   * @param store    the PUK and the attempt counters; non-null
   * @param links    the enrolment links the application redeems; non-null
   * @param hasher   the KDF of the PUK; non-null
   * @param accounts the application's accounts; non-null
   * @param policy   the security-key policy of the application; non-null
   * @param rpId     the RP ID of the instance; non-blank
   */
  public EmergencyAccessService(EmergencyAccessStore store, EnrolmentLinkStore links,
                                EmergencyPukHasher hasher, EmergencyAccountLookup accounts,
                                SecurityKeyPolicyEvaluator policy, String rpId) {
    this(store, links, hasher, accounts, policy, rpId, Clock.systemUTC(),
        tenant -> JCustosServiceResolver.securityAuditService(), EmergencyAlarm.none(),
        EmergencyAttemptLimit.DEFAULT, MAX_LINK_TTL, DEFAULT_ADMIN_PERMISSION,
        new SecureRandom());
  }

  private EmergencyAccessService(EmergencyAccessStore store, EnrolmentLinkStore links,
                                 EmergencyPukHasher hasher, EmergencyAccountLookup accounts,
                                 SecurityKeyPolicyEvaluator policy, String rpId, Clock clock,
                                 Function<TenantId, JCustosAuditService> audit,
                                 EmergencyAlarm alarm,
                                 EmergencyAttemptLimit limit, Duration linkTtl,
                                 PermissionName adminPermission, SecureRandom random) {
    this.store = Objects.requireNonNull(store, "store must not be null");
    this.links = Objects.requireNonNull(links, "links must not be null");
    this.hasher = Objects.requireNonNull(hasher, "hasher must not be null");
    this.accounts = Objects.requireNonNull(accounts, "accounts must not be null");
    this.policy = Objects.requireNonNull(policy, "policy must not be null");
    Objects.requireNonNull(rpId, "rpId must not be null");
    if (rpId.isBlank()) {
      throw new IllegalArgumentException("rpId must not be blank");
    }
    this.rpId = rpId;
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.audit = Objects.requireNonNull(audit, "audit must not be null");
    this.alarm = Objects.requireNonNull(alarm, "alarm must not be null");
    this.limit = Objects.requireNonNull(limit, "limit must not be null");
    Objects.requireNonNull(linkTtl, "linkTtl must not be null");
    if (linkTtl.isNegative() || linkTtl.isZero() || linkTtl.compareTo(MAX_LINK_TTL) > 0) {
      throw new IllegalArgumentException("the lifetime of an emergency link is positive and at "
          + "most " + MAX_LINK_TTL + ", was " + linkTtl);
    }
    this.linkTtl = linkTtl;
    this.adminPermission = Objects.requireNonNull(adminPermission,
        "adminPermission must not be null");
    this.random = Objects.requireNonNull(random, "random must not be null");
  }

  /**
   * @param newClock the time source; non-null
   * @return the configured copy
   */
  public EmergencyAccessService withClock(Clock newClock) {
    return new EmergencyAccessService(store, links, hasher, accounts, policy, rpId, newClock,
        audit, alarm, limit, linkTtl, adminPermission, random);
  }

  /**
   * One audit service for every tenant. Enough for an application with a single tenant; an
   * application that binds its audit path per tenant uses {@link #withTenantAudit} instead
   * (SC011).
   *
   * @param auditService receives the audit records of every tenant; non-null
   * @return the configured copy
   */
  public EmergencyAccessService withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService must not be null");
    return new EmergencyAccessService(store, links, hasher, accounts, policy, rpId, clock,
        tenant -> auditService, alarm, limit, linkTtl, adminPermission, random);
  }

  /**
   * The audit service per tenant (SC011): every record goes to the service {@code perTenant}
   * returns for the tenant the command acts in - for a multi-tenant application the tenant's own
   * {@code StoreBackedJCustosAuditService}, audit-to-bus bridge or audit chain. The function is
   * asked once per record. When it throws or answers {@code null}, the record is not audited,
   * that is logged at {@code WARN} ({@code emergency/audit-unresolved}, with the record type
   * only), and the alarm is raised all the same; the outcome of the command does not change.
   *
   * @param perTenant the audit service of a tenant; non-null
   * @return the configured copy
   * @since 00.87.00
   */
  public EmergencyAccessService withTenantAudit(
      Function<TenantId, JCustosAuditService> perTenant) {
    Objects.requireNonNull(perTenant, "perTenant must not be null");
    return new EmergencyAccessService(store, links, hasher, accounts, policy, rpId, clock,
        perTenant, alarm, limit, linkTtl, adminPermission, random);
  }

  /**
   * @param newAlarm raised for every issue and every refusal; non-null
   * @return the configured copy
   */
  public EmergencyAccessService withAlarm(EmergencyAlarm newAlarm) {
    return new EmergencyAccessService(store, links, hasher, accounts, policy, rpId, clock,
        audit, newAlarm, limit, linkTtl, adminPermission, random);
  }

  /**
   * @param newLimit the attempt limit per host; non-null
   * @return the configured copy
   */
  public EmergencyAccessService withAttemptLimit(EmergencyAttemptLimit newLimit) {
    return new EmergencyAccessService(store, links, hasher, accounts, policy, rpId, clock,
        audit, alarm, newLimit, linkTtl, adminPermission, random);
  }

  /**
   * @param ttl the lifetime of an emergency link; positive and at most {@link #MAX_LINK_TTL}
   * @return the configured copy
   * @throws IllegalArgumentException for a longer lifetime
   */
  public EmergencyAccessService withLinkTtl(Duration ttl) {
    return new EmergencyAccessService(store, links, hasher, accounts, policy, rpId, clock,
        audit, alarm, limit, ttl, adminPermission, random);
  }

  /**
   * @param permission the administration permission an eligible account must hold; non-null
   * @return the configured copy
   */
  public EmergencyAccessService withAdminPermission(PermissionName permission) {
    return new EmergencyAccessService(store, links, hasher, accounts, policy, rpId, clock,
        audit, alarm, limit, linkTtl, permission, random);
  }

  /** @return the lifetime of the links this service issues */
  public Duration linkTtl() {
    return linkTtl;
  }

  // ---------------------------------------------------------------------------------------
  // set-up

  /**
   * Generates the first PUK of a tenant. It is handed out exactly once; the store keeps only
   * its hash. A store that throws while installing it is read back: when the record is
   * stored all the same, the PUK is handed out rather than lost (RF13 of 00.86.00).
   *
   * @param tenant the tenant; non-null
   * @return the PUK, or {@link EmergencyAccessError.PukAlreadySet} when the tenant has one, or
   *     {@link EmergencyAccessError.Unavailable}
   */
  public Result<IssuedPuk, EmergencyAccessError> setUpPuk(TenantId tenant) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    try {
      if (store.findPuk(tenant).isPresent()) {
        return Result.failure(new EmergencyAccessError.PukAlreadySet());
      }
    } catch (RuntimeException storeFailure) {
      return unavailable("the emergency access store cannot be read", storeFailure);
    }
    Instant now = clock.instant();
    Result<FreshPuk, EmergencyAccessError> fresh = freshPuk(tenant, 1, now);
    if (fresh instanceof Result.Failure<FreshPuk, EmergencyAccessError> failed) {
      return Result.failure(failed.error());
    }
    FreshPuk puk = fresh.getOrThrow();
    EmergencyPukRecord first = EmergencyPukRecord.first(tenant, puk.hash(), now);
    boolean installed;
    try {
      installed = store.installPuk(first);
    } catch (RuntimeException storeFailure) {
      return installFailed(first, puk, storeFailure);
    }
    if (!installed) {
      puk.issued().destroy();
      return Result.failure(new EmergencyAccessError.PukAlreadySet());
    }
    logger().warn("emergency/puk-set-up: PUK generation 1 of tenant '{}' was set up",
        LogFieldScrubber.scrub(tenant.value()));
    return Result.success(puk.issued());
  }

  /**
   * The store threw while installing the first PUK. It may have written the record all the
   * same - a file store whose directory could not be forced after the move (RF13) - and a
   * stored PUK that nobody saw would answer every later set-up with
   * {@link EmergencyAccessError.PukAlreadySet}, because nothing removes a PUK. The record is
   * therefore read back: when it is the one just installed, the PUK is handed out. Should a
   * crash undo the write after all, the tenant has no PUK again, which the emergency command
   * reports as {@link EmergencyAccessError.NoPuk} and the set-up repairs; no used PUK can come
   * back, because there was none.
   */
  private Result<IssuedPuk, EmergencyAccessError> installFailed(EmergencyPukRecord first,
                                                                FreshPuk puk,
                                                                RuntimeException storeFailure) {
    String detail = "the PUK could not be stored (" + storeFailure.getClass().getName() + ")";
    Optional<EmergencyPukRecord> current;
    try {
      current = store.findPuk(first.tenant());
    } catch (RuntimeException readFailure) {
      puk.issued().destroy();
      return Result.failure(unavailableError(detail + "; the store could not be read back ("
          + readFailure.getClass().getName() + ")"));
    }
    if (current != null && current.filter(first::equals).isPresent()) {
      logger().warn("emergency/puk-set-up-unconfirmed: PUK generation 1 of tenant '{}' reads "
              + "back although the store failed after writing it ({}); it is handed out",
          LogFieldScrubber.scrub(first.tenant().value()), storeFailure.getClass().getName());
      return Result.success(puk.issued());
    }
    puk.issued().destroy();
    return Result.failure(unavailableError(detail));
  }

  // ---------------------------------------------------------------------------------------
  // emergency link

  /**
   * Issues an emergency enrolment link; see the type description for the order of the steps.
   *
   * @param tenant      the tenant; non-null
   * @param host        the host the command runs on; see
   *                    {@link EmergencyAttemptCounter#requireHost}
   * @param accountName the administrator the link is for; non-blank, at most
   *                    {@value #MAX_ACCOUNT_NAME_LENGTH} characters, no control characters
   * @param presented   the PUK as typed; not destroyed here; non-null
   * @return the link and the next PUK, or why none was issued
   * @throws IllegalArgumentException for an invalid host or account name
   */
  public Result<EmergencyGrant, EmergencyAccessError> issueEmergencyLink(
      TenantId tenant, String host, String accountName, SecretValue presented) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    EmergencyAttemptCounter.requireHost(host);
    requireAccountName(accountName);
    Objects.requireNonNull(presented, "presented must not be null");
    // SC066: every refusal names the host and the account the operator asked for
    Attempt attempt = new Attempt(tenant, host, accountName);
    Result<SecretValue, EmergencyPukFormat.Malformation> read =
        EmergencyPukFormat.canonical(presented);
    if (read instanceof Result.Failure<SecretValue, EmergencyPukFormat.Malformation> unreadable) {
      reject(attempt, null, EmergencyAccessRejected.Reason.MALFORMED);
      return Result.failure(new EmergencyAccessError.Malformed(unreadable.error()));
    }
    SecretValue puk = read.getOrThrow();
    try {
      return issueWith(attempt, puk);
    } finally {
      puk.destroy();
    }
  }

  private Result<EmergencyGrant, EmergencyAccessError> issueWith(Attempt attempt,
                                                                 SecretValue puk) {
    TenantId tenant = attempt.tenant();
    String host = attempt.host();
    Instant now = clock.instant();
    EmergencyAttemptDecision decision;
    try {
      decision = store.admitAttempt(tenant, host, now, limit);
    } catch (RuntimeException storeFailure) {
      return refuseUnavailable(attempt, null, "the attempt could not be counted",
          storeFailure);
    }
    switch (decision) {
      case EmergencyAttemptDecision.RateLimited limited -> {
        reject(attempt, null, EmergencyAccessRejected.Reason.THROTTLED);
        return Result.failure(new EmergencyAccessError.Throttled(limited.retryAt(), false));
      }
      case EmergencyAttemptDecision.LockedOut locked -> {
        reject(attempt, null, EmergencyAccessRejected.Reason.THROTTLED);
        return Result.failure(new EmergencyAccessError.Throttled(locked.retryAt(), true));
      }
      case EmergencyAttemptDecision.Admitted ignored -> {
        // counted: go on
      }
    }

    // the PUK, checked like a password: one KDF run whether or not one is stored
    Optional<EmergencyPukRecord> stored;
    PukCheck check;
    try {
      stored = store.findPuk(tenant);
      check = hasher.check(puk, stored.map(EmergencyPukRecord::pukHash));
    } catch (CredentialVerificationUnavailableException shed) {
      return refuseUnavailable(attempt, null, "the KDF limiter shed the PUK check", shed);
    } catch (RuntimeException storeFailure) {
      return refuseUnavailable(attempt, null, "the PUK could not be checked",
          storeFailure);
    }
    switch (check) {
      case PukCheck.Mismatch ignored -> {
        recordOutcome(tenant, host, AttemptOutcome.FAILURE);
        reject(attempt, null, EmergencyAccessRejected.Reason.PUK_INVALID);
        return Result.failure(stored.isEmpty() ? new EmergencyAccessError.NoPuk()
            : new EmergencyAccessError.PukRejected());
      }
      case PukCheck.Unverifiable unverifiable -> {
        // SC003: the stored hash cannot be verified - no PUK could match it, so this is no
        // failed attempt of the presented PUK. The attempt admitted above stays in the window.
        logger().warn("emergency/puk-unverifiable: the stored PUK hash of tenant '{}' cannot be "
                + "verified by the current password pipeline: type={} pepperKeyId={}",
            LogFieldScrubber.scrub(tenant.value()), unverifiable.reason(),
            unverifiable.pepperKeyId().map(LogFieldScrubber::scrub).orElse("-"));
        reject(attempt, null, EmergencyAccessRejected.Reason.PUK_UNVERIFIABLE);
        return Result.failure(new EmergencyAccessError.PukUnverifiable(unverifiable.reason(),
            unverifiable.pepperKeyId()));
      }
      case PukCheck.Match ignored -> {
        // the PUK is right: go on
      }
    }
    recordOutcome(tenant, host, AttemptOutcome.SUCCESS);
    EmergencyPukRecord used = stored.orElseThrow();

    // the account: an administrator with a hardware requirement
    Result<SubjectId, EmergencyAccessError> eligible = eligibleSubject(attempt);
    if (eligible instanceof Result.Failure<SubjectId, EmergencyAccessError> refused) {
      return Result.failure(refused.error());
    }
    SubjectId subject = eligible.getOrThrow();

    // the PUK is used up: replace it by compare-and-set before anything is issued, so that of
    // two concurrent commands with the same PUK exactly one goes on
    Result<FreshPuk, EmergencyAccessError> fresh =
        freshPuk(tenant, used.generation() + 1, now);
    if (fresh instanceof Result.Failure<FreshPuk, EmergencyAccessError> failed) {
      reject(attempt, subject.value(), EmergencyAccessRejected.Reason.UNAVAILABLE);
      return Result.failure(failed.error());
    }
    FreshPuk next = fresh.getOrThrow();
    EmergencyPukRecord replacement = used.next(next.hash(), now);
    Result<Boolean, RotationFailure> rotated = rotate(used, replacement);
    if (rotated instanceof Result.Failure<Boolean, RotationFailure> notRotated) {
      RotationFailure failure = notRotated.error();
      if (failure.uncertain()) {
        // the replacement may be in effect: a PUK withheld now could be lost for good
        reject(attempt, subject.value(), EmergencyAccessRejected.Reason.PUK_UNCERTAIN);
        logger().warn("emergency/puk-uncertain: whether PUK generation {} replaced generation "
            + "{} is unknown: {}", next.issued().generation(), used.generation(),
            failure.detail());
        return Result.failure(new EmergencyAccessError.PukUncertain(next.issued(),
            failure.detail()));
      }
      next.issued().destroy();
      reject(attempt, subject.value(), EmergencyAccessRejected.Reason.UNAVAILABLE);
      return Result.failure(unavailableError(failure.detail()));
    }
    if (!rotated.getOrThrow()) {
      // a concurrent command used the same PUK first
      next.issued().destroy();
      reject(attempt, subject.value(), EmergencyAccessRejected.Reason.PUK_INVALID);
      return Result.failure(new EmergencyAccessError.PukRejected());
    }

    // the link; from here on the new PUK must reach the operator whatever happens
    Result<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>, IssueRefusal> issued;
    try {
      issued = links.issue(tenant, subject, rpId, EnrolmentLinkPurpose.EMERGENCY,
          Optional.empty(), linkTtl);
    } catch (RuntimeException storeFailure) {
      return linkFailed(attempt, subject, next, "the enrolment link could not be issued ("
          + storeFailure.getClass().getName() + ")");
    }
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>,
        IssueRefusal> refused) {
      return linkFailed(attempt, subject, next, "the enrolment-link store refused the link ("
          + refused.error().getClass().getSimpleName() + ")");
    }
    SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> link = issued.getOrThrow();

    EnrolmentLinkRecord record = link.record();
    EmergencyAccessIssued event = new EmergencyAccessIssued(clock.instant(), subject.value(),
        record.lookupKey(), record.expiresAt(), host, tenant.value());
    publish(tenant, event);
    logger().warn("emergency/access-issued: emergency link {} for subject '{}' on host '{}', "
            + "valid until {}; PUK generation {} replaced by {}", record.lookupKey(),
        LogFieldScrubber.scrub(subject.value()), LogFieldScrubber.scrub(host),
        record.expiresAt(), used.generation(), next.issued().generation());
    return Result.success(new EmergencyGrant(tenant, subject, link.token(), record.lookupKey(),
        record.expiresAt(), next.issued()));
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** A generated PUK and its hash. */
  private record FreshPuk(IssuedPuk issued, String hash) {
  }

  private Result<FreshPuk, EmergencyAccessError> freshPuk(TenantId tenant, int generation,
                                                          Instant now) {
    SecretValue display = EmergencyPukFormat.generate(random);
    SecretValue canonical = EmergencyPukFormat.canonical(display).getOrThrow();
    try {
      return Result.success(new FreshPuk(new IssuedPuk(tenant, display, generation, now),
          hasher.hash(canonical)));
    } catch (RuntimeException kdfFailure) {
      display.destroy();
      return unavailable("the new PUK could not be hashed", kdfFailure);
    } finally {
      canonical.destroy();
    }
  }

  private Result<SubjectId, EmergencyAccessError> eligibleSubject(Attempt attempt) {
    TenantId tenant = attempt.tenant();
    String accountName = attempt.accountName();
    Result<Optional<EmergencyAccount>, String> found;
    try {
      found = accounts.find(tenant, accountName);
    } catch (RuntimeException lookupFailure) {
      return refuseUnavailable(attempt, null, "the account could not be looked up",
          lookupFailure);
    }
    if (found == null) {
      reject(attempt, null, EmergencyAccessRejected.Reason.UNAVAILABLE);
      return Result.failure(unavailableError("the account lookup answered null"));
    }
    if (found instanceof Result.Failure<Optional<EmergencyAccount>, String> undecided) {
      reject(attempt, null, EmergencyAccessRejected.Reason.UNAVAILABLE);
      return Result.failure(unavailableError("the account lookup failed: " + undecided.error()));
    }
    Optional<EmergencyAccount> account = found.getOrThrow();
    if (account == null) {
      reject(attempt, null, EmergencyAccessRejected.Reason.UNAVAILABLE);
      return Result.failure(unavailableError("the account lookup answered null"));
    }
    if (account.isEmpty()) {
      // the recorded form, never the raw name: a PUK typed into --account must not reach the log
      logger().warn("emergency/not-eligible: no account '{}'",
          LogFieldScrubber.scrubAndBound(attempt.recordedAccount()));
      reject(attempt, null, EmergencyAccessRejected.Reason.NOT_ELIGIBLE);
      return Result.failure(new EmergencyAccessError.NotEligible());
    }
    EmergencyAccount admin = account.get();
    boolean hardwareRequirement;
    try {
      Result<EffectiveSecurityKeyRule, PolicyConflict> rule = policy.effectiveRule(admin.roles());
      // a conflicting policy fails closed: no emergency link
      hardwareRequirement = rule.isSuccess() && rule.getOrThrow().isHardwareRequirement();
    } catch (RuntimeException policyFailure) {
      return refuseUnavailable(attempt, admin.subject().value(),
          "the security-key policy could not be evaluated", policyFailure);
    }
    boolean administrator = admin.permissions().contains(adminPermission);
    if (!administrator || !hardwareRequirement) {
      logger().warn("emergency/not-eligible: subject '{}' (administration permission: {}, "
              + "hardware requirement: {})", LogFieldScrubber.scrub(admin.subject().value()),
          administrator, hardwareRequirement);
      reject(attempt, admin.subject().value(), EmergencyAccessRejected.Reason.NOT_ELIGIBLE);
      return Result.failure(new EmergencyAccessError.NotEligible());
    }
    return Result.success(admin.subject());
  }

  private void recordOutcome(TenantId tenant, String host, AttemptOutcome outcome) {
    try {
      store.recordOutcome(tenant, host, outcome, clock.instant(), limit);
    } catch (RuntimeException storeFailure) {
      logger().warn("emergency/counter-failed: the outcome {} could not be recorded: {}",
          outcome, storeFailure.getClass().getName());
    }
  }

  /**
   * Why the PUK was not replaced.
   *
   * @param uncertain {@code true} when it is unknown whether the replacement was written
   * @param detail    a short, secret-free description
   */
  private record RotationFailure(boolean uncertain, String detail) {
  }

  /**
   * Replaces the PUK record. A store that throws may have written the record all the same (a
   * file store between write and answer); the record is then read back, so that a PUK that is
   * stored is never withheld from the operator. A rotation that reads back is still not taken
   * for done: the store failed after writing it - for instance a file store whose directory
   * could not be forced after the move (RF13 of 00.86.00) - so a crash may still bring back the
   * used PUK and invalidate the new one. Its outcome is uncertain, like that of a rotation that
   * cannot be read back at all: no link is issued, and the candidate PUK is shown beside the
   * old one.
   */
  private Result<Boolean, RotationFailure> rotate(EmergencyPukRecord used,
                                                  EmergencyPukRecord replacement) {
    try {
      return Result.success(store.replacePuk(used, replacement));
    } catch (RuntimeException storeFailure) {
      String detail = "the PUK could not be replaced (" + storeFailure.getClass().getName() + ")";
      Optional<EmergencyPukRecord> current;
      try {
        current = store.findPuk(used.tenant());
      } catch (RuntimeException readFailure) {
        return Result.failure(new RotationFailure(true, detail + "; the store could not be "
            + "read back (" + readFailure.getClass().getName() + ")"));
      }
      if (current == null) {
        return Result.failure(new RotationFailure(true, detail + "; the store answered null "
            + "when read back"));
      }
      if (current.filter(replacement::equals).isPresent()) {
        return Result.failure(new RotationFailure(true, detail + "; the replacement reads "
            + "back, but it is not known to be durable"));
      }
      return Result.failure(new RotationFailure(false, detail));
    }
  }

  private <T> Result<T, EmergencyAccessError> linkFailed(Attempt attempt, SubjectId subject,
                                                         FreshPuk next, String detail) {
    logger().warn("emergency/link-failed: the PUK was replaced by generation {}, but {}",
        next.issued().generation(), detail);
    reject(attempt, subject.value(), EmergencyAccessRejected.Reason.LINK_FAILED);
    return Result.failure(new EmergencyAccessError.LinkFailed(next.issued(), detail));
  }

  /** Audits and alarms an {@link EmergencyAccessError.Unavailable} of the link command. */
  private <T> Result<T, EmergencyAccessError> refuseUnavailable(Attempt attempt, String subjectId,
                                                                String detail,
                                                                RuntimeException cause) {
    reject(attempt, subjectId, EmergencyAccessRejected.Reason.UNAVAILABLE);
    return unavailable(detail, cause);
  }

  /**
   * One run of the host command: the tenant, the host it runs on and the account name the
   * operator gave (SC066). Every refusal of the run names all three.
   */
  private record Attempt(TenantId tenant, String host, String accountName) {

    /**
     * The account name as the refusal records it: the operator's claim, or
     * {@value EmergencyAccessService#PUK_SHAPED_ACCOUNT} when it reads as a PUK - also as one
     * with a wrong check symbol -, so that a PUK typed into {@code --account} by mistake never
     * reaches the log, the alarm, the SIEM or a webhook.
     */
    String recordedAccount() {
      SecretValue asPuk = SecretValue.ofString(accountName);
      try {
        Result<SecretValue, EmergencyPukFormat.Malformation> read =
            EmergencyPukFormat.canonical(asPuk);
        if (read.isSuccess()) {
          read.getOrThrow().destroy();
          return PUK_SHAPED_ACCOUNT;
        }
        return read instanceof Result.Failure<SecretValue, EmergencyPukFormat.Malformation> bad
            && bad.error() == EmergencyPukFormat.Malformation.CHECK_SYMBOL_MISMATCH
            ? PUK_SHAPED_ACCOUNT : accountName;
      } finally {
        asPuk.destroy();
      }
    }
  }

  private void reject(Attempt attempt, String subjectId, EmergencyAccessRejected.Reason reason) {
    TenantId tenant = attempt.tenant();
    String requested = attempt.recordedAccount();
    logger().warn("emergency/access-rejected: {} on host '{}' for requested account '{}'", reason,
        LogFieldScrubber.scrub(attempt.host()), LogFieldScrubber.scrubAndBound(requested));
    publish(tenant, new EmergencyAccessRejected(clock.instant(), subjectId, reason, null, 1,
        tenant.value(), attempt.host(), requested));
  }

  /**
   * Audits {@code event} in the audit service of {@code tenant}, inside the audit tenant scope of
   * {@code tenant} (SC022), and raises the alarm. Neither a
   * failing sink nor a failing resolution of the service keeps the alarm from being raised.
   */
  private void publish(TenantId tenant, MultiFactorAuditEvent event) {
    Result<JCustosAuditService, String> resolved = auditServiceOf(tenant);
    if (resolved instanceof Result.Failure<JCustosAuditService, String> unresolved) {
      logger().warn("{}: {} could not be audited: {}", AUDIT_UNRESOLVED,
          event.getClass().getSimpleName(), unresolved.error());
    } else {
      JCustosAuditService service = resolved.getOrThrow();
      try {
        // SC022: inside the tenant's audit scope, so a shared bus bridge keeps the tenant too
        AuditTenant.run(tenant, () -> service.publish(event));
      } catch (RuntimeException sinkFailure) {
        logger().warn("{} could not be audited: {}", event.getClass().getSimpleName(),
            sinkFailure.getClass().getName());
      }
    }
    try {
      alarm.raise(tenant, event);
    } catch (RuntimeException alarmFailure) {
      logger().warn("emergency/alarm-failed: {} could not be raised: {}",
          event.getClass().getSimpleName(), alarmFailure.getClass().getName());
    }
  }

  /** The audit service of {@code tenant}; a throwing or {@code null} answer is a failure. */
  private Result<JCustosAuditService, String> auditServiceOf(TenantId tenant) {
    JCustosAuditService service;
    try {
      service = audit.apply(tenant);
    } catch (RuntimeException resolutionFailure) {
      return Result.failure(resolutionFailure.getClass().getName());
    }
    return service == null
        ? Result.failure("no audit service for the tenant")
        : Result.success(service);
  }

  private <T> Result<T, EmergencyAccessError> unavailable(String detail, RuntimeException cause) {
    return Result.failure(unavailableError(detail + " (" + cause.getClass().getName() + ")"));
  }

  private EmergencyAccessError unavailableError(String detail) {
    logger().warn("emergency/unavailable: {}", detail);
    return new EmergencyAccessError.Unavailable(detail);
  }

  private static void requireAccountName(String accountName) {
    Objects.requireNonNull(accountName, "accountName must not be null");
    if (accountName.isBlank() || accountName.length() > MAX_ACCOUNT_NAME_LENGTH
        || accountName.chars().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("accountName must be non-blank, at most "
          + MAX_ACCOUNT_NAME_LENGTH + " characters and free of control characters");
    }
  }
}
