/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.change;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.logout.SubjectSessionRegistry;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.IntSupplier;

/**
 * Shipped {@link CredentialChangeListener}: after a password change or reset
 * it invalidates what was issued under the old password (JS-SEC-128, CWE-613),
 * and since 00.84.30 it does the same when an account is disabled, locked or
 * marked compromised (SB08, CWE-613, CWE-285) - wired into
 * {@link eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService#withCredentialChangeListener}
 * and {@link eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange#withCredentialChangeListener}.
 * Every {@link CredentialChangeListener.Cause} is handled the same way:
 *
 * <ul>
 *   <li>It raises the subject's
 *       {@link eu.jsentinel.jcustos.session.JCustosVersion} in the supplied
 *       {@link JCustosVersionStore}, so that every session which captured the
 *       older version at login is refused by the version check.</li>
 *   <li>It calls {@link StoreBackedRememberMeService#revokeAll} when a
 *       remember-me service is supplied.</li>
 *   <li>It calls {@link TokenService#revokeAll} when a token service is
 *       supplied.</li>
 *   <li>It revokes every active API key of the subject in the supplied
 *       {@link ApiKeyStore} ({@link Builder#apiKeys(ApiKeyStore)}, SC007,
 *       since 00.87.00) - by default only when the account was disabled,
 *       locked or marked compromised, since an API key does not depend on the
 *       password or a second factor; {@link Builder#apiKeys(ApiKeyStore, Set)}
 *       names the causes (decision SC007-D2).</li>
 *   <li>It ends the subject's sign-ins that still wait for their second factor
 *       ({@link Builder#pendingSignIns(PendingSignInRetirer)}, SC016, since
 *       00.87.00) - for every cause, so that a password step taken before the
 *       change cannot be finished after it.</li>
 *   <li>It marks the subject's session records {@code REVOKED}
 *       ({@link Builder#sessions(SubjectSessionRegistry)}, SC047, since 00.87.00) - for every
 *       cause, so that the session store refuses the sessions on its own (the store channel of
 *       the REST filters) and administration views over the store no longer list them as
 *       active.</li>
 *   <li>It withdraws the subject's open enrolment links
 *       ({@link Builder#enrolmentLinks(EnrolmentLinkStore)}, SC045, since 00.87.00) - only when
 *       the account was disabled or marked compromised ({@link #DEFAULT_ENROLMENT_LINK_CAUSES}),
 *       so that a link issued before the shutdown cannot be redeemed once the account is
 *       enabled again (CWE-613, CWE-640). A temporary lock keeps the links, as it keeps the
 *       password-reset links (SB20; decision SC045-D1).</li>
 *   <li>It removes the step-up assurances of every session of the subject
 *       ({@link Builder#stepUp(StepUpService)}, SC046, since 00.87.00) - for every cause and
 *       as the last step, so that no proof recorded with the old password or a revoked factor,
 *       nor one recorded while the change ran, still meets a step-up requirement of a session
 *       that survived the version bump.</li>
 * </ul>
 *
 * <p><strong>Grants of an embedded authorisation server</strong> (SC023, since
 * 00.87.00): this listener does not reach the grants and refresh tokens of the
 * enterprise OAuth 2.1 authorisation server ({@code jCustos-oauth2-server}). A
 * product that runs it composes this listener with the server's adapter,
 * {@code OAuth2AuthorizationServer#credentialChangeListener}, through
 * {@link CredentialChangeListener#composite}; a failure of the adapter then
 * fails the fail-closed flows like a failed step of this listener.</p>
 *
 * <p>Every part is optional; a listener built with none of them does nothing.
 * The steps are independent: a failure of one is logged and the others
 * still run, because a half-revoked subject is better than an untouched one.
 * The current session of the user is hit by the version bump as well — an
 * adapter that wants to keep it signs the user in again after the change.</p>
 *
 * <p><strong>Fail closed</strong> ({@link Builder#failClosed()}, since
 * 00.86.00): by default a failed step is only logged and the listener returns
 * normally, so the calling flow cannot tell that the sessions survived. A
 * listener built with {@code failClosed()} still runs every step, but then
 * throws an {@link IllegalStateException} naming the failed steps
 * ({@code credential/change-revocation-incomplete}). The flows that depend on
 * the listener - the administrative reset of security keys, the administrative
 * reset of TOTP and the holder's removal of TOTP (SC009, since 00.87.00) and
 * the redemption of an emergency link - report that as a failure; every other
 * flow logs it and keeps its result, as for any listener that throws. A fail-closed
 * listener needs the version store, because without it no session ends; the session-record
 * step ({@link Builder#sessions}) is an addition to it, not a replacement (decision SC047-D1):
 * only the version is evaluated by every adapter.</p>
 *
 * <p>The credential services identify the account by username. The listener
 * maps it to a {@link SubjectId} with {@link SubjectId#of(String)} unless
 * another mapping is configured with {@link Builder#subjectResolver}. The
 * mapping has to name the subject id the sessions and tokens were issued for:
 * an application that issues them for a user id, or for another spelling of
 * the name, configures the resolver, otherwise the version bump and the
 * revocations hit a subject nobody uses. That mistake is not silent: when the
 * remember-me and refresh-token steps that are configured all revoke nothing,
 * the listener logs {@code credential/change-revoked-nothing} - as a WARN with
 * the default mapping, at INFO with a configured one, where an account without
 * tokens is the likely reason.</p>
 *
 * <p><strong>Tenant</strong> (SC002, since 00.87.00): a service that takes the
 * tenant per call reports the change through
 * {@link #credentialChanged(TenantId, String, Cause, Instant)}. The listener
 * then raises the version of {@code (tenant of the change, subject)} and
 * revokes the tokens of that tenant: with the service registered for the tenant
 * ({@link Builder#refreshTokens(TenantId, TokenService)},
 * {@link Builder#rememberMe(TenantId, StoreBackedRememberMeService)}), otherwise
 * with the general service through its store
 * ({@link TokenService#revokeAll(TenantId, SubjectId)}). When services are
 * registered per tenant, none for the tenant of the change and no general one,
 * the token step counts as failed - with {@link Builder#failClosed()} the
 * listener throws. The tenant of the builder ({@link Builder#tenant}) applies
 * only to the calls without a tenant, which keep their behaviour: the version of
 * {@code (builder tenant, subject)} is raised and a general token service
 * revokes in its own tenant.</p>
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class RevokingCredentialChangeListener
    implements CredentialChangeListener, HasLogger {

  /**
   * The causes after which {@link Builder#apiKeys(ApiKeyStore)} revokes the
   * subject's API keys: the account was disabled, locked or marked compromised
   * (SC007, decision SC007-D2).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Set<Cause> DEFAULT_API_KEY_CAUSES =
      Set.of(Cause.ACCOUNT_DISABLED, Cause.ACCOUNT_LOCKED, Cause.ACCOUNT_COMPROMISED);

  /**
   * The causes after which {@link Builder#enrolmentLinks(EnrolmentLinkStore)} withdraws the
   * subject's open enrolment links: the account was disabled or marked compromised (SC045,
   * decision SC045-D1). A lock keeps them, as it keeps the password-reset links (SB20).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Set<Cause> DEFAULT_ENROLMENT_LINK_CAUSES =
      Set.of(Cause.ACCOUNT_DISABLED, Cause.ACCOUNT_COMPROMISED);

  /** Name of the remember-me step in the logs and in the fail-closed message. */
  static final String REMEMBER_ME_STEP = "remember-me";

  /** Name of the refresh-token step in the logs and in the fail-closed message. */
  static final String REFRESH_TOKEN_STEP = "refresh-token";

  /** Name of the API-key step in the logs and in the fail-closed message. */
  private static final String API_KEY_STEP = "api-key";

  /** Name of the session-record step in the logs and in the fail-closed message (SC047). */
  static final String SESSION_RECORD_STEP = "session-records";

  /** Name of the enrolment-link step in the logs and in the fail-closed message (SC045). */
  static final String ENROLMENT_LINK_STEP = "enrolment-links";

  /** Name of the step-up assurance step in the logs and in the fail-closed message (SC046). */
  static final String STEP_UP_ASSURANCE_STEP = "step-up-assurance";

  /** Name of the pending-sign-in step in the logs and in the fail-closed message (SC016). */
  static final String PENDING_SIGN_IN_STEP = "pending-sign-in";

  private final JCustosVersionStore versionStore;
  private final StoreBackedRememberMeService rememberMeService;
  private final TokenService tokenService;
  private final ApiKeyStore apiKeyStore;
  private final Set<Cause> apiKeyCauses;
  private final PendingSignInRetirer pendingSignIns;
  private final SubjectSessionRegistry sessions;
  private final EnrolmentLinkStore enrolmentLinks;
  private final StepUpService stepUp;
  private final Map<TenantId, StoreBackedRememberMeService> rememberMeByTenant;
  private final Map<TenantId, TokenService> tokensByTenant;
  private final TenantId tenant;
  private final BiFunction<TenantId, String, SubjectId> subjectResolver;
  /** {@code true} while the default {@link SubjectId#of(String)} mapping is in use. */
  private final boolean defaultSubjectResolver;
  /** {@code true} when a failed step is reported by an exception ({@link Builder#failClosed()}). */
  private final boolean failClosed;
  /** Changes after which every configured token step revoked nothing - for tests. */
  private final AtomicLong emptyRevocations = new AtomicLong();

  private RevokingCredentialChangeListener(Builder builder) {
    this.versionStore = builder.versionStore;
    this.rememberMeService = builder.rememberMeService;
    this.tokenService = builder.tokenService;
    this.apiKeyStore = builder.apiKeyStore;
    this.apiKeyCauses = builder.apiKeyCauses;
    this.pendingSignIns = builder.pendingSignIns;
    this.sessions = builder.sessions;
    this.enrolmentLinks = builder.enrolmentLinks;
    this.stepUp = builder.stepUp;
    this.rememberMeByTenant = Map.copyOf(builder.rememberMeByTenant);
    this.tokensByTenant = Map.copyOf(builder.tokensByTenant);
    this.tenant = builder.tenant;
    this.subjectResolver = builder.subjectResolver;
    this.defaultSubjectResolver = builder.defaultSubjectResolver;
    this.failClosed = builder.failClosed;
  }

  /**
   * @return a builder with no collaborator set, tenant
   *     {@link TenantId#DEFAULT} and {@link SubjectId#of(String)} as mapping
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * The change without a tenant - from the password and account-lifecycle
   * services: raises the version of {@code (builder tenant, subject)}; a general
   * token service revokes in its own tenant, a service registered for the
   * builder tenant in that tenant.
   */
  @Override
  public void credentialChanged(String username, Cause cause, Instant at) {
    revoke(tenant, false, username, cause, at);
  }

  /**
   * The change of an account in {@code tenant} (SC002): raises the version of
   * {@code (tenant, subject)} and revokes the tokens of {@code tenant}.
   *
   * @since 00.87.00
   */
  @Override
  public void credentialChanged(TenantId tenant, String username, Cause cause, Instant at) {
    Objects.requireNonNull(tenant, "tenant");
    revoke(tenant, true, username, cause, at);
  }

  private void revoke(TenantId changed, boolean tenantPassed, String username, Cause cause,
                      Instant at) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(cause, "cause");
    SubjectId subject = Objects.requireNonNull(
        subjectResolver.apply(changed, username), "subjectResolver returned null");
    List<String> failedSteps = new ArrayList<>();
    if (versionStore != null && !attempt("security-version", username,
        () -> versionStore.increment(new JCustosVersionKey(changed, subject)))) {
      failedSteps.add("security-version");
    }
    int tokenSteps = 0;
    int revoked = 0;
    if (sessions != null) {
      tokenSteps++;
      int count = count(SESSION_RECORD_STEP, username,
          () -> revokeSessionRecords(changed, tenantPassed, subject));
      if (count < 0) {
        failedSteps.add(SESSION_RECORD_STEP);
      }
      revoked += Math.max(count, 0);
    }
    StoreBackedRememberMeService rememberMe = rememberMeByTenant.get(changed);
    if (rememberMe != null || rememberMeService != null) {
      tokenSteps++;
      int count = rememberMe != null
          ? count(REMEMBER_ME_STEP, username, () -> rememberMe.revokeAll(changed, subject))
          : count(REMEMBER_ME_STEP, username, tenantPassed
              ? () -> rememberMeService.revokeAll(changed, subject)
              : () -> rememberMeService.revokeAll(subject));
      if (count < 0) {
        failedSteps.add(REMEMBER_ME_STEP);
      }
      revoked += Math.max(count, 0);
    } else if (!rememberMeByTenant.isEmpty()) {
      reportTenantUnserved(REMEMBER_ME_STEP, changed, cause);
      failedSteps.add(REMEMBER_ME_STEP);
    }
    TokenService tokens = tokensByTenant.get(changed);
    if (tokens != null || tokenService != null) {
      tokenSteps++;
      int count = tokens != null
          ? count(REFRESH_TOKEN_STEP, username, () -> tokens.revokeAll(changed, subject))
          : count(REFRESH_TOKEN_STEP, username, tenantPassed
              ? () -> tokenService.revokeAll(changed, subject)
              : () -> tokenService.revokeAll(subject));
      if (count < 0) {
        failedSteps.add(REFRESH_TOKEN_STEP);
      }
      revoked += Math.max(count, 0);
    } else if (!tokensByTenant.isEmpty()) {
      reportTenantUnserved(REFRESH_TOKEN_STEP, changed, cause);
      failedSteps.add(REFRESH_TOKEN_STEP);
    }
    if (apiKeyStore != null && apiKeyCauses.contains(cause)) {
      tokenSteps++;
      int count = count(API_KEY_STEP, username, () -> revokeApiKeys(changed, subject, at));
      if (count < 0) {
        failedSteps.add(API_KEY_STEP);
      }
      revoked += Math.max(count, 0);
    }
    if (pendingSignIns != null
        && !retirePendingSignIns(changed, tenantPassed, subject, username, cause)) {
      failedSteps.add(PENDING_SIGN_IN_STEP);
    }
    if (enrolmentLinks != null && DEFAULT_ENROLMENT_LINK_CAUSES.contains(cause)
        && !attempt(ENROLMENT_LINK_STEP, username,
            () -> enrolmentLinks.withdraw(changed, subject))) {
      failedSteps.add(ENROLMENT_LINK_STEP);
    }
    // SC046: last, as in the administrative reset - a proof recorded while the steps above ran
    // is removed as well
    if (stepUp != null && !attempt(STEP_UP_ASSURANCE_STEP, username,
        () -> stepUp.removeAllFor(changed, subject))) {
      failedSteps.add(STEP_UP_ASSURANCE_STEP);
    }
    boolean tokenStepFailed = failedSteps.contains(REMEMBER_ME_STEP)
        || failedSteps.contains(REFRESH_TOKEN_STEP) || failedSteps.contains(API_KEY_STEP)
        || failedSteps.contains(SESSION_RECORD_STEP);
    if (tokenSteps > 0 && !tokenStepFailed && revoked == 0) {
      reportEmptyRevocation(username, subject, cause);
    }
    if (failClosed && !failedSteps.isEmpty()) {
      throw new IllegalStateException("credential/change-revocation-incomplete: the step(s) "
          + failedSteps + " failed after the change " + cause + "; the artefacts of these steps "
          + "may still be valid");
    }
  }

  /**
   * SC047: marks the subject's session records {@code REVOKED} - in the tenant of the change,
   * or in the registry's own tenant for a change without one.
   *
   * @return the number of sessions this call ended
   */
  private int revokeSessionRecords(TenantId changed, boolean tenantPassed, SubjectId subject) {
    Collection<String> ended = tenantPassed
        ? sessions.clearAll(changed, subject)
        : sessions.clearAll(subject);
    if (ended == null) {
      throw new IllegalStateException("the session registry answered null");
    }
    return ended.size();
  }

  /**
   * SC016: ends the subject's sign-ins that wait for their second factor - in the tenant of
   * the change, or in the retirer's own tenant for a change without one.
   *
   * @return {@code true} when the retirer answered a count
   */
  private boolean retirePendingSignIns(TenantId changed, boolean tenantPassed, SubjectId subject,
                                       String username, Cause cause) {
    AtomicReference<Result<Integer, String>> answer = new AtomicReference<>();
    if (!attempt(PENDING_SIGN_IN_STEP, username, () -> answer.set(tenantPassed
        ? pendingSignIns.retireOpen(changed, subject)
        : pendingSignIns.retireOpen(subject)))) {
      return false;
    }
    if (answer.get() == null) {
      logger().warn("credential/change-revocation-failed: step {} answered nothing for user '{}' "
          + "after the change {}", PENDING_SIGN_IN_STEP, LogFieldScrubber.scrub(username), cause);
      return false;
    }
    return answer.get().fold(count -> true, code -> {
      logger().warn("credential/change-revocation-failed: step {} failed for user '{}' after the "
          + "change {}: {}", PENDING_SIGN_IN_STEP, LogFieldScrubber.scrub(username), cause,
          LogFieldScrubber.scrub(String.valueOf(code)));
      return false;
    });
  }

  /**
   * SC007: revokes every key of the subject in the tenant of the change that is
   * not revoked yet.
   *
   * @return the number of keys revoked
   */
  private int revokeApiKeys(TenantId changed, SubjectId subject, Instant at) {
    Instant when = at == null ? Instant.now() : at;
    int revoked = 0;
    for (ApiKeyRecord record : apiKeyStore.listBySubject(changed, subject)) {
      if (!record.isRevoked() && apiKeyStore.revoke(record.keyHash(), when)) {
        revoked++;
      }
    }
    return revoked;
  }

  /**
   * @return whether the listener revokes API keys ({@link Builder#apiKeys}) for
   *     at least one cause (SC007)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean revokesApiKeys() {
    return apiKeyStore != null && !apiKeyCauses.isEmpty();
  }

  /**
   * @return whether the listener marks the subject's session records {@code REVOKED}
   *     ({@link Builder#sessions}, SC047)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean revokesSessionRecords() {
    return sessions != null;
  }

  /**
   * @return whether the listener withdraws open enrolment links when the account is disabled or
   *     marked compromised ({@link Builder#enrolmentLinks}, SC045)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean withdrawsEnrolmentLinks() {
    return enrolmentLinks != null;
  }

  /**
   * @return whether the listener removes the subject's step-up assurances
   *     ({@link Builder#stepUp}, SC046)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean removesAssurances() {
    return stepUp != null;
  }

  /**
   * SC002: services are registered per tenant, none for the tenant of the
   * change and no general one - the tokens of that tenant cannot be revoked.
   */
  private void reportTenantUnserved(String step, TenantId changed, Cause cause) {
    logger().warn("credential/change-revocation-failed: step {} has no service for tenant '{}' "
        + "after the change {}; register one with the builder", step,
        LogFieldScrubber.scrub(changed.value()), cause);
  }

  /**
   * @return whether a failed step is reported by an {@link IllegalStateException}
   *     instead of being logged only ({@link Builder#failClosed()})
   * @since 00.86.00
   */
  public boolean failsClosed() {
    return failClosed;
  }

  /**
   * @return whether the listener ends sessions: a {@link JCustosVersionStore} is
   *     configured, whose version bump makes every earlier session stale. The bump reaches a
   *     session only where an adapter checks the version - on REST the
   *     {@code RestJCustosVersionFilter} the application puts into the chain itself;
   *     {@link #revokesSessionRecords()} tells whether the store channel is fed as well (SC047)
   * @since 00.86.00
   */
  public boolean endsSessions() {
    return versionStore != null;
  }

  /**
   * JS-SEC-128 (CWE-613): every configured token step revoked nothing. Either the
   * account held no remember-me or refresh token, or the tokens were issued for
   * another subject id than the one the listener derived from the user name - in
   * which case they all survived the password change.
   */
  private void reportEmptyRevocation(String username, SubjectId subject, Cause cause) {
    emptyRevocations.incrementAndGet();
    String message = "credential/change-revoked-nothing: after the change {} of user '{}'"
        + " no session record, remember-me token, refresh token or API key of subject '{}' was found. If the tokens are issued"
        + " for another subject id than this, they survived the change - configure"
        + " RevokingCredentialChangeListener.Builder.subjectResolver(...).";
    String user = LogFieldScrubber.scrub(username);
    String id = LogFieldScrubber.scrub(subject.value());
    if (defaultSubjectResolver) {
      logger().warn(message, cause, user, id);
    } else {
      logger().info(message, cause, user, id);
    }
  }

  /** Package-visible for tests: changes after which every token step revoked nothing. */
  long emptyRevocationCount() {
    return emptyRevocations.get();
  }

  /** @return what {@code action} revoked, or {@code -1} when it failed */
  private int count(String step, String username, IntSupplier action) {
    int[] revoked = {-1};
    attempt(step, username, () -> revoked[0] = action.getAsInt());
    return revoked[0];
  }

  /** @return {@code true} when {@code action} returned normally */
  private boolean attempt(String step, String username, Runnable action) {
    try {
      action.run();
      return true;
    } catch (RuntimeException failure) {
      // JS-SEC-128, SB08: the change is already stored. Report the artefact class
      // that survived instead of hiding it behind the first failure.
      logger().warn("credential/change-revocation-failed: step {} failed for user '{}': {}",
          step, LogFieldScrubber.scrub(username), failure.getClass().getName());
      return false;
    }
  }

  /** Builder for {@link RevokingCredentialChangeListener}. */
  public static final class Builder {

    private JCustosVersionStore versionStore;
    private StoreBackedRememberMeService rememberMeService;
    private TokenService tokenService;
    private ApiKeyStore apiKeyStore;
    private Set<Cause> apiKeyCauses = Set.of();
    private PendingSignInRetirer pendingSignIns;
    private SubjectSessionRegistry sessions;
    private EnrolmentLinkStore enrolmentLinks;
    private StepUpService stepUp;
    private final Map<TenantId, StoreBackedRememberMeService> rememberMeByTenant = new HashMap<>();
    private final Map<TenantId, TokenService> tokensByTenant = new HashMap<>();
    private TenantId tenant = TenantId.DEFAULT;
    private BiFunction<TenantId, String, SubjectId> subjectResolver =
        (ignored, username) -> SubjectId.of(username);
    private boolean defaultSubjectResolver = true;
    private boolean failClosed;

    private Builder() {
    }

    /**
     * Makes the listener report a failed step: it still runs every step, then
     * throws an {@link IllegalStateException} naming the failed ones. Use it for
     * the flows that depend on the revocation (the administrative reset of
     * security keys and of TOTP, the holder's removal of TOTP, the redemption of
     * an emergency link); every other calling
     * flow logs the exception and keeps its result. Requires
     * {@link #versionStore}.
     *
     * @return this builder
     * @since 00.86.00
     */
    public Builder failClosed() {
      this.failClosed = true;
      return this;
    }

    /**
     * @param versionStore store whose version of the subject is raised; non-null
     * @return this builder
     */
    public Builder versionStore(JCustosVersionStore versionStore) {
      this.versionStore = Objects.requireNonNull(versionStore, "versionStore");
      return this;
    }

    /**
     * @param rememberMeService the general service whose tokens of the subject are
     *                          revoked: in its own tenant for a change without a
     *                          tenant, in the tenant of the change through its
     *                          store otherwise; non-null
     * @return this builder
     */
    public Builder rememberMe(StoreBackedRememberMeService rememberMeService) {
      this.rememberMeService = Objects.requireNonNull(rememberMeService, "rememberMeService");
      return this;
    }

    /**
     * Registers the remember-me service of one tenant (SC002). A change in
     * {@code tenant} revokes with it instead of the general service. Once any
     * service is registered per tenant, a change in a tenant without one - and
     * without a general service - counts as a failed step.
     *
     * @param tenant            the tenant; non-null
     * @param rememberMeService the service of that tenant; non-null
     * @return this builder
     * @since 00.87.00
     */
    public Builder rememberMe(TenantId tenant, StoreBackedRememberMeService rememberMeService) {
      rememberMeByTenant.put(Objects.requireNonNull(tenant, "tenant"),
          Objects.requireNonNull(rememberMeService, "rememberMeService"));
      return this;
    }

    /**
     * @param tokenService the general service whose refresh tokens of the subject
     *                     are revoked: in its own tenant for a change without a
     *                     tenant, in the tenant of the change through its store
     *                     otherwise; non-null
     * @return this builder
     */
    public Builder refreshTokens(TokenService tokenService) {
      this.tokenService = Objects.requireNonNull(tokenService, "tokenService");
      return this;
    }

    /**
     * Ends the subject's sign-ins that still wait for their second factor after every
     * change (SC016, CWE-613, CWE-367) - for a REST application the
     * {@code RestSecondFactorTokens} of its two-step sign-in. Without it a password step
     * taken before a password change or reset could still be finished with the second
     * factor afterwards; {@link #refreshTokens(TokenService)} with the same service the
     * sign-in handlers use refuses the token pair of such a sign-in as well, this step ends
     * it before the second factor is checked. A failure counts as a failed step
     * ({@link #failClosed()}).
     *
     * @param retirer ends the pending sign-ins; non-null
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder pendingSignIns(PendingSignInRetirer retirer) {
      this.pendingSignIns = Objects.requireNonNull(retirer, "retirer");
      return this;
    }

    /**
     * Marks the subject's session records {@code REVOKED} after every change (SC047, CWE-613),
     * through {@link SubjectSessionRegistry#clearAll} - in the tenant of the change, or the
     * registry's own tenant for a change without one. The version bump ends a session only
     * where an adapter checks the version; on REST that is the {@code RestJCustosVersionFilter}
     * the application puts into the chain itself. With this step the store channel of the REST
     * filters ({@code RestSessionRevocation}) refuses the sessions as well, and administration
     * views over {@code SessionStore.findAll()} show them as {@code REVOKED}.
     *
     * <p>A {@link eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry} is bound to one
     * tenant: bind it to the same tenant as {@link #tenant(TenantId)}, and let
     * {@link #subjectResolver} answer the subject id the records are stored under. The number of
     * ended sessions counts for {@code credential/change-revoked-nothing}; a failure counts as a
     * failed step ({@link #failClosed()}). The step does not replace {@link #versionStore}: a
     * fail-closed listener still needs it (decision SC047-D1).</p>
     *
     * @param registry the registry whose sessions of the subject are ended; non-null
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder sessions(SubjectSessionRegistry registry) {
      this.sessions = Objects.requireNonNull(registry, "registry");
      return this;
    }

    /**
     * Withdraws the subject's open enrolment links ({@link EnrolmentLinkStore#withdraw}) after
     * the account was disabled or marked compromised ({@link #DEFAULT_ENROLMENT_LINK_CAUSES};
     * SC045, CWE-613, CWE-640) - in the tenant of the change, or the builder tenant for a change
     * without one. An {@code ADMIN_RESET} or {@code EMERGENCY} link issued before the shutdown
     * is then no longer redeemable once the account is enabled again. A lock, a password change
     * or reset and the change of a second factor keep the links - the administrative reset of
     * the security keys issues its link and reports {@link Cause#SECURITY_KEYS_RESET} only
     * afterwards. {@link #subjectResolver} has to answer the subject id the links were issued
     * for. A failure counts as a failed step ({@link #failClosed()}).
     *
     * @param links the store whose open links of the subject are withdrawn; non-null
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder enrolmentLinks(EnrolmentLinkStore links) {
      this.enrolmentLinks = Objects.requireNonNull(links, "links");
      return this;
    }

    /**
     * Removes the step-up assurances of every session of the subject
     * ({@link StepUpService#removeAllFor}) after every change (SC046, CWE-613), as the last
     * step - in the tenant of the change, or the builder tenant for a change without one. A
     * session that survives the version bump (a REST chain without the version filter, an
     * adapter without the version check) then no longer meets a step-up requirement with a
     * proof of the old password or of a revoked factor. A failure counts as a failed step
     * ({@link #failClosed()}).
     *
     * @param stepUp the step-up service whose assurances of the subject are removed; non-null
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder stepUp(StepUpService stepUp) {
      this.stepUp = Objects.requireNonNull(stepUp, "stepUp");
      return this;
    }

    /**
     * Revokes the subject's API keys after the account was disabled, locked or
     * marked compromised ({@link #DEFAULT_API_KEY_CAUSES}; SC007, CWE-613,
     * CWE-285) - in the tenant of the change, or the builder tenant for a
     * change without one. A password change or reset, and the change of a
     * second factor, leave the keys alone: they do not depend on either.
     *
     * @param store the store whose keys of the subject are revoked; non-null
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder apiKeys(ApiKeyStore store) {
      return apiKeys(store, DEFAULT_API_KEY_CAUSES);
    }

    /**
     * Revokes the subject's API keys after each of {@code causes} (SC007,
     * decision SC007-D2) - for example with {@link Cause#PASSWORD_CHANGED} and
     * {@link Cause#PASSWORD_RESET} added where a key must not outlive the
     * password.
     *
     * @param store  the store whose keys of the subject are revoked; non-null
     * @param causes the causes that revoke; non-null, may be empty
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder apiKeys(ApiKeyStore store, Set<Cause> causes) {
      this.apiKeyStore = Objects.requireNonNull(store, "store");
      this.apiKeyCauses = causes.isEmpty() ? Set.of() : EnumSet.copyOf(causes);
      return this;
    }

    /**
     * Registers the refresh-token service of one tenant (SC002). A change in
     * {@code tenant} revokes with it instead of the general service. Once any
     * service is registered per tenant, a change in a tenant without one - and
     * without a general service - counts as a failed step.
     *
     * @param tenant       the tenant; non-null
     * @param tokenService the service of that tenant; non-null
     * @return this builder
     * @since 00.87.00
     */
    public Builder refreshTokens(TenantId tenant, TokenService tokenService) {
      tokensByTenant.put(Objects.requireNonNull(tenant, "tenant"),
          Objects.requireNonNull(tokenService, "tokenService"));
      return this;
    }

    /**
     * @param tenant tenant of the security version for a change reported without
     *               a tenant ({@link #credentialChanged(String, Cause, Instant)});
     *               {@code null} becomes {@link TenantId#DEFAULT}. A change
     *               reported with its tenant always uses that tenant (SC002). A
     *               general remember-me or token service revokes a change without
     *               a tenant in its own tenant.
     * @return this builder
     */
    public Builder tenant(TenantId tenant) {
      this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
      return this;
    }

    /**
     * @param subjectResolver maps the credential's username - the name the
     *                        credential store registered - to the subject id
     *                        the sessions and tokens were issued for; non-null.
     *                        The default is {@link SubjectId#of(String)}, which
     *                        is right only when the tokens carry exactly that
     *                        name.
     * @return this builder
     */
    public Builder subjectResolver(Function<String, SubjectId> subjectResolver) {
      Objects.requireNonNull(subjectResolver, "subjectResolver");
      return subjectResolver((ignored, username) -> subjectResolver.apply(username));
    }

    /**
     * The mapping that also sees the tenant of the change (SC002) - for an
     * application whose subject ids depend on the tenant. A change without a
     * tenant passes the builder's {@link #tenant}.
     *
     * @param subjectResolver maps the tenant and the credential's username to the
     *                        subject id the sessions and tokens were issued for;
     *                        non-null
     * @return this builder
     * @since 00.87.00
     */
    public Builder subjectResolver(BiFunction<TenantId, String, SubjectId> subjectResolver) {
      this.subjectResolver = Objects.requireNonNull(subjectResolver, "subjectResolver");
      this.defaultSubjectResolver = false;
      return this;
    }

    /**
     * @return the listener
     * @throws IllegalStateException for a {@link #failClosed()} listener without
     *     {@link #versionStore} - it would end no session and still report success
     */
    public RevokingCredentialChangeListener build() {
      if (failClosed && versionStore == null) {
        throw new IllegalStateException("a fail-closed RevokingCredentialChangeListener needs "
            + "the versionStore, otherwise it ends no session");
      }
      return new RevokingCredentialChangeListener(this);
    }
  }
}
