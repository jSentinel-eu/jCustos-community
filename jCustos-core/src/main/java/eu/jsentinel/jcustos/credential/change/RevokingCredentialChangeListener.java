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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

import java.time.Instant;
import java.util.ArrayList;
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
 * listener needs the version store, because without it no session ends.</p>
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

  /** Name of the API-key step in the logs and in the fail-closed message. */
  private static final String API_KEY_STEP = "api-key";

  /** Name of the pending-sign-in step in the logs and in the fail-closed message (SC016). */
  static final String PENDING_SIGN_IN_STEP = "pending-sign-in";

  private final JCustosVersionStore versionStore;
  private final StoreBackedRememberMeService rememberMeService;
  private final TokenService tokenService;
  private final ApiKeyStore apiKeyStore;
  private final Set<Cause> apiKeyCauses;
  private final PendingSignInRetirer pendingSignIns;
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
    StoreBackedRememberMeService rememberMe = rememberMeByTenant.get(changed);
    if (rememberMe != null || rememberMeService != null) {
      tokenSteps++;
      int count = rememberMe != null
          ? count("remember-me", username, () -> rememberMe.revokeAll(changed, subject))
          : count("remember-me", username, tenantPassed
              ? () -> rememberMeService.revokeAll(changed, subject)
              : () -> rememberMeService.revokeAll(subject));
      if (count < 0) {
        failedSteps.add("remember-me");
      }
      revoked += Math.max(count, 0);
    } else if (!rememberMeByTenant.isEmpty()) {
      reportTenantUnserved("remember-me", changed, cause);
      failedSteps.add("remember-me");
    }
    TokenService tokens = tokensByTenant.get(changed);
    if (tokens != null || tokenService != null) {
      tokenSteps++;
      int count = tokens != null
          ? count("refresh-token", username, () -> tokens.revokeAll(changed, subject))
          : count("refresh-token", username, tenantPassed
              ? () -> tokenService.revokeAll(changed, subject)
              : () -> tokenService.revokeAll(subject));
      if (count < 0) {
        failedSteps.add("refresh-token");
      }
      revoked += Math.max(count, 0);
    } else if (!tokensByTenant.isEmpty()) {
      reportTenantUnserved("refresh-token", changed, cause);
      failedSteps.add("refresh-token");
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
    boolean tokenStepFailed = failedSteps.contains("remember-me")
        || failedSteps.contains("refresh-token") || failedSteps.contains(API_KEY_STEP);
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
   *     configured, whose version bump makes every earlier session stale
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
        + " no remember-me token, refresh token or API key of subject '{}' was found. If the tokens are issued"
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
          step, LogFieldScrubber.scrub(username), LogFieldScrubber.scrubCause(failure));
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
