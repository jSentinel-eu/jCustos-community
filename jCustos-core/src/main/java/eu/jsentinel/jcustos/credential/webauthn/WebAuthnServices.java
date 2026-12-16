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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.accountlifecycle.JCustosNotificationSender;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The security-key services of one relying party as one bundle of core SPIs (Architecture-WebAuthn
 * 2.4 of 00.86.00, work package S9). The DX bootstrap takes it through
 * {@code .securityKeys(services, config)}, checks it, wires the role-change decorator and the
 * role withholding around it and registers it; adapters and applications find it again through
 * {@link #registered()}.
 *
 * <p>The bundle names only core types, so the DX modules stay free of webauthn4j. The
 * ceremony service comes from {@code jCustos-webauthn}
 * ({@code DefaultWebAuthnCeremonyService.services(...)} pre-fills a builder from it) or from
 * the application.</p>
 *
 * <p><strong>One source of the rules.</strong> The bundle carries the
 * {@link SecurityKeyPolicyEvaluator} the ceremony service decides with. The working name of
 * the architecture put the role rules into the bootstrap's sub-builder; the ceremony service is
 * built before the bootstrap and needs them, so they live here, once.</p>
 *
 * <p>The builder checks only that every part is present. Whether the parts fit together - RP
 * ID and origins, transport security, persistence, the account gate, the policy - is judged by
 * the bootstrap, which reports each problem with a stable {@code webauthn/...} code and refuses
 * to start in {@code STRICT}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class WebAuthnServices {

  private static final AtomicReference<WebAuthnServices> REGISTERED = new AtomicReference<>();

  private final String rpId;
  private final Set<String> origins;
  private final int attestationTrustAnchorCount;
  private final SecurityKeyPolicyEvaluator evaluator;
  private final WebAuthnCeremonyService ceremonies;
  private final WebAuthnCredentialStore credentials;
  private final SecurityKeyAccountStateStore accountStates;
  private final RoleAssignmentStore roleStore;
  private final SignInPathPolicies signInPaths;
  private final AuthenticationAssuranceStore assurances;
  private final TotpCredentialStore totpCredentials;
  private final SingleUseTokenStore<RecoveryCodeRecord> recoveryCodes;
  private final Instant metadataNextUpdate;
  private final JCustosNotificationSender notificationSender;

  private WebAuthnServices(Builder builder) {
    this.rpId = builder.rpId;
    this.origins = Set.copyOf(builder.origins);
    this.attestationTrustAnchorCount = builder.attestationTrustAnchorCount;
    this.evaluator = builder.evaluator;
    this.ceremonies = builder.ceremonies;
    this.credentials = builder.credentials;
    this.accountStates = builder.accountStates;
    this.roleStore = builder.roleStore;
    this.signInPaths = builder.signInPaths;
    this.assurances = builder.assurances;
    this.totpCredentials = builder.totpCredentials;
    this.recoveryCodes = builder.recoveryCodes;
    this.metadataNextUpdate = builder.metadataNextUpdate;
    this.notificationSender = builder.notificationSender;
  }

  /**
   * Starts a bundle.
   *
   * @param rpId    the RP ID the ceremony service is configured with; non-null, not blank
   * @param origins the origins the ceremony service accepts, as configured; non-null, not
   *                empty
   * @return the builder
   */
  public static Builder builder(String rpId, Set<String> origins) {
    return new Builder(rpId, origins);
  }

  /** @return the RP ID */
  public String rpId() {
    return rpId;
  }

  /** @return the origins, as configured */
  public Set<String> origins() {
    return origins;
  }

  /**
   * @return how many attestation trust anchors the ceremony service holds for
   *     {@code AttestedHardware} rules
   */
  public int attestationTrustAnchorCount() {
    return attestationTrustAnchorCount;
  }

  /** @return the evaluator of the security-key policy the ceremony service decides with */
  public SecurityKeyPolicyEvaluator evaluator() {
    return evaluator;
  }

  /** @return the policy of {@link #evaluator()} */
  public SecurityKeyPolicy policy() {
    return evaluator.policy();
  }

  /** @return the ceremony service */
  public WebAuthnCeremonyService ceremonies() {
    return ceremonies;
  }

  /** @return the key store */
  public WebAuthnCredentialStore credentials() {
    return credentials;
  }

  /** @return the account-state store of the RP ID */
  public SecurityKeyAccountStateStore accountStates() {
    return accountStates;
  }

  /**
   * The role store. In the bundle the bootstrap registers it is the
   * {@code VersionBumpingRoleAssignmentStore} that every role change must go through.
   *
   * @return the role store
   */
  public RoleAssignmentStore roleStore() {
    return roleStore;
  }

  /** @return the sign-in path policies the ceremony service throttles with */
  public SignInPathPolicies signInPaths() {
    return signInPaths;
  }

  /** @return the store of the session assurances, when one is part of the bundle */
  public Optional<AuthenticationAssuranceStore> assurances() {
    return Optional.ofNullable(assurances);
  }

  /** @return the TOTP credential store, when TOTP counts as a second factor */
  public Optional<TotpCredentialStore> totpCredentials() {
    return Optional.ofNullable(totpCredentials);
  }

  /**
   * The store of the recovery codes, when the application offers them (RF05). The bundle only
   * names it, so that the bootstrap can judge whether the codes survive a restart
   * ({@code webauthn/in-memory-store}); the {@code DefaultRecoveryCodeService} takes the same
   * instance.
   *
   * @return the recovery-code store, when one is part of the bundle
   * @since 00.86.00
   */
  public Optional<SingleUseTokenStore<RecoveryCodeRecord>> recoveryCodes() {
    return Optional.ofNullable(recoveryCodes);
  }

  /**
   * The {@code nextUpdate} of the FIDO Metadata Service BLOB the ceremony service uses (open
   * point 13: a BLOB provided by operations, read from a file).
   *
   * @return the date by which a newer BLOB is due; empty when no BLOB is loaded
   */
  public Optional<Instant> metadataNextUpdate() {
    return Optional.ofNullable(metadataNextUpdate);
  }

  /**
   * The sender of the account notifications of the security-key flows - "new key registered"
   * and the like (Architecture-WebAuthn 5.1, open point 16: optional; the audit events are
   * always written). The bootstrap reports {@code webauthn/requiring-role-without-notification-sender}
   * as a hint when a role has a requirement and no sender is configured.
   *
   * @return the sender, when one is configured
   */
  public Optional<JCustosNotificationSender> notificationSender() {
    return Optional.ofNullable(notificationSender);
  }

  /**
   * Counts what an account holds: the keys of {@link #credentials()} for {@link #rpId()} and,
   * when present, the TOTP credential.
   *
   * @return the inventory source over the stores of this bundle
   */
  public SecondFactorInventorySource inventory() {
    return totpCredentials == null
        ? new StoreSecondFactorInventorySource(credentials, rpId)
        : new StoreSecondFactorInventorySource(credentials, rpId, totpCredentials);
  }

  /**
   * A copy with another role store - the bootstrap registers the bundle with its decorator.
   *
   * @param store the role store; non-null
   * @return the copy
   */
  public WebAuthnServices withRoleStore(RoleAssignmentStore store) {
    return toBuilder().roleStore(store).build();
  }

  /**
   * A copy with another assurance store.
   *
   * @param store the assurance store; non-null
   * @return the copy
   */
  public WebAuthnServices withAssurances(AuthenticationAssuranceStore store) {
    return toBuilder().assurances(store).build();
  }

  private Builder toBuilder() {
    Builder builder = new Builder(rpId, origins)
        .attestationTrustAnchorCount(attestationTrustAnchorCount)
        .evaluator(evaluator)
        .ceremonies(ceremonies)
        .credentials(credentials)
        .accountStates(accountStates)
        .roleStore(roleStore)
        .signInPaths(signInPaths);
    builder.assurances = assurances;
    builder.totpCredentials = totpCredentials;
    builder.recoveryCodes = recoveryCodes;
    builder.metadataNextUpdate = metadataNextUpdate;
    builder.notificationSender = notificationSender;
    return builder;
  }

  // ---------------------------------------------------------------------------------------
  // registration

  /**
   * Registers the bundle the application runs with; the DX bootstrap calls this in
   * {@code install()}.
   *
   * @param services the bundle; non-null
   */
  public static void register(WebAuthnServices services) {
    REGISTERED.set(Objects.requireNonNull(services, "services must not be null"));
  }

  /**
   * @return the registered bundle, or empty when no bootstrap registered one
   */
  public static Optional<WebAuthnServices> registered() {
    return Optional.ofNullable(REGISTERED.get());
  }

  /**
   * Forgets the registered bundle. Called by {@code JCustosServiceResolver.resetAll()}; for
   * tests.
   */
  public static void clearRegistration() {
    REGISTERED.set(null);
  }

  @Override
  public String toString() {
    return "WebAuthnServices[rpId=" + rpId + ", origins=" + origins + ", trustAnchors="
        + attestationTrustAnchorCount + ", rules=" + evaluator.policy().rules().size()
        + ", assurances=" + (assurances != null) + ", totp=" + (totpCredentials != null)
        + ", recoveryCodes=" + (recoveryCodes != null)
        + ", notifications=" + (notificationSender != null) + "]";
  }

  /**
   * Builds a {@link WebAuthnServices}. Not thread-safe.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final String rpId;
    private final Set<String> origins;
    private int attestationTrustAnchorCount;
    private SecurityKeyPolicyEvaluator evaluator;
    private WebAuthnCeremonyService ceremonies;
    private WebAuthnCredentialStore credentials;
    private SecurityKeyAccountStateStore accountStates;
    private RoleAssignmentStore roleStore;
    private SignInPathPolicies signInPaths;
    private AuthenticationAssuranceStore assurances;
    private TotpCredentialStore totpCredentials;
    private SingleUseTokenStore<RecoveryCodeRecord> recoveryCodes;
    private Instant metadataNextUpdate;
    private JCustosNotificationSender notificationSender;

    private Builder(String rpId, Set<String> origins) {
      Objects.requireNonNull(rpId, "rpId must not be null");
      if (rpId.isBlank()) {
        throw new IllegalArgumentException("rpId must not be blank");
      }
      Objects.requireNonNull(origins, "origins must not be null");
      if (origins.isEmpty()) {
        throw new IllegalArgumentException("origins must not be empty");
      }
      Set<String> copy = new LinkedHashSet<>();
      for (String origin : origins) {
        copy.add(Objects.requireNonNull(origin, "origins must not contain null"));
      }
      this.rpId = rpId;
      this.origins = copy;
    }

    /**
     * @param count how many attestation trust anchors the ceremony service holds; not negative;
     *              default 0
     * @return this builder
     */
    public Builder attestationTrustAnchorCount(int count) {
      if (count < 0) {
        throw new IllegalArgumentException("count must not be negative, was " + count);
      }
      this.attestationTrustAnchorCount = count;
      return this;
    }

    /**
     * @param evaluator the evaluator the ceremony service decides with; non-null; required
     * @return this builder
     */
    public Builder evaluator(SecurityKeyPolicyEvaluator evaluator) {
      this.evaluator = Objects.requireNonNull(evaluator, "evaluator must not be null");
      return this;
    }

    /**
     * @param ceremonies the ceremony service; non-null; required
     * @return this builder
     */
    public Builder ceremonies(WebAuthnCeremonyService ceremonies) {
      this.ceremonies = Objects.requireNonNull(ceremonies, "ceremonies must not be null");
      return this;
    }

    /**
     * @param credentials the key store; non-null; required
     * @return this builder
     */
    public Builder credentials(WebAuthnCredentialStore credentials) {
      this.credentials = Objects.requireNonNull(credentials, "credentials must not be null");
      return this;
    }

    /**
     * @param accountStates the account-state store; non-null; required
     * @return this builder
     */
    public Builder accountStates(SecurityKeyAccountStateStore accountStates) {
      this.accountStates = Objects.requireNonNull(accountStates, "accountStates must not be null");
      return this;
    }

    /**
     * @param roleStore the role store the rules are read from and role changes go through; the
     *                  bootstrap puts its decorator in front; non-null; required
     * @return this builder
     */
    public Builder roleStore(RoleAssignmentStore roleStore) {
      this.roleStore = Objects.requireNonNull(roleStore, "roleStore must not be null");
      return this;
    }

    /**
     * @param signInPaths the sign-in path policies the ceremony service throttles with - the
     *                    same instance, so the bootstrap judges the account gate the ceremonies
     *                    ask; non-null; required
     * @return this builder
     */
    public Builder signInPaths(SignInPathPolicies signInPaths) {
      this.signInPaths = Objects.requireNonNull(signInPaths, "signInPaths must not be null");
      return this;
    }

    /**
     * @param assurances the store of the session assurances; non-null; optional (the Vaadin
     *                   bootstrap falls back to the published or an in-memory store)
     * @return this builder
     */
    public Builder assurances(AuthenticationAssuranceStore assurances) {
      this.assurances = Objects.requireNonNull(assurances, "assurances must not be null");
      return this;
    }

    /**
     * @param totpCredentials the TOTP credential store, when TOTP counts as a second factor;
     *                        non-null; optional
     * @return this builder
     */
    public Builder totpCredentials(TotpCredentialStore totpCredentials) {
      this.totpCredentials = Objects.requireNonNull(totpCredentials,
          "totpCredentials must not be null");
      return this;
    }

    /**
     * Names the store of the recovery codes (RF05), the instance the
     * {@code DefaultRecoveryCodeService} works on, so that the bootstrap reports a store that
     * loses the codes with the process ({@code webauthn/in-memory-store}, refused in
     * {@code STRICT}). The bundle does not use the store otherwise.
     *
     * @param recoveryCodes the recovery-code store; non-null; optional
     * @return this builder
     * @since 00.86.00
     */
    public Builder recoveryCodes(SingleUseTokenStore<RecoveryCodeRecord> recoveryCodes) {
      this.recoveryCodes = Objects.requireNonNull(recoveryCodes,
          "recoveryCodes must not be null");
      return this;
    }

    /**
     * @param nextUpdate the {@code nextUpdate} of the loaded FIDO Metadata Service BLOB;
     *                   non-null; optional
     * @return this builder
     */
    public Builder metadataNextUpdate(Instant nextUpdate) {
      this.metadataNextUpdate = Objects.requireNonNull(nextUpdate, "nextUpdate must not be null");
      return this;
    }

    /**
     * @param sender the sender of the account notifications (open point 16); non-null;
     *               optional
     * @return this builder
     */
    public Builder notificationSender(JCustosNotificationSender sender) {
      this.notificationSender = Objects.requireNonNull(sender, "sender must not be null");
      return this;
    }

    /**
     * @return the bundle
     * @throws IllegalStateException when the evaluator, the ceremony service, a store or the
     *                               sign-in path policies are missing
     */
    public WebAuthnServices build() {
      requirePresent(evaluator, "evaluator");
      requirePresent(ceremonies, "ceremonies");
      requirePresent(credentials, "credentials");
      requirePresent(accountStates, "accountStates");
      requirePresent(roleStore, "roleStore");
      requirePresent(signInPaths, "signInPaths");
      return new WebAuthnServices(this);
    }

    private static void requirePresent(Object part, String name) {
      if (part == null) {
        throw new IllegalStateException("WebAuthnServices needs " + name);
      }
    }
  }
}
