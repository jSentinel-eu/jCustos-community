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
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.TotpVerifier;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Real in-memory wiring of the S5c parts for the tests of this package: role store behind the
 * version-raising decorator, the requirement tracker, the withholding service and the stores
 * they read. No mocks.
 */
final class RequirementFixture {

  static final String RP_ID = "login.example.com";
  static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final SubjectId ALICE = SubjectId.of("alice");
  static final RoleAssignmentKey ALICE_ROLES = new RoleAssignmentKey(TENANT, ALICE);
  static final SessionId SESSION = new SessionId("session-alice-1");

  /** Hardware requirement: two attested keys of the allow list (WebAuthn-2..5). */
  static final RoleName OFFICE = new RoleName("office");
  /** Second-factor requirement: a key or TOTP (TOTP-1 a). */
  static final RoleName FINANCE = new RoleName("finance");
  /** Optional rule: no requirement. */
  static final RoleName EDITOR = new RoleName("editor");
  /** Passwordless only: cannot be merged with the second-factor rule of OFFICE. */
  static final RoleName KIOSK = new RoleName("kiosk");
  /** No rule of its own; implies OFFICE under {@link #ADMIN_IMPLIES_OFFICE}. */
  static final RoleName ADMIN = new RoleName("admin");
  /** {@code admin} implies {@code office}: the requirement of OFFICE is reached through ADMIN. */
  static final RoleHierarchy ADMIN_IMPLIES_OFFICE = StaticRoleHierarchy.builder()
      .role(ADMIN).inheritsFrom(OFFICE).build();
  static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");
  static final UUID OTHER_MODEL = UUID.fromString("ee882879-721c-4913-9775-3dfcce97072a");

  final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  final CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
      List.of(RoleSecurityKeyRule.required(OFFICE, Set.of(NITROKEY)),
          RoleSecurityKeyRule.requiredSecondFactor(FINANCE),
          RoleSecurityKeyRule.optional(EDITOR),
          RoleSecurityKeyRule.optional(KIOSK).withMode(SecurityKeyMode.PASSWORDLESS))));
  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  final InMemoryRoleAssignmentStore plainRoles = new InMemoryRoleAssignmentStore();
  final VersionBumpingRoleAssignmentStore roles =
      new VersionBumpingRoleAssignmentStore(plainRoles, versions);
  final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
  final InMemoryTotpCredentialStore totp = new InMemoryTotpCredentialStore();
  final InMemorySecurityKeyAccountStateStore accountStates =
      new InMemorySecurityKeyAccountStateStore();
  final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  final StoreSecondFactorInventorySource inventory =
      new StoreSecondFactorInventorySource(keys, RP_ID, totp);
  final RoleHierarchy hierarchy;
  final SecurityKeyRequirementTracker tracker;
  final RoleWithholdingService withholding;

  private int keyCounter;

  /** Wiring without role inheritance. */
  RequirementFixture() {
    this(NoopRoleHierarchy.INSTANCE);
  }

  /** Wiring with the given role hierarchy for the tracker and the withholding. */
  RequirementFixture(RoleHierarchy hierarchy) {
    this.hierarchy = hierarchy;
    this.tracker = new SecurityKeyRequirementTracker(evaluator, accountStates, inventory, RP_ID,
        audit, clock, new SecureRandom(), hierarchy);
    this.withholding = new RoleWithholdingService(evaluator, accountStates, inventory,
        assurances, RP_ID, audit, clock, hierarchy);
    roles.addListener(tracker);
  }

  /** Removes one of alice's keys, as a lost key is removed (Architecture 5.6). */
  void removeKey(WebAuthnCredentialRecord key) {
    keys.remove(TENANT, ALICE, RP_ID, key.credentialId(), 0).getOrThrow();
  }

  /** The account's user handle, creating the account state when needed. */
  UserHandle handle() {
    return accountStates.find(TENANT, ALICE, RP_ID).map(SecurityKeyAccountState::userHandle)
        .orElseGet(() -> accountStates.createIfAbsent(SecurityKeyAccountState.initial(TENANT,
            ALICE, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow().userHandle());
  }

  /** Registers an attested, device-bound Nitrokey for alice. */
  WebAuthnCredentialRecord registerHardwareKey() {
    return register(false, Optional.of(NITROKEY), AttestationTrust.TRUSTED_ANCHOR);
  }

  /** Registers a synchronised passkey (BE = 1) for alice. */
  WebAuthnCredentialRecord registerSyncedPasskey() {
    return register(true, Optional.empty(), AttestationTrust.NONE);
  }

  WebAuthnCredentialRecord register(boolean backupEligible, Optional<UUID> aaguid,
                                    AttestationTrust trust) {
    return keys.add(key(++keyCounter, backupEligible, aaguid, trust, KeyStatus.ACTIVE))
        .getOrThrow();
  }

  WebAuthnCredentialRecord key(int number, boolean backupEligible, Optional<UUID> aaguid,
                               AttestationTrust trust, KeyStatus status) {
    byte[] id = ("credential-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    return new WebAuthnCredentialRecord(TENANT, ALICE, RP_ID, new CredentialId(id), handle(),
        publicKey, 0, aaguid, Set.of(KeyTransport.USB), "packed", trust, Optional.of(true), true,
        backupEligible, false, "key " + number, status, clock.instant(), Optional.empty(), 0L);
  }

  /** Signs alice in with her password: the first proof of the session. */
  AuthenticationAssurance signInWithPassword() {
    return assurances.recordProof(SESSION, TENANT, ALICE,
        AuthenticationProof.password(clock.instant()), clock.instant()).getOrThrow();
  }

  /** Records a device-bound key proof with user verification. */
  AuthenticationAssurance proveHardwareKey() {
    return assurances.recordProof(SESSION, TENANT, ALICE,
        AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
  }

  /** Activates a TOTP credential for alice; the sealed secret is a fixed stand-in. */
  void activateTotp() {
    byte[] nonce = new byte[AesGcmTotpSecretCipher.NONCE_BYTES];
    Arrays.fill(nonce, (byte) 7);
    byte[] ciphertext = new byte[36];
    Arrays.fill(ciphertext, (byte) 0x3c);
    totp.activate(TotpCredentialRecord.activated(TENANT, ALICE, new TotpCredentialId("totp-1"),
        TotpParameters.DEFAULT, new EncryptedSecret("fixture-key", nonce, ciphertext),
        TotpVerifier.NO_ACCEPTED_STEP, clock.instant())).getOrThrow();
  }

  Optional<AuthenticationAssurance> assurance() {
    return assurances.find(SESSION);
  }

  Optional<SecurityKeyAccountState> accountState() {
    return accountStates.find(TENANT, ALICE, RP_ID);
  }

  <E extends AuditEvent> List<E> audited(Class<E> type) {
    return audit.events.stream().filter(type::isInstance).map(type::cast).toList();
  }
}
