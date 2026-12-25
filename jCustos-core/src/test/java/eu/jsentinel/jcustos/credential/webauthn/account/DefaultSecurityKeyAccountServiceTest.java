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
package eu.jsentinel.jcustos.credential.webauthn.account;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecurityKeyRequirementTracker;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4c, core (00.86.00; Architecture-WebAuthn 4.5, 5.1, 5.6): the holder lists, renames and
 * removes the own keys; the last key of a requirement is refused; a removal that leaves the
 * account short starts the replacement period. Real in-memory stores, the real requirement
 * tracker behind the version-raising role store and the real step-up service. No mocks; the one
 * failing store is a JDK dynamic proxy.
 */
@DisplayName("S4c - SecurityKeyAccountService")
class DefaultSecurityKeyAccountServiceTest {

  static final String RP_ID = "login.example.com";
  static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final SubjectId ALICE = SubjectId.of("alice");
  static final SubjectId BOB = SubjectId.of("bob");
  static final SessionId SESSION = new SessionId("session-alice-1");

  /** Hardware requirement: two attested keys of the allow list (WebAuthn-2..5). */
  static final RoleName OFFICE = new RoleName("office");
  /** Second-factor requirement: one key or TOTP (TOTP-1 a). */
  static final RoleName FINANCE = new RoleName("finance");
  /** Requirement of three keys of any class. */
  static final RoleName VAULT = new RoleName("vault");
  /** Optional rule. */
  static final RoleName EDITOR = new RoleName("editor");
  /** Passwordless only: cannot be merged with the second-factor rule of OFFICE. */
  static final RoleName KIOSK = new RoleName("kiosk");
  static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");

  final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  final CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
      List.of(RoleSecurityKeyRule.required(OFFICE, Set.of(NITROKEY)),
          RoleSecurityKeyRule.requiredSecondFactor(FINANCE),
          RoleSecurityKeyRule.requiredSecondFactor(VAULT).withMinimumKeys(3),
          RoleSecurityKeyRule.optional(EDITOR),
          RoleSecurityKeyRule.optional(KIOSK).withMode(SecurityKeyMode.PASSWORDLESS))));
  final InMemoryRoleAssignmentStore plainRoles = new InMemoryRoleAssignmentStore();
  final VersionBumpingRoleAssignmentStore roles =
      new VersionBumpingRoleAssignmentStore(plainRoles, new InMemoryJCustosVersionStore());
  final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
  final InMemorySecurityKeyAccountStateStore accountStates =
      new InMemorySecurityKeyAccountStateStore();
  final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit, clock);
  final List<String> changes = new ArrayList<>();
  final DefaultSecurityKeyAccountService service = new DefaultSecurityKeyAccountService(keys,
      accountStates, evaluator, roles, stepUp, RP_ID)
      .withHierarchy(NoopRoleHierarchy.INSTANCE)
      .withClock(clock)
      .withAudit(audit)
      .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause));

  private int keyCounter;

  DefaultSecurityKeyAccountServiceTest() {
    roles.addListener(new SecurityKeyRequirementTracker(evaluator, accountStates,
        new StoreSecondFactorInventorySource(keys, RP_ID), RP_ID, audit, clock,
        new SecureRandom(), NoopRoleHierarchy.INSTANCE));
  }

  // ---------------------------------------------------------------------------------------
  // fixture

  void grant(SubjectId subject, RoleName... granted) {
    roles.setRoles(new RoleAssignmentKey(TENANT, subject), Set.of(granted));
  }

  UserHandle handle(SubjectId subject) {
    return accountStates.find(TENANT, subject, RP_ID).map(SecurityKeyAccountState::userHandle)
        .orElseGet(() -> accountStates.createIfAbsent(SecurityKeyAccountState.initial(TENANT,
            subject, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow().userHandle());
  }

  WebAuthnCredentialRecord hardwareKey(SubjectId subject) {
    return register(subject, false, Optional.of(NITROKEY), AttestationTrust.TRUSTED_ANCHOR);
  }

  WebAuthnCredentialRecord syncedPasskey(SubjectId subject) {
    return register(subject, true, Optional.empty(), AttestationTrust.NONE);
  }

  WebAuthnCredentialRecord register(SubjectId subject, boolean backupEligible,
                                    Optional<UUID> aaguid, AttestationTrust trust) {
    int number = ++keyCounter;
    byte[] id = (subject.value() + "-credential-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    WebAuthnCredentialRecord key = new WebAuthnCredentialRecord(TENANT, subject, RP_ID,
        new CredentialId(id), handle(subject), publicKey, 0, aaguid, Set.of(KeyTransport.USB),
        "packed", trust, Optional.of(true), true, backupEligible, false, "key " + number,
        KeyStatus.ACTIVE, clock.instant(), Optional.empty(), 0L);
    clock.advance(Duration.ofSeconds(1));
    return keys.add(key).getOrThrow();
  }

  void proveKey() {
    assurances.recordProof(SESSION, TENANT, ALICE,
        AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
  }

  void provePassword() {
    assurances.recordProof(SESSION, TENANT, ALICE,
        AuthenticationProof.password(clock.instant()), clock.instant()).getOrThrow();
  }

  Optional<SecurityKeyAccountState> state() {
    return accountStates.find(TENANT, ALICE, RP_ID);
  }

  <E extends AuditEvent> List<E> audited(Class<E> type) {
    return audit.events.stream().filter(type::isInstance).map(type::cast).toList();
  }

  static <T> T success(Result<T, KeyChangeError> result) {
    if (result instanceof Result.Failure<T, KeyChangeError> failure) {
      throw new AssertionError("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }

  static <T> KeyChangeError failure(Result<T, KeyChangeError> result) {
    if (result instanceof Result.Failure<T, KeyChangeError> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a failure, got " + result.getOrThrow());
  }

  // ---------------------------------------------------------------------------------------

  @Nested
  @DisplayName("myKeys")
  class List_ {

    @Test
    @DisplayName("lists the keys oldest first, marks which count for the rule, rates the account")
    void listsKeysAndStatus() {
      grant(ALICE, OFFICE);
      WebAuthnCredentialRecord hardware = hardwareKey(ALICE);
      WebAuthnCredentialRecord synced = syncedPasskey(ALICE);
      hardwareKey(BOB);

      AccountKeys mine = success(service.myKeys(TENANT, ALICE));

      assertEquals(List.of(hardware.credentialId(), synced.credentialId()),
          mine.keys().stream().map(SecurityKeySummary::credentialId).toList(),
          "only alice's keys, oldest first");
      assertTrue(mine.keys().get(0).countsForRule(), "an attested Nitrokey counts");
      assertTrue(mine.keys().get(0).deviceBound());
      assertEquals(Optional.of(NITROKEY), mine.keys().get(0).aaguid());
      assertFalse(mine.keys().get(1).countsForRule(), "a synced passkey does not count");
      assertFalse(mine.keys().get(1).deviceBound());
      assertEquals(1, mine.compliantKeys());
      assertTrue(mine.rule().orElseThrow().isHardwareRequirement());
      AccountKeyStatus.UnderProvisioned status = assertInstanceOf(
          AccountKeyStatus.UnderProvisioned.class, mine.status().orElseThrow());
      assertEquals(1, status.active());
      assertEquals(2, status.minimum());
      assertEquals(T0.plus(SecurityKeyPolicy.DEFAULT_ENROLMENT_GRACE_PERIOD), status.deadline(),
          "the deadline the tracker recorded at the grant");
      assertEquals(1, mine.keysStillNeeded(), "the second key is still missing");
      assertTrue(mine.mayAddKeys());
    }

    @Test
    @DisplayName("a met requirement needs no further key")
    void satisfiedAccount_needsNothing() {
      grant(ALICE, OFFICE);
      hardwareKey(ALICE);
      hardwareKey(ALICE);

      AccountKeys mine = success(service.myKeys(TENANT, ALICE));

      assertInstanceOf(AccountKeyStatus.Satisfied.class, mine.status().orElseThrow());
      assertEquals(0, mine.keysStillNeeded());
    }

    @Test
    @DisplayName("an undecidable rule shows the keys, counts none and offers nothing")
    void policyConflict_failsClosed() {
      grant(ALICE, OFFICE, KIOSK);
      hardwareKey(ALICE);

      AccountKeys mine = success(service.myKeys(TENANT, ALICE));

      assertEquals(1, mine.keys().size());
      assertFalse(mine.keys().getFirst().countsForRule());
      assertEquals(Optional.empty(), mine.rule());
      assertEquals(Optional.empty(), mine.status());
      assertFalse(mine.mayAddKeys());
      assertEquals(0, mine.keysStillNeeded());
    }

    @Test
    @DisplayName("a failing key store answers Unavailable")
    void failingStore_isUnavailable() {
      DefaultSecurityKeyAccountService broken = new DefaultSecurityKeyAccountService(
          failing(keys), accountStates, evaluator, roles, stepUp, RP_ID).withAudit(audit);

      assertInstanceOf(KeyChangeError.Unavailable.class,
          failure(broken.myKeys(TENANT, ALICE)));
    }
  }

  @Nested
  @DisplayName("rename")
  class Rename {

    @Test
    @DisplayName("stores the normalised label by compare-and-set")
    void renamesTheKey() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);

      SecurityKeySummary renamed = success(service.rename(TENANT, ALICE, key.credentialId(),
          "  Nitrokey 3 – Schlüsselbund  "));

      assertEquals("Nitrokey 3 – Schlüsselbund", renamed.label());
      WebAuthnCredentialRecord stored = keys.find(TENANT, RP_ID, key.credentialId()).orElseThrow();
      assertEquals("Nitrokey 3 – Schlüsselbund", stored.label());
      assertEquals(key.version() + 1, stored.version());
      assertTrue(renamed.countsForRule(), "the optional rule accepts any authenticator");
    }

    @Test
    @DisplayName("a blank, overlong or control-character label is refused and changes nothing")
    void invalidLabel_isRefused() {
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);

      assertInstanceOf(KeyChangeError.InvalidLabel.class,
          failure(service.rename(TENANT, ALICE, key.credentialId(), "   ")));
      assertInstanceOf(KeyChangeError.InvalidLabel.class,
          failure(service.rename(TENANT, ALICE, key.credentialId(), "x".repeat(65))));
      assertInstanceOf(KeyChangeError.InvalidLabel.class,
          failure(service.rename(TENANT, ALICE, key.credentialId(), "line\nbreak")));
      assertEquals(key.label(), keys.find(TENANT, RP_ID, key.credentialId()).orElseThrow().label());
    }

    @Test
    @DisplayName("the key of another account is not found and keeps its label (CWE-639)")
    void foreignKey_isNotFound() {
      WebAuthnCredentialRecord bobs = hardwareKey(BOB);

      assertInstanceOf(KeyChangeError.KeyNotFound.class,
          failure(service.rename(TENANT, ALICE, bobs.credentialId(), "mine now")));
      assertEquals(bobs.label(), keys.find(TENANT, RP_ID, bobs.credentialId()).orElseThrow().label());
    }
  }

  @Nested
  @DisplayName("remove")
  class Remove {

    @Test
    @DisplayName("one of two hardware keys: removed, audited, replacement period started (5.6)")
    void oneOfTwoKeys_startsTheReplacementPeriod() {
      grant(ALICE, OFFICE);
      WebAuthnCredentialRecord first = hardwareKey(ALICE);
      hardwareKey(ALICE);
      assertTrue(state().orElseThrow().enrolmentDeadline().isPresent());
      clock.advance(Duration.ofDays(30));
      proveKey();

      KeyRemoved removed = success(service.remove(TENANT, ALICE, first.credentialId(), SESSION));

      assertEquals(first.credentialId(), removed.removed().credentialId());
      assertTrue(keys.find(TENANT, RP_ID, first.credentialId()).isEmpty());
      Instant expected = clock.instant().plus(SecurityKeyPolicy.DEFAULT_ENROLMENT_GRACE_PERIOD);
      assertEquals(Optional.of(expected), removed.replacementDeadline(),
          "now + enrolmentGracePeriod - not the expired deadline of the first enrolment");
      SecurityKeyAccountState state = state().orElseThrow();
      assertEquals(Optional.of(expected), state.enrolmentDeadline());
      assertEquals(Optional.of(T0), state.requirementSince(), "since is kept");
      AccountKeyStatus.UnderProvisioned after = assertInstanceOf(
          AccountKeyStatus.UnderProvisioned.class, removed.statusAfter().orElseThrow());
      assertEquals(1, after.active());
      assertEquals(expected, after.deadline());
      SecurityKeyRemoved event = audited(SecurityKeyRemoved.class).getFirst();
      assertEquals("alice", event.subjectId());
      assertEquals("alice", event.actor());
      assertEquals(first.keyRef(), event.keyRef());
      assertEquals(SessionRef.of(SESSION.value()), event.sessionRef());
      assertEquals(List.of("alice:" + CredentialChangeListener.Cause.SECURITY_KEY_REMOVED),
          changes);
    }

    @Test
    @DisplayName("the last hardware key is refused, before any proof is asked, and stays")
    void lastHardwareKey_isRefused() {
      grant(ALICE, OFFICE);
      WebAuthnCredentialRecord first = hardwareKey(ALICE);
      WebAuthnCredentialRecord second = hardwareKey(ALICE);
      proveKey();
      success(service.remove(TENANT, ALICE, first.credentialId(), SESSION));
      audit.events.clear();
      changes.clear();

      KeyChangeError.LastRequiredKey refused = assertInstanceOf(
          KeyChangeError.LastRequiredKey.class,
          failure(service.remove(TENANT, ALICE, second.credentialId(), SESSION)));

      assertEquals(1, refused.compliantActive());
      assertEquals(2, refused.minimum());
      assertEquals("webauthn/last-required-key", refused.code());
      assertTrue(keys.find(TENANT, RP_ID, second.credentialId()).isPresent());
      assertTrue(audited(SecurityKeyRemoved.class).isEmpty());
      assertTrue(changes.isEmpty());
    }

    @Test
    @DisplayName("the last key of a second-factor requirement is refused as well")
    void lastKeyOfSecondFactorRequirement_isRefused() {
      grant(ALICE, FINANCE);
      WebAuthnCredentialRecord only = syncedPasskey(ALICE);
      proveKey();

      assertInstanceOf(KeyChangeError.LastRequiredKey.class,
          failure(service.remove(TENANT, ALICE, only.credentialId(), SESSION)));
      assertTrue(keys.find(TENANT, RP_ID, only.credentialId()).isPresent());
    }

    @Test
    @DisplayName("a synced passkey next to the last Nitrokey does not make the Nitrokey removable")
    void lastCompliantKeyBesideANonCompliantOne_isRefused() {
      grant(ALICE, OFFICE);
      WebAuthnCredentialRecord nitrokey = hardwareKey(ALICE);
      WebAuthnCredentialRecord synced = syncedPasskey(ALICE);
      proveKey();

      assertInstanceOf(KeyChangeError.LastRequiredKey.class,
          failure(service.remove(TENANT, ALICE, nitrokey.credentialId(), SESSION)));

      KeyRemoved removed = success(service.remove(TENANT, ALICE, synced.credentialId(), SESSION));
      assertFalse(removed.removed().countsForRule());
      assertEquals(Optional.empty(), removed.replacementDeadline(),
          "a key that never counted starts no period");
    }

    @Test
    @DisplayName("an account already short of its rule keeps its running deadline")
    void runningDeadline_isNotExtended() {
      grant(ALICE, VAULT);
      Instant deadline = state().orElseThrow().enrolmentDeadline().orElseThrow();
      WebAuthnCredentialRecord first = syncedPasskey(ALICE);
      syncedPasskey(ALICE);
      clock.advance(Duration.ofDays(2));
      proveKey();

      KeyRemoved removed = success(service.remove(TENANT, ALICE, first.credentialId(), SESSION));

      assertEquals(Optional.empty(), removed.replacementDeadline());
      assertEquals(Optional.of(deadline), state().orElseThrow().enrolmentDeadline());
      assertInstanceOf(AccountKeyStatus.UnderProvisioned.class,
          removed.statusAfter().orElseThrow());
    }

    @Test
    @DisplayName("without a fresh second factor nothing is removed; the password alone is not enough")
    void passwordOnly_needsAFreshProof() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);
      provePassword();

      KeyChangeError.FreshProofRequired refused = assertInstanceOf(
          KeyChangeError.FreshProofRequired.class,
          failure(service.remove(TENANT, ALICE, key.credentialId(), SESSION)));

      assertEquals(DefaultSecurityKeyAccountService.DEFAULT_REMOVAL_PROOF, refused.requirement());
      assertTrue(keys.find(TENANT, RP_ID, key.credentialId()).isPresent());
      assertTrue(audited(SecurityKeyRemoved.class).isEmpty());
    }

    @Test
    @DisplayName("a key proof older than five minutes is no longer fresh")
    void staleProof_needsAFreshOne() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);
      proveKey();
      clock.advance(StepUpRequirement.DEFAULT_MAX_AGE.plusSeconds(1));

      assertInstanceOf(KeyChangeError.FreshProofRequired.class,
          failure(service.remove(TENANT, ALICE, key.credentialId(), SESSION)));
    }

    @Test
    @DisplayName("confirmFreshProof records the step-up; the removal then succeeds")
    void confirmFreshProof_admitsTheRemoval() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);
      provePassword();

      StepUpCheck check = success(service.confirmFreshProof(SESSION, TENANT, ALICE,
          AuthenticationProof.syncedPasskey(clock.instant(), true)));

      assertInstanceOf(StepUpCheck.Satisfied.class, check);
      assertEquals(1, audited(StepUpSatisfied.class).size());
      KeyRemoved removed = success(service.remove(TENANT, ALICE, key.credentialId(), SESSION));
      assertEquals(Optional.empty(), removed.replacementDeadline(), "an optional rule has none");
      assertInstanceOf(AccountKeyStatus.NotRequired.class, removed.statusAfter().orElseThrow());
    }

    @Test
    @DisplayName("a recovery code proves a lost key's holder (5.6, optional rule)")
    void recoveryCodeProof_admitsTheRemoval() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord lost = syncedPasskey(ALICE);
      provePassword();
      assurances.recordProof(SESSION, TENANT, ALICE,
          AuthenticationProof.recoveryCode(clock.instant()), clock.instant()).getOrThrow();

      success(service.remove(TENANT, ALICE, lost.credentialId(), SESSION));

      assertTrue(keys.listFor(TENANT, ALICE, RP_ID).isEmpty());
    }

    @Test
    @DisplayName("the last active key of a passwordless account is refused")
    void lastKeyOfPasswordlessAccount_isRefused() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);
      SecurityKeyAccountState state = state().orElseThrow();
      accountStates.update(state, state.withPasswordSignInDisabled(true)).getOrThrow();
      proveKey();

      assertInstanceOf(KeyChangeError.LastPasswordlessKey.class,
          failure(service.remove(TENANT, ALICE, key.credentialId(), SESSION)));
      assertTrue(keys.find(TENANT, RP_ID, key.credentialId()).isPresent());
    }

    @Test
    @DisplayName("the key of another account is not found and stays (CWE-639)")
    void foreignKey_isNotFound() {
      WebAuthnCredentialRecord bobs = hardwareKey(BOB);
      proveKey();

      assertInstanceOf(KeyChangeError.KeyNotFound.class,
          failure(service.remove(TENANT, ALICE, bobs.credentialId(), SESSION)));
      assertTrue(keys.find(TENANT, RP_ID, bobs.credentialId()).isPresent());
    }

    @Test
    @DisplayName("an undecidable rule refuses the removal (fail closed)")
    void policyConflict_refusesTheRemoval() {
      grant(ALICE, OFFICE, KIOSK);
      WebAuthnCredentialRecord first = hardwareKey(ALICE);
      hardwareKey(ALICE);
      proveKey();

      assertInstanceOf(KeyChangeError.Unavailable.class,
          failure(service.remove(TENANT, ALICE, first.credentialId(), SESSION)));
      assertEquals(2, keys.listFor(TENANT, ALICE, RP_ID).size());
    }

    @Test
    @DisplayName("two parallel removals of both hardware keys leave exactly one key")
    void parallelRemovals_keepTheLastKey() throws Exception {
      grant(ALICE, OFFICE);
      WebAuthnCredentialRecord first = hardwareKey(ALICE);
      WebAuthnCredentialRecord second = hardwareKey(ALICE);
      proveKey();
      CountDownLatch start = new CountDownLatch(1);
      ExecutorService pool = Executors.newFixedThreadPool(2);
      try {
        List<Callable<Result<KeyRemoved, KeyChangeError>>> calls = List.of(
            () -> {
              start.await();
              return service.remove(TENANT, ALICE, first.credentialId(), SESSION);
            },
            () -> {
              start.await();
              return service.remove(TENANT, ALICE, second.credentialId(), SESSION);
            });
        List<Future<Result<KeyRemoved, KeyChangeError>>> futures = new ArrayList<>();
        for (Callable<Result<KeyRemoved, KeyChangeError>> call : calls) {
          futures.add(pool.submit(call));
        }
        start.countDown();
        int removed = 0;
        for (Future<Result<KeyRemoved, KeyChangeError>> future : futures) {
          Result<KeyRemoved, KeyChangeError> result = future.get();
          if (result.isSuccess()) {
            removed++;
          } else {
            assertInstanceOf(KeyChangeError.LastRequiredKey.class, failure(result));
          }
        }
        assertEquals(1, removed, "exactly one of the two removals wins");
      } finally {
        pool.shutdownNow();
      }
      assertEquals(1, keys.listFor(TENANT, ALICE, RP_ID).size());
    }

    @Test
    @DisplayName("a failing listener and a failing audit sink never fail the removal")
    void failingListener_doesNotFailTheRemoval() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);
      proveKey();
      DefaultSecurityKeyAccountService throwing = service
          .withChangeListener((username, cause, at) -> {
            throw new IllegalStateException("listener down");
          })
          .withAudit(new JCustosAuditService() {
            @Override
            public void publish(AuditEvent event) {
              throw new IllegalStateException("sink down");
            }

            @Override
            public List<AuditEvent> query(AuditQuery query) {
              return List.of();
            }
          });

      success(throwing.remove(TENANT, ALICE, key.credentialId(), SESSION));
      assertTrue(keys.listFor(TENANT, ALICE, RP_ID).isEmpty());
    }

    @Test
    @DisplayName("a failing key store answers Unavailable and removes nothing")
    void failingStore_isUnavailable() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);
      proveKey();
      DefaultSecurityKeyAccountService broken = new DefaultSecurityKeyAccountService(
          failing(keys), accountStates, evaluator, roles, stepUp, RP_ID).withAudit(audit);

      assertInstanceOf(KeyChangeError.Unavailable.class,
          failure(broken.remove(TENANT, ALICE, key.credentialId(), SESSION)));
      assertTrue(keys.find(TENANT, RP_ID, key.credentialId()).isPresent());
    }
  }

  @Nested
  @DisplayName("configuration")
  class Configuration {

    @Test
    @DisplayName("a removal proof that accepts the password or a federated sign-in is refused")
    void passwordRemovalProof_isRefused() {
      assertThrows(IllegalArgumentException.class, () -> service.withRemovalProof(
          new StepUpRequirement(Duration.ofMinutes(5),
              EnumSet.of(ProofMethod.PASSWORD, ProofMethod.SECURITY_KEY), false, "too weak")));
      assertThrows(IllegalArgumentException.class, () -> service.withRemovalProof(
          new StepUpRequirement(Duration.ofMinutes(5), EnumSet.of(ProofMethod.FEDERATED), false,
              "too weak")));
      assertEquals(StepUpRequirement.securityKey(Duration.ofMinutes(2)),
          service.withRemovalProof(StepUpRequirement.securityKey(Duration.ofMinutes(2)))
              .removalProof());
    }

    @Test
    @DisplayName("a blank RP ID is refused")
    void blankRpId_isRefused() {
      assertThrows(IllegalArgumentException.class, () -> new DefaultSecurityKeyAccountService(
          keys, accountStates, evaluator, roles, stepUp, " "));
    }

    @Test
    @DisplayName("summaries and errors never print a credential id or a label")
    void toStrings_holdNoIdentifiers() {
      WebAuthnCredentialRecord key = syncedPasskey(ALICE);
      SecurityKeySummary summary = SecurityKeySummary.of(key, true);
      String printed = summary.toString();
      assertFalse(printed.contains(key.credentialId().toBase64Url()));
      assertFalse(printed.contains(key.label()));
      assertTrue(printed.contains(key.keyRef()));
    }
  }

  /** A key store whose every call fails - a JDK dynamic proxy, no mock framework. */
  static WebAuthnCredentialStore failing(WebAuthnCredentialStore delegate) {
    return (WebAuthnCredentialStore) Proxy.newProxyInstance(
        WebAuthnCredentialStore.class.getClassLoader(),
        new Class<?>[]{WebAuthnCredentialStore.class},
        (proxy, method, args) -> {
          if (method.getDeclaringClass() == Object.class) {
            try {
              return method.invoke(delegate, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          }
          throw new IllegalStateException("store down");
        });
  }

  @Nested
  @DisplayName("SC004 - self-service after the enrolment period")
  class OverdueSelfService {

    @Test
    @DisplayName("never enrolled, period ended: no key may be added from the account page")
    void neverEnrolled_afterThePeriod_mayNotAddKeys() {
      grant(ALICE, OFFICE);
      assertTrue(success(service.myKeys(TENANT, ALICE)).mayAddKeys(), "during the period");

      clock.advance(SecurityKeyPolicy.DEFAULT_ENROLMENT_GRACE_PERIOD.plusDays(1));
      AccountKeys page = success(service.myKeys(TENANT, ALICE));

      assertEquals(new AccountKeyStatus.EnrolmentOverdue(0, 2), page.status().orElseThrow());
      assertFalse(page.mayAddKeys(), "only an enrolment link registers the first key");
      assertFalse(page.overdueWithKeys());
    }

    @Test
    @DisplayName("one of two keys, period ended: the replacement may still be added")
    void underProvisioned_afterThePeriod_mayAddKeys() {
      grant(ALICE, OFFICE);
      hardwareKey(ALICE);
      clock.advance(SecurityKeyPolicy.DEFAULT_ENROLMENT_GRACE_PERIOD.plusDays(1));

      AccountKeys page = success(service.myKeys(TENANT, ALICE));

      assertEquals(new AccountKeyStatus.EnrolmentOverdue(1, 2), page.status().orElseThrow());
      assertTrue(page.mayAddKeys());
      assertTrue(page.overdueWithKeys());
    }

    @Test
    @DisplayName("no deadline recorded: read as overdue and closed (fail closed)")
    void noDeadline_mayNotAddKeys() {
      plainRoles.setRoles(new RoleAssignmentKey(TENANT, BOB), Set.of(FINANCE));
      AccountKeys page = success(service.myKeys(TENANT, BOB));

      assertInstanceOf(AccountKeyStatus.EnrolmentOverdue.class, page.status().orElseThrow());
      assertFalse(page.mayAddKeys());
    }

    @Test
    @DisplayName("no requirement: keys may be added as before")
    void optionalRule_mayAddKeys() {
      grant(ALICE, EDITOR);
      clock.advance(Duration.ofDays(30));

      assertTrue(success(service.myKeys(TENANT, ALICE)).mayAddKeys());
    }
  }
}
