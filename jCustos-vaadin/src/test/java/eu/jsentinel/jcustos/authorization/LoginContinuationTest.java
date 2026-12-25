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
package eu.jsentinel.jcustos.authorization;

import com.vaadin.flow.component.html.Div;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.TotpVerifier;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.HeldSecondFactors;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.charset.StandardCharsets;
import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * S4a (00.86.00): {@link LoginContinuation} - the answers of the neutral login hook and the
 * translation of the security-key policy into one. Table-driven over the real
 * {@link SecurityKeyPolicyEvaluator}; the inventory sources are fixed data or the real
 * {@link StoreSecondFactorInventorySource} over in-memory stores with synthetic accounts.
 *
 * <p>SC001 (00.87.00): an account that holds a second factor its merged rule does not accept is
 * refused, never let in with the password alone; only an account without any second factor
 * completes with the password (the enrolment case).</p>
 */
@DisplayName("S4a - LoginContinuation")
class LoginContinuationTest {

  private static final RoleName ADMIN = new RoleName("ADMIN");
  private static final RoleName EDITOR = new RoleName("EDITOR");
  private static final RoleName USER = new RoleName("USER");
  private static final RoleName PUBLISHER = new RoleName("PUBLISHER");
  private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");

  private static final SecurityKeyPolicyEvaluator EVALUATOR = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(
          RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY)),
          RoleSecurityKeyRule.requiredSecondFactor(EDITOR),
          RoleSecurityKeyRule.optional(USER),
          RoleSecurityKeyRule.requiredSecondFactor(PUBLISHER)
              .withMode(SecurityKeyMode.PASSWORDLESS))));

  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final String RP_ID = "login.example.test";
  private static final UUID OTHER_MODEL = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");
  private static final LoginContinuation HELD_NOT_ACCEPTED =
      LoginContinuation.refused(LoginContinuation.HELD_FACTOR_NOT_ACCEPTED);

  /** Fixed data: the account holds exactly what the inventory reports, nothing besides. */
  private record FixedInventory(SecondFactorInventory accepted, HeldSecondFactors held)
      implements SecondFactorInventorySource {

    @Override public SecondFactorInventory inventoryOf(TenantId tenant, SubjectId subject,
                                                       EffectiveSecurityKeyRule rule) {
      return accepted;
    }

    @Override public HeldSecondFactors heldFactors(TenantId tenant, SubjectId subject) {
      return held;
    }
  }

  private static SecondFactorInventorySource holding(int keys, boolean totp) {
    return new FixedInventory(new SecondFactorInventory(keys, totp),
        new HeldSecondFactors(keys, totp));
  }

  private static LoginContinuation asking(ProofMethod... factors) {
    return LoginContinuation.secondFactor(Div.class, Set.of(factors));
  }

  static Stream<Arguments> accounts() {
    LoginContinuation complete = LoginContinuation.complete();
    return Stream.of(
        // roles, keys, totp, expected answer
        // no role: the optional fallback of SecurityKeyPolicy.of - an enrolled factor is asked for
        Arguments.of(Set.of(), 2, true,
            asking(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(), 0, false, complete),
        Arguments.of(Set.of(ADMIN), 2, true, asking(ProofMethod.SECURITY_KEY)),
        Arguments.of(Set.of(ADMIN), 1, false, asking(ProofMethod.SECURITY_KEY)),
        // SC001: the hardware rule does not accept the TOTP credential the account holds - the
        // login is refused instead of dropping the factor (before 00.87.00: Complete)
        Arguments.of(Set.of(ADMIN), 0, true, HELD_NOT_ACCEPTED),
        // the enrolment case: no factor at all, the password completes
        Arguments.of(Set.of(ADMIN), 0, false, complete),
        Arguments.of(Set.of(EDITOR), 1, false,
            asking(ProofMethod.SECURITY_KEY, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(EDITOR), 0, true, asking(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(EDITOR), 3, true,
            asking(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(EDITOR), 0, false, complete),
        Arguments.of(Set.of(USER), 0, true, asking(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(USER), 0, false, complete),
        // the hardware requirement wins: no TOTP, no recovery codes
        Arguments.of(Set.of(ADMIN, EDITOR, USER), 2, true, asking(ProofMethod.SECURITY_KEY)),
        // SC001: a passwordless rule accepts no second factor after the password
        Arguments.of(Set.of(USER, PUBLISHER), 2, true, HELD_NOT_ACCEPTED),
        Arguments.of(Set.of(USER, PUBLISHER), 0, false, complete));
  }

  @ParameterizedTest(name = "{0} with {1} key(s), TOTP {2} -> {3}")
  @MethodSource("accounts")
  @DisplayName("the factors asked for are those the merged rule accepts and the account holds")
  void factorsFollowRuleAndInventory(Set<RoleName> roles, int keys, boolean totp,
                                     LoginContinuation expected) {
    LoginContinuation answer = LoginContinuation.forAccount(EVALUATOR, holding(keys, totp),
        TENANT, ALICE, roles, Div.class);

    assertEquals(expected, answer);
  }

  @Test
  @DisplayName("SC001: a passwordless-only rule refuses an account holding factors and completes the enrolment case")
  void passwordlessOnlyRule_refusesHeldFactors() {
    EffectiveSecurityKeyRule passwordless = new EffectiveSecurityKeyRule(Set.of(PUBLISHER),
        SecurityKeyRequirement.REQUIRED, SecurityKeyMode.PASSWORDLESS,
        new AcceptedKeyClass.AnyAuthenticator(), 1, true, true,
        EnumSet.allOf(SecondFactorKind.class), Set.of(PUBLISHER));

    assertEquals(HELD_NOT_ACCEPTED, LoginContinuation.forAccount(passwordless,
        new SecondFactorInventory(2, true), new HeldSecondFactors(2, true), Div.class));
    assertEquals(LoginContinuation.complete(), LoginContinuation.forAccount(passwordless,
        new SecondFactorInventory(0, false), HeldSecondFactors.none(), Div.class));
  }

  @Test
  @DisplayName("a disabled rule completes even when the account holds factors")
  void disabledRule_completes() {
    assertInstanceOf(LoginContinuation.Complete.class, LoginContinuation.forAccount(
        EffectiveSecurityKeyRule.disabled(Set.of()), new SecondFactorInventory(3, true),
        new HeldSecondFactors(3, true), Div.class));
  }

  @Test
  @SuppressWarnings("deprecation")
  @DisplayName("SC001: the deprecated overload without held factors fails closed instead of completing")
  void deprecatedOverload_failsClosed() {
    EffectiveSecurityKeyRule admin = EVALUATOR.effectiveRule(Set.of(ADMIN)).getOrThrow();

    assertEquals(HELD_NOT_ACCEPTED,
        LoginContinuation.forAccount(admin, new SecondFactorInventory(0, false), Div.class));
    assertEquals(asking(ProofMethod.SECURITY_KEY),
        LoginContinuation.forAccount(admin, new SecondFactorInventory(2, false), Div.class));
    assertEquals(LoginContinuation.complete(), LoginContinuation.forAccount(
        EffectiveSecurityKeyRule.disabled(Set.of()), new SecondFactorInventory(0, false),
        Div.class));
    assertThrows(NullPointerException.class, () -> LoginContinuation.forAccount(admin,
        new SecondFactorInventory(0, false), null, Div.class));
  }

  // ── SC001 with the real stores ──

  /** Synthetic accounts in the real in-memory stores. */
  private static final class Accounts {
    final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
    final InMemoryTotpCredentialStore totp = new InMemoryTotpCredentialStore();
    final StoreSecondFactorInventorySource source =
        new StoreSecondFactorInventorySource(keys, RP_ID, totp);
    private final SecureRandom random = new SecureRandom();
    private int keyNumber;

    /** An active TOTP credential; only its existence counts, the sealed secret is a stand-in. */
    SubjectId withTotp(String name) {
      SubjectId subject = SubjectId.of(name);
      byte[] nonce = new byte[AesGcmTotpSecretCipher.NONCE_BYTES];
      Arrays.fill(nonce, (byte) 7);
      byte[] ciphertext = new byte[36];
      Arrays.fill(ciphertext, (byte) 0x3c);
      totp.activate(TotpCredentialRecord.activated(TENANT, subject,
          new TotpCredentialId("totp-" + name), TotpParameters.DEFAULT,
          new EncryptedSecret("fixture-key", nonce, ciphertext), TotpVerifier.NO_ACCEPTED_STEP,
          Instant.now())).getOrThrow();
      return subject;
    }

    /** Active keys of one kind for a new account. */
    SubjectId withKeys(String name, int count, boolean backupEligible, Optional<UUID> aaguid,
                       AttestationTrust trust) {
      SubjectId subject = SubjectId.of(name);
      UserHandle handle = UserHandle.random(random);
      for (int i = 0; i < count; i++) {
        int number = ++keyNumber;
        byte[] publicKey = new byte[77];
        Arrays.fill(publicKey, (byte) number);
        keys.add(new WebAuthnCredentialRecord(TENANT, subject, RP_ID,
            new CredentialId(("credential-" + number).getBytes(StandardCharsets.US_ASCII)),
            handle, publicKey, 0, aaguid, Set.of(KeyTransport.USB), "packed", trust,
            Optional.of(true), true, backupEligible, false, "key " + number, KeyStatus.ACTIVE,
            Instant.now(), Optional.empty(), 0L)).getOrThrow();
      }
      return subject;
    }

    LoginContinuation answer(SubjectId subject, RoleName... roles) {
      return LoginContinuation.forAccount(EVALUATOR, source, TENANT, subject, Set.of(roles),
          Div.class);
    }
  }

  @Test
  @DisplayName("SC001: an account with TOTP that receives a hardware role is refused, not let in with the password")
  void totpAccountPromotedToHardwareRole_isRefused() {
    Accounts accounts = new Accounts();
    SubjectId alice = accounts.withTotp("alice");

    assertEquals(HELD_NOT_ACCEPTED, accounts.answer(alice, USER, ADMIN));
    assertNotEquals(LoginContinuation.complete(), accounts.answer(alice, ADMIN));
    // controls: without the hardware role the TOTP credential is asked for as before
    assertEquals(asking(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        accounts.answer(alice, USER));
    assertEquals(asking(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        accounts.answer(alice, USER, EDITOR));
  }

  @Test
  @DisplayName("SC001: keys the hardware rule no longer accepts (synced passkey, model outside the allow list) are refused")
  void keysOutsideTheRule_areRefused() {
    Accounts accounts = new Accounts();
    SubjectId carol = accounts.withKeys("carol", 1, true, Optional.empty(),
        AttestationTrust.NONE);
    SubjectId erin = accounts.withKeys("erin", 2, false, Optional.of(OTHER_MODEL),
        AttestationTrust.TRUSTED_ANCHOR);

    assertEquals(HELD_NOT_ACCEPTED, accounts.answer(carol, USER, ADMIN));
    assertEquals(HELD_NOT_ACCEPTED, accounts.answer(erin, USER, ADMIN));
    // control: under the optional rule the same keys are asked for
    assertEquals(asking(ProofMethod.SECURITY_KEY, ProofMethod.RECOVERY_CODE),
        accounts.answer(carol, USER));
  }

  @Test
  @DisplayName("SC001: an account with keys under a passwordless rule is refused after the password")
  void keysUnderPasswordlessRule_areRefused() {
    Accounts accounts = new Accounts();
    SubjectId frank = accounts.withKeys("frank", 2, false, Optional.of(NITROKEY),
        AttestationTrust.TRUSTED_ANCHOR);

    assertEquals(HELD_NOT_ACCEPTED, accounts.answer(frank, USER, PUBLISHER));
    // control: compliant hardware keys are asked for under the hardware rule
    assertEquals(asking(ProofMethod.SECURITY_KEY), accounts.answer(frank, USER, ADMIN));
  }

  @Test
  @DisplayName("SC001: an account without any second factor still completes with the password (enrolment case)")
  void accountWithoutFactor_completes() {
    Accounts accounts = new Accounts();
    accounts.withTotp("alice");
    SubjectId dave = SubjectId.of("dave");

    assertEquals(LoginContinuation.complete(), accounts.answer(dave, USER, ADMIN));
    assertEquals(LoginContinuation.complete(), accounts.answer(dave, USER, PUBLISHER));
  }

  @Test
  @DisplayName("SC001: a source that only implements inventoryOf fails closed - no Complete for an empty inventory")
  void lambdaSource_failsClosed() {
    SecondFactorInventorySource onlyTheRuleView =
        (tenant, subject, rule) -> new SecondFactorInventory(0, false);

    assertEquals(HELD_NOT_ACCEPTED, LoginContinuation.forAccount(EVALUATOR, onlyTheRuleView,
        TENANT, ALICE, Set.of(USER, ADMIN), Div.class));
  }

  @Test
  @DisplayName("SC001: held factors that cannot be read refuse the login as undecidable")
  void unreadableHeldFactors_refuse() {
    SecondFactorInventorySource answersNull =
        new FixedInventory(new SecondFactorInventory(0, false), null);
    LoginContinuation undecidable =
        LoginContinuation.refused(LoginContinuation.SECOND_FACTOR_UNDECIDABLE);
    SecondFactorInventorySource failing = new SecondFactorInventorySource() {
      @Override public SecondFactorInventory inventoryOf(TenantId tenant, SubjectId subject,
                                                         EffectiveSecurityKeyRule rule) {
        return new SecondFactorInventory(0, false);
      }

      @Override public HeldSecondFactors heldFactors(TenantId tenant, SubjectId subject) {
        throw new IllegalStateException("TOTP store unreachable");
      }
    };

    assertEquals(undecidable, LoginContinuation.forAccount(EVALUATOR, failing, TENANT, ALICE,
        Set.of(USER, ADMIN), Div.class));
    assertEquals(undecidable, LoginContinuation.forAccount(EVALUATOR, answersNull, TENANT, ALICE,
        Set.of(USER, ADMIN), Div.class));
  }

  @Test
  @DisplayName("roles whose rules cannot be merged refuse the login with the conflict's code")
  void conflict_refusesWithItsCode() {
    LoginContinuation answer = LoginContinuation.forAccount(EVALUATOR, holding(2, true), TENANT,
        ALICE, Set.of(EDITOR, PUBLISHER), Div.class);

    LoginContinuation.Refused refused = assertInstanceOf(LoginContinuation.Refused.class, answer);
    assertEquals(PolicyConflict.WEBAUTHN_CODE, refused.code());
  }

  @Test
  @DisplayName("an inventory that cannot be read refuses the login - fail closed")
  void failingInventory_refuses() {
    SecondFactorInventorySource failing = (tenant, subject, rule) -> {
      throw new IllegalStateException("key store unreachable");
    };

    LoginContinuation answer = LoginContinuation.forAccount(EVALUATOR, failing, TENANT, ALICE,
        Set.of(USER), Div.class);

    assertEquals(new LoginContinuation.Refused(LoginContinuation.SECOND_FACTOR_UNDECIDABLE),
        answer);
  }

  @Test
  @DisplayName("an inventory that answers null refuses the login - fail closed")
  void nullInventory_refuses() {
    assertEquals(new LoginContinuation.Refused(LoginContinuation.SECOND_FACTOR_UNDECIDABLE),
        LoginContinuation.forAccount(EVALUATOR, (tenant, subject, rule) -> null, TENANT, ALICE,
            Set.of(USER), Div.class));
  }

  @Test
  @DisplayName("the inventory is asked with the account and its merged rule")
  void inventoryIsAskedForTheAccount() {
    AtomicInteger asked = new AtomicInteger();
    SecondFactorInventorySource source = (tenant, subject, rule) -> {
      asked.incrementAndGet();
      assertEquals(TENANT, tenant);
      assertEquals(ALICE, subject);
      assertEquals(Set.of(SecondFactorKind.SECURITY_KEY), rule.acceptedSecondFactors());
      return new SecondFactorInventory(2, false);
    };

    LoginContinuation.forAccount(EVALUATOR, source, TENANT, ALICE, Set.of(ADMIN), Div.class);

    assertEquals(1, asked.get());
  }

  @Test
  @DisplayName("SecondFactorRequired keeps the factors in a fixed order and refuses anything but a second factor")
  void secondFactorRequired_validates() {
    LoginContinuation.SecondFactorRequired required = new LoginContinuation.SecondFactorRequired(
        Div.class, Set.of(ProofMethod.RECOVERY_CODE, ProofMethod.SECURITY_KEY, ProofMethod.TOTP));
    assertEquals(List.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        List.copyOf(required.factors()));
    assertThrows(UnsupportedOperationException.class,
        () -> required.factors().add(ProofMethod.PASSWORD));

    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of()));
    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of(ProofMethod.PASSWORD)));
    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of(ProofMethod.ENROLMENT_LINK)));
    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of(ProofMethod.FEDERATED)));
    assertThrows(NullPointerException.class,
        () -> LoginContinuation.secondFactor(null, Set.of(ProofMethod.TOTP)));
  }

  @Test
  @DisplayName("Refused needs a non-blank code; Complete is the default answer")
  void refusedAndComplete() {
    assertThrows(IllegalArgumentException.class, () -> LoginContinuation.refused(" "));
    assertThrows(NullPointerException.class, () -> LoginContinuation.refused(null));
    assertEquals(new LoginContinuation.Complete(), LoginContinuation.complete());
    assertEquals(EnumSet.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        LoginContinuation.SECOND_FACTORS);
  }

  // ── SC004: the enrolment period ──

  private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

  /** {@link Accounts} plus the account states with the enrolment deadline. */
  private static final class Periods {
    final Accounts accounts = new Accounts();
    final InMemorySecurityKeyAccountStateStore states = new InMemorySecurityKeyAccountStateStore();

    /** Records the requirement of {@code subject}: since {@code since}, deadline {@code until}. */
    void period(SubjectId subject, Instant since, Instant until) {
      SecurityKeyAccountState created = states.createIfAbsent(SecurityKeyAccountState.initial(
          TENANT, subject, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow();
      states.update(created, created.withRequirement(since, until)).getOrThrow();
    }

    void ended(SubjectId subject) {
      period(subject, NOW.minus(Duration.ofDays(37)), NOW.minus(Duration.ofDays(30)));
    }

    LoginContinuation answer(SubjectId subject, RoleName... roles) {
      return LoginContinuation.forAccount(EVALUATOR, accounts.source, states, RP_ID, CLOCK,
          TENANT, subject, Set.of(roles), Div.class);
    }
  }

  private static final LoginContinuation OVERDUE =
      LoginContinuation.refused(LoginContinuation.ENROLMENT_OVERDUE);

  @Test
  @DisplayName("SC004: never enrolled, period ended - refused; the helper without the period still completes")
  void neverEnrolled_afterThePeriod_isRefused() {
    Periods periods = new Periods();
    SubjectId dave = SubjectId.of("dave");
    periods.ended(dave);

    assertEquals(OVERDUE, periods.answer(dave, USER, ADMIN));
    assertEquals(OVERDUE, periods.answer(dave, EDITOR));
    // the variant without the period cannot tell, documented
    assertEquals(LoginContinuation.complete(), periods.accounts.answer(dave, USER, ADMIN));
  }

  @Test
  @DisplayName("SC004: never enrolled, no deadline recorded - refused (fail closed)")
  void neverEnrolled_withoutDeadline_isRefused() {
    Periods periods = new Periods();

    assertEquals(OVERDUE, periods.answer(SubjectId.of("dave"), EDITOR));
  }

  @Test
  @DisplayName("SC004: during the period the login completes, so the holder can enrol")
  void neverEnrolled_duringThePeriod_completes() {
    Periods periods = new Periods();
    SubjectId dave = SubjectId.of("dave");
    periods.period(dave, NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(6)));

    assertEquals(LoginContinuation.complete(), periods.answer(dave, EDITOR));
  }

  @Test
  @DisplayName("SC004: a rule without a requirement completes whatever the period")
  void optionalRule_completes() {
    Periods periods = new Periods();
    SubjectId dave = SubjectId.of("dave");
    periods.ended(dave);

    assertEquals(LoginContinuation.complete(), periods.answer(dave, USER));
  }

  @Test
  @DisplayName("SC004 / 5.6: one compliant key after the period - the key is asked for, not refused")
  void underProvisioned_afterThePeriod_asksForTheKey() {
    Periods periods = new Periods();
    SubjectId erin = periods.accounts.withKeys("erin", 1, false, Optional.of(NITROKEY),
        AttestationTrust.TRUSTED_ANCHOR);
    periods.ended(erin);

    assertEquals(asking(ProofMethod.SECURITY_KEY), periods.answer(erin, USER, ADMIN));
  }

  @Test
  @DisplayName("SC004: a failing state store refuses the login (undecidable)")
  void failingStore_isUndecidable() {
    Periods periods = new Periods();
    InMemorySecurityKeyAccountStateStore real = periods.states;
    SecurityKeyAccountStateStore failing = (SecurityKeyAccountStateStore) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[]{SecurityKeyAccountStateStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("find")) {
            throw new IllegalStateException("store down");
          }
          return method.invoke(real, args);
        });

    assertEquals(LoginContinuation.refused(LoginContinuation.SECOND_FACTOR_UNDECIDABLE),
        LoginContinuation.forAccount(EVALUATOR, periods.accounts.source, failing, RP_ID, CLOCK,
            TENANT, SubjectId.of("dave"), Set.of(EDITOR), Div.class));
    assertThrows(IllegalArgumentException.class, () -> LoginContinuation.forAccount(EVALUATOR,
        periods.accounts.source, real, " ", CLOCK, TENANT, SubjectId.of("dave"), Set.of(EDITOR),
        Div.class));
  }
}
