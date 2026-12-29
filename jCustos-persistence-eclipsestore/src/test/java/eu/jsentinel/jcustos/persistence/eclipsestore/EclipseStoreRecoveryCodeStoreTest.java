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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.recovery.DefaultRecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryRedemption;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link EclipseStoreJCustosStorage#recoveryCodeStore(int)} (RF05): the bound of the recovery
 * codes counts accounts with a full generation, not codes, and the codes survive a restart.
 *
 * <p>Before RF05 the only persistent route was {@code singleUseTokenStore(RecoveryCodeRecord.class)},
 * whose bound counts records: with the defaults (100 000 records, ten codes per generation, codes
 * valid for ten years) account 10 001 got no generation for as long as the others kept theirs.
 * Everything here runs over real storages in a temporary directory and, for the restart, over
 * the real {@link DefaultRecoveryCodeService} with the password pipeline. No mocks.</p>
 */
@DisplayName("RF05 - Eclipse-Store recovery-code store")
class EclipseStoreRecoveryCodeStoreTest {

  private static final Instant T0 = Instant.parse("2026-12-16T10:00:00Z");
  private static final Instant EXPIRY = T0.plus(DefaultRecoveryCodeService.DEFAULT_VALIDITY);
  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SessionId SESSION = SessionId.of("rf05-session");

  @TempDir
  Path tempDir;

  private final List<EclipseStoreJCustosStorage> opened = new ArrayList<>();

  @AfterEach
  void closeStorages() {
    opened.forEach(EclipseStoreJCustosStorage::close);
    opened.clear();
  }

  private EclipseStoreJCustosStorage open(Path directory) {
    return track(EclipseStoreJCustosStorage.openAt(directory));
  }

  private EclipseStoreJCustosStorage open(Path directory, int maxEntriesPerStore) {
    return track(EclipseStoreJCustosStorage.openAt(directory, maxEntriesPerStore));
  }

  private EclipseStoreJCustosStorage track(EclipseStoreJCustosStorage storage) {
    opened.add(storage);
    return storage;
  }

  /** A generation of {@code count} open codes of {@code account}, as the service builds it. */
  private static List<RecoveryCodeRecord> generation(String account, int count) {
    TokenOwner owner = TokenOwner.of(account);
    List<RecoveryCodeRecord> codes = new ArrayList<>(count);
    for (int code = 0; code < count; code++) {
      codes.add(new RecoveryCodeRecord(TokenPurpose.RECOVERY_CODE, owner,
          account + "-" + code, new byte[] {1, 2, 3}, T0, EXPIRY, SingleUseState.OPEN, 0L, 1L));
    }
    return codes;
  }

  private static Result<Integer, TokenCapacityExceeded> issue(
      SingleUseTokenStore<RecoveryCodeRecord> store, String account, int count) {
    return store.issueReplacingOpen(TokenOwner.of(account), generation(account, count), T0,
        SiblingRule.RETIRE_ON_ISSUE);
  }

  private static TokenCapacityExceeded.Scope refusedScope(
      Result<Integer, TokenCapacityExceeded> result) {
    assertTrue(result.isFailure(), "expected a refusal, was " + result);
    return result.fold(ignored -> null, TokenCapacityExceeded::scope);
  }

  // ---------------------------------------------------------------------------------------
  // capacity

  @Test
  @DisplayName("with the default bounds 20 000 accounts each hold a full generation of ten codes")
  void twentyThousandAccountsHoldAGeneration() {
    EclipseStoreJCustosStorage storage = open(tempDir.resolve("default-bounds"));
    SingleUseTokenStore<RecoveryCodeRecord> store = storage.recoveryCodeStore();

    for (int account = 0; account < 20_000; account++) {
      Result<Integer, TokenCapacityExceeded> issued = issue(store, "account-" + account,
          SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT);
      assertTrue(issued.isSuccess(), "account " + account + " got no generation: " + issued);
    }

    assertEquals(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT,
        store.openFor(TokenOwner.of("account-0"), TokenPurpose.RECOVERY_CODE, T0).size());
    assertEquals(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT,
        store.openFor(TokenOwner.of("account-19999"), TokenPurpose.RECOVERY_CODE, T0).size());
    assertEquals(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT * 20_000,
        storage.tables().singleUseTokens.get(TokenPurpose.RECOVERY_CODE.name()).size());
  }

  @Test
  @DisplayName("the generic view counts codes: at a bound of 100 it holds ten accounts, the recovery view a hundred")
  void boundCountsAccountsNotCodes() {
    SingleUseTokenStore<RecoveryCodeRecord> generic = open(tempDir.resolve("generic"), 100)
        .singleUseTokenStore(RecoveryCodeRecord.class);
    for (int account = 0; account < 10; account++) {
      assertTrue(issue(generic, "account-" + account, 10).isSuccess());
    }
    // the behaviour RF05 removes for recovery codes: the eleventh account is refused
    assertEquals(TokenCapacityExceeded.Scope.STORE, refusedScope(issue(generic, "account-10", 10)));

    SingleUseTokenStore<RecoveryCodeRecord> recovery = open(tempDir.resolve("recovery"), 100)
        .recoveryCodeStore(10);
    for (int account = 0; account < 100; account++) {
      assertTrue(issue(recovery, "account-" + account, 10).isSuccess(),
          "account " + account + " got no generation");
    }
  }

  @Test
  @DisplayName("the bound still holds: a full purpose refuses a new account, displaces no open code and lets a holder replace its codes")
  void boundStillHolds() {
    SingleUseTokenStore<RecoveryCodeRecord> store = open(tempDir.resolve("full"), 3)
        .recoveryCodeStore(2);
    for (int account = 0; account < 3; account++) {
      assertTrue(issue(store, "account-" + account, 2).isSuccess());
    }

    assertEquals(TokenCapacityExceeded.Scope.STORE, refusedScope(issue(store, "account-3", 2)));
    for (int account = 0; account < 3; account++) {
      assertEquals(2, store.openFor(TokenOwner.of("account-" + account),
          TokenPurpose.RECOVERY_CODE, T0).size(), "an open code was displaced");
    }

    // a new generation of a holder retires the old one and always fits
    List<RecoveryCodeRecord> next = new ArrayList<>();
    for (RecoveryCodeRecord code : generation("account-0", 2)) {
      next.add(new RecoveryCodeRecord(code.purpose(), code.owner(), code.lookupKey() + "-g2",
          code.verifierDigest(), T0, EXPIRY, SingleUseState.OPEN, 0L, 2L));
    }
    assertEquals(2, store.issueReplacingOpen(TokenOwner.of("account-0"), next, T0,
        SiblingRule.RETIRE_ON_ISSUE).getOrThrow());
  }

  @Test
  @DisplayName("one account holds at most the largest generation a service can issue")
  void ownerBoundIsTheLargestGeneration() {
    SingleUseTokenStore<RecoveryCodeRecord> store = open(tempDir.resolve("owner"))
        .recoveryCodeStore(10);

    assertTrue(issue(store, "large", SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT).isSuccess());
    assertEquals(TokenCapacityExceeded.Scope.OWNER,
        refusedScope(issue(store, "too-large", SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT + 1)));
  }

  @Test
  @DisplayName("SC109: retired generations do not accumulate; the view keeps one closed generation per account")
  void retiredGenerationsDoNotAccumulate() {
    Path directory = tempDir.resolve("generations");
    SingleUseTokenStore<RecoveryCodeRecord> store = open(directory, 3).recoveryCodeStore(2);
    TokenOwner owner = TokenOwner.of("account");
    for (int generation = 1; generation <= 40; generation++) {
      assertTrue(store.issueReplacingOpen(owner, generationNumber("account", 2, generation), T0,
              SiblingRule.RETIRE_ON_ISSUE).isSuccess(),
          "generation " + generation + " was refused: retired codes filled the store");
    }
    assertTrue(issue(store, "other", 2).isSuccess(), "another account was crowded out");

    assertGenerations(store);
    opened.getLast().close();
    opened.removeLast();
    assertGenerations(open(directory, 3).recoveryCodeStore(2));
  }

  private static void assertGenerations(SingleUseTokenStore<RecoveryCodeRecord> store) {
    assertEquals(2, store.openFor(TokenOwner.of("account"), TokenPurpose.RECOVERY_CODE, T0)
        .size());
    assertEquals(SingleUseState.OPEN, stored(store, TokenPurpose.RECOVERY_CODE, "account-g40-0")
        .state());
    assertEquals(SingleUseState.RETIRED,
        stored(store, TokenPurpose.RECOVERY_CODE, "account-g39-1").state(),
        "the previous generation stays, so a holder learns that its code was retired");
    assertTrue(store.find(TokenPurpose.RECOVERY_CODE, "account-g38-0").isEmpty(),
        "an older generation is still stored");
    assertTrue(store.find(TokenPurpose.RECOVERY_CODE, "account-g1-0").isEmpty(),
        "the first generation is still stored");
  }

  /** Generation {@code number} of {@code count} open codes of {@code account}. */
  private static List<RecoveryCodeRecord> generationNumber(String account, int count,
                                                           long number) {
    TokenOwner owner = TokenOwner.of(account);
    List<RecoveryCodeRecord> codes = new ArrayList<>(count);
    for (int code = 0; code < count; code++) {
      codes.add(new RecoveryCodeRecord(TokenPurpose.RECOVERY_CODE, owner,
          account + "-g" + number + "-" + code, new byte[] {1, 2, 3}, T0, EXPIRY,
          SingleUseState.OPEN, 0L, number));
    }
    return codes;
  }

  @Test
  @DisplayName("the product of the bounds is capped instead of overflowing")
  void boundSaturates() {
    assertEquals(Integer.MAX_VALUE,
        EclipseStoreJCustosStorage.recoveryCodeBound(Integer.MAX_VALUE, 100));
    assertEquals(1_000_000, EclipseStoreJCustosStorage.recoveryCodeBound(100_000, 10));

    SingleUseTokenStore<RecoveryCodeRecord> store =
        open(tempDir.resolve("saturated"), Integer.MAX_VALUE).recoveryCodeStore(100);
    assertTrue(issue(store, "account", 100).isSuccess());
  }

  @Test
  @DisplayName("codesPerGeneration outside 1 to 100 is refused")
  void codesPerGenerationIsChecked() {
    EclipseStoreJCustosStorage storage = open(tempDir.resolve("range"));
    assertThrows(IllegalArgumentException.class, () -> storage.recoveryCodeStore(0));
    assertThrows(IllegalArgumentException.class,
        () -> storage.recoveryCodeStore(SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT + 1));
  }

  // ---------------------------------------------------------------------------------------
  // durability

  @Test
  @DisplayName("a code issued before the storage is reopened is redeemable after it, exactly once")
  void codesSurviveARestart() {
    Path directory = tempDir.resolve("restart");
    EclipseStoreJCustosStorage before = open(directory);
    IssuedRecoveryCodes issued = regenerate(service(before.recoveryCodeStore()));
    String firstCode = new String(issued.codes().getFirst().asChars());
    issued.destroy();
    before.close();
    opened.remove(before);

    EclipseStoreJCustosStorage after = open(directory);
    DefaultRecoveryCodeService restarted = service(after.recoveryCodeStore());
    assertEquals(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT, restarted.remaining(TENANT, ALICE));

    Result<RecoveryRedemption, ?> redeemed = restarted.redeem(TENANT, ALICE, attempt(),
        SecretValue.ofString(firstCode));
    assertTrue(redeemed.isSuccess(), "the code was not redeemable after the restart: " + redeemed);
    assertEquals(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT - 1,
        redeemed.getOrThrow().remaining());
    assertTrue(restarted.redeem(TENANT, ALICE, attempt(), SecretValue.ofString(firstCode))
        .isFailure(), "a used code was accepted twice");
  }

  @Test
  @DisplayName("the stored state of a code survives a restart: a used code stays used")
  void claimedStateSurvivesARestart() {
    Path directory = tempDir.resolve("claimed");
    EclipseStoreJCustosStorage before = open(directory);
    assertTrue(issue(before.recoveryCodeStore(), "account", 3).isSuccess());
    assertInstanceOf(ClaimOutcome.Claimed.class,
        before.recoveryCodeStore().claim(stored(before.recoveryCodeStore(),
            TokenPurpose.RECOVERY_CODE, "account-0"), T0, SiblingRule.RETIRE_ON_ISSUE));
    before.close();
    opened.remove(before);

    SingleUseTokenStore<RecoveryCodeRecord> after = open(directory).recoveryCodeStore();
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class, after.claim(stored(after,
        TokenPurpose.RECOVERY_CODE, "account-0"), T0, SiblingRule.RETIRE_ON_ISSUE));
    assertInstanceOf(ClaimOutcome.Claimed.class, after.claim(stored(after,
        TokenPurpose.RECOVERY_CODE, "account-1"), T0, SiblingRule.RETIRE_ON_ISSUE));
  }

  // ---------------------------------------------------------------------------------------
  // the real service over the store

  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      AvailableProofMethods.accepted(), AssuranceVocabulary.standard(),
      NoopJCustosAuditService.INSTANCE, Clock.systemUTC());
  private final SignInPathPolicies paths = SignInPathPolicies.of(new InMemoryLoginAttemptPolicy());

  private DefaultRecoveryCodeService service(SingleUseTokenStore<RecoveryCodeRecord> store) {
    return new DefaultRecoveryCodeService(store, fastHashing(),
        (tenant, subject) -> Result.success(true), stepUp, paths)
        .withAudit(NoopJCustosAuditService.INSTANCE);
  }

  private IssuedRecoveryCodes regenerate(DefaultRecoveryCodeService service) {
    assertTrue(stepUp.recordProof(SESSION, TENANT, ALICE, AuthenticationProof.totp(Instant.now()))
        .isSuccess());
    return service.regenerate(TENANT, ALICE, SESSION).getOrThrow();
  }

  private static LoginAttemptContext attempt() {
    return LoginAttemptContext.now(ALICE.value(), "198.51.100.7", "rf05-login");
  }

  /** The real password pipeline with a cheap PBKDF2 policy, so that the test stays fast. */
  private static PasswordHashingService fastHashing() {
    KdfExecutionLimiter unlimited = () -> Optional.of(() -> { });
    return PasswordHashingServices.defaults(fastPolicy(), unlimited, NoOpPepperService.INSTANCE,
        VerificationCostFloor.of(Duration.ofMillis(1)));
  }

  private static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  /**
   * The record stored under {@code lookupKey} now, as a caller reads it before it claims it:
   * a claim always names a record read with {@code find} (RF08-D2).
   */
  private static <R extends SingleUseTokenRecord<R>> R stored(SingleUseTokenStore<R> store,
                                                             TokenPurpose purpose,
                                                             String lookupKey) {
    return store.find(purpose, lookupKey)
        .orElseThrow(() -> new AssertionError("no record stored under " + lookupKey));
  }
}
