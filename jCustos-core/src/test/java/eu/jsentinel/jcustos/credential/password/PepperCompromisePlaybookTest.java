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
package eu.jsentinel.jcustos.credential.password;

import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.emergency.EmergencyPolicyOverride;
import eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange;
import eu.jsentinel.jcustos.credential.emergency.PepperKeyUsageScan;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleDecision;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC034 (CWE-1059, CWE-645): pins the behaviour the playbook
 * {@code docs/security/credentials/playbooks/pepper-compromise.md} builds on.
 *
 * <p>Until 00.87.00 step 1 and the checklist of the playbook removed the suspected pepper key
 * before anything was re-encoded. This class shows both states the corrected playbook
 * distinguishes, with the real hashing pipeline, the real change and reset services and an
 * in-memory credential store:</p>
 * <ul>
 *   <li><b>Branch (a)</b> - new key active, old key kept verify-only: every password still
 *       verifies, {@code needsRehash} reports {@link RehashReason#PEPPER_KEY_ROTATED}, the change
 *       re-encodes under the new key and the store scan of step 4 finds no envelope with the
 *       old key id afterwards.</li>
 *   <li><b>Branch (b)</b> - the accounts are {@code COMPROMISED} before the old key is loaded
 *       verify-only: the leaked password still verifies, yet neither {@code COMPROMISED} nor the
 *       {@code RESET_PENDING} of the reset phase lets the lifecycle decision proceed or the
 *       sign-in gate admit the subject, and during the reset the old key lets the SB22 check
 *       refuse the leaked password.</li>
 *   <li><b>Key removed</b> - only the new key is known: the verification is an ordinary
 *       {@link PublicFailureType#INVALID_CREDENTIALS} that counts as a failed attempt, the
 *       change is refused even under {@code MUST_CHANGE}, and a reset accepts the old password
 *       unchanged because the SB22 check cannot verify against the old hash.</li>
 * </ul>
 * <p>If one of these assertions ever fails, the playbook no longer describes the product.</p>
 */
@DisplayName("SC034 - pepper-compromise playbook: keep the old key verify-only until the store scan is clean")
class PepperCompromisePlaybookTest {

  private static final String OLD_KEY = "pepper-old";
  private static final String NEW_KEY = "pepper-new";
  private static final String USER = "alice";
  private static final String PASSWORD = "synthetic-Passw0rd-xyz";
  private static final String NEXT_PASSWORD = "synthetic-Rotated-Passw0rd-2";
  private static final Duration TTL = Duration.ofMinutes(15);

  private final CredentialTestKit kit = new CredentialTestKit();

  private static byte[] key32(byte fill) {
    byte[] key = new byte[32];
    Arrays.fill(key, fill);
    return key;
  }

  private static InMemoryPepperService oldKeyOnly() {
    return InMemoryPepperService.withActiveKey(OLD_KEY, key32((byte) 0x11));
  }

  /** Both branches after the rotation: the new key is active, the old one still verifies. */
  private static InMemoryPepperService newActiveOldVerifyOnly() {
    return InMemoryPepperService.builder()
        .addKey(NEW_KEY, key32((byte) 0x22))
        .addKey(OLD_KEY, key32((byte) 0x11))
        .activeKeyId(NEW_KEY)
        .build();
  }

  /** The state the playbook produced up to 00.87.00: the old key is gone. */
  private static InMemoryPepperService oldKeyRemoved() {
    return InMemoryPepperService.withActiveKey(NEW_KEY, key32((byte) 0x22));
  }

  private static PasswordHashingService hashing(InMemoryPepperService pepper) {
    return PasswordHashingServices.defaults(
        fastTestPolicy(), NoLimitKdfExecutionLimiter.INSTANCE, pepper);
  }

  /** Stores {@link #PASSWORD} hashed under {@link #OLD_KEY} - the starting point of every test. */
  private String registerUnderOldKey(CredentialStatus status) {
    String encoded = hashing(oldKeyOnly()).hash(PASSWORD.toCharArray()).encodedHash();
    assertEquals(Optional.of(OLD_KEY), pepperKeyIdOf(encoded));
    kit.credentials.register(new CredentialRecord(USER, encoded, status, 1L,
        CredentialTestKit.T0, CredentialTestKit.T0));
    return encoded;
  }

  private static Optional<String> pepperKeyIdOf(String encodedHash) {
    return PasswordHashCodec.DEFAULT.decode(encodedHash).envelope().pepperKeyId();
  }

  /**
   * Step 4 of the playbook: over the same user names the mass change receives, the accounts
   * whose stored envelope still carries {@code keyId} - since 00.87.00 through the helper the
   * playbook names (SC178).
   */
  private List<String> storeScan(List<String> usernames, String keyId) {
    return new PepperKeyUsageScan(kit.credentials).scan(usernames, keyId).accountsOnKey();
  }

  private PasswordChangeService changeService(PasswordHashingService hashing) {
    return new PasswordChangeService(kit.credentials, hashing, kit.validator,
        kit.inputPolicy, kit.lifecycle(), kit.clock);
  }

  private PasswordResetService resetService(PasswordHashingService hashing) {
    return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests, hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit);
  }

  private static PasswordChangeCommand change(String current, String next) {
    return new PasswordChangeCommand(USER, SecretValue.ofString(current),
        SecretValue.ofString(next));
  }

  private EmergencyPolicyOverride pepperIncident() {
    return new EmergencyPolicyOverride("INC-SC034",
        EmergencyPolicyOverride.Reason.PEPPER_COMPROMISE, kit.clock.instant(),
        kit.clock.instant().plus(Duration.ofDays(1)), "operator");
  }

  private void forceStatus(CredentialStatus target) {
    MassCredentialStatusChange.Report report =
        new MassCredentialStatusChange(kit.credentials, kit.audit, kit.clock)
            .withResetTokenStore(kit.resetTokens)
            .forceAllToStatus(List.of(USER), target, pepperIncident());
    assertEquals(1, report.changed());
  }

  /** Issues a reset link; for a COMPROMISED credential this moves it to RESET_PENDING. */
  private static String issueLink(PasswordResetService reset) {
    return assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue(USER, TTL)).token().encode();
  }

  private static String selectorOf(String wire) {
    return wire.substring(0, wire.indexOf('.'));
  }

  private List<PasswordResetRejected.Reason> refusalReasons(PasswordResetService reset) {
    reset.flushRefusalAudit();
    return kit.audit.events.stream()
        .filter(PasswordResetRejected.class::isInstance)
        .map(PasswordResetRejected.class::cast)
        .map(PasswordResetRejected::reason)
        .toList();
  }

  @Nested
  @DisplayName("Branch (a): new key active, old key verify-only")
  class OldKeyKeptVerifyOnly {

    @Test
    @DisplayName("the password still verifies and needsRehash reports PEPPER_KEY_ROTATED")
    void verifiesAndAsksForRehash() {
      String stored = registerUnderOldKey(CredentialStatus.ACTIVE);
      PasswordHashingService service = hashing(newActiveOldVerifyOnly());

      assertInstanceOf(CredentialVerificationResult.Verified.class,
          service.verify(PASSWORD.toCharArray(), stored));
      RehashDecision.Required required = assertInstanceOf(RehashDecision.Required.class,
          service.needsRehash(stored));
      assertEquals(RehashReason.PEPPER_KEY_ROTATED, required.reason());
    }

    @Test
    @DisplayName("a password change re-encodes under the new key; the store scan then finds no old envelope")
    void changeReEncodesAndStoreScanIsClean() {
      registerUnderOldKey(CredentialStatus.ACTIVE);
      PasswordHashingService service = hashing(newActiveOldVerifyOnly());
      assertEquals(List.of(USER), storeScan(List.of(USER), OLD_KEY));

      assertInstanceOf(PasswordChangeResult.Succeeded.class,
          changeService(service).change(change(PASSWORD, NEXT_PASSWORD)));

      String rewritten = kit.credentials.findByUsername(USER).orElseThrow().encodedHash();
      assertEquals(Optional.of(NEW_KEY), pepperKeyIdOf(rewritten));
      assertTrue(storeScan(List.of(USER), OLD_KEY).isEmpty(),
          "step 4 may remove the old key only when no envelope carries it any more");
    }

    @Test
    @DisplayName("MUST_CHANGE set by the mass change is honoured: the owner can still change the password")
    void mustChangeStaysReachable() {
      registerUnderOldKey(CredentialStatus.ACTIVE);
      forceStatus(CredentialStatus.MUST_CHANGE);

      assertInstanceOf(PasswordChangeResult.Succeeded.class,
          changeService(hashing(newActiveOldVerifyOnly())).change(change(PASSWORD, NEXT_PASSWORD)));

      CredentialRecord after = kit.credentials.findByUsername(USER).orElseThrow();
      assertEquals(CredentialStatus.ACTIVE, after.status());
      assertEquals(Optional.of(NEW_KEY), pepperKeyIdOf(after.encodedHash()));
    }
  }

  @Nested
  @DisplayName("Branch (b): accounts COMPROMISED first, then new key active and old key verify-only")
  class HashesLeakedTooShutFirst {

    @Test
    @DisplayName("the leaked password still verifies under the verify-only key, but COMPROMISED admits no sign-in")
    void compromisedAdmitsNoSignInAlthoughThePasswordVerifies() {
      String stored = registerUnderOldKey(CredentialStatus.ACTIVE);
      forceStatus(CredentialStatus.COMPROMISED);
      CredentialLifecycleService lifecycle = kit.lifecycle();
      CredentialStatusSignInGate gate = new CredentialStatusSignInGate(kit.credentials, lifecycle);

      assertInstanceOf(CredentialVerificationResult.Verified.class,
          hashing(newActiveOldVerifyOnly()).verify(PASSWORD.toCharArray(), stored),
          "the old key verifies, so only the status keeps a cracked password out");
      assertSame(CredentialLifecycleDecision.BlockedPermanent.INSTANCE,
          lifecycle.decide(kit.status(USER)));
      assertFalse(gate.maySignIn(TenantId.DEFAULT, SubjectId.of(USER)),
          "remember-me and refresh tokens are not renewed either");

      issueLink(resetService(hashing(newActiveOldVerifyOnly())));
      assertEquals(CredentialStatus.RESET_PENDING, kit.status(USER));
      assertSame(CredentialLifecycleDecision.ResetInProgress.INSTANCE,
          lifecycle.decide(kit.status(USER)),
          "the reset phase admits no password sign-in either");
      assertFalse(gate.maySignIn(TenantId.DEFAULT, SubjectId.of(USER)));
    }

    @Test
    @DisplayName("the old key stays verify-only during the resets: a COMPROMISED reset refuses the leaked password as SAME_AS_CURRENT")
    void compromisedResetRefusesTheLeakedPassword() {
      String stored = registerUnderOldKey(CredentialStatus.ACTIVE);
      forceStatus(CredentialStatus.COMPROMISED);
      PasswordResetService reset = resetService(hashing(newActiveOldVerifyOnly()));
      String link = issueLink(reset);

      assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
          reset.consume(link, SecretValue.ofString(PASSWORD)));
      assertEquals(List.of(PasswordResetRejected.Reason.SAME_AS_CURRENT), refusalReasons(reset));
      assertEquals(stored, kit.credentials.findByUsername(USER).orElseThrow().encodedHash(),
          "nothing may be written");
      assertEquals(ResetTokenStatus.ISSUED,
          kit.resetTokens.findBySelector(selectorOf(link)).orElseThrow().status(),
          "the link stays usable for another password");

      assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
          reset.consume(link, SecretValue.ofString(NEXT_PASSWORD)));
      CredentialRecord after = kit.credentials.findByUsername(USER).orElseThrow();
      assertEquals(Optional.of(NEW_KEY), pepperKeyIdOf(after.encodedHash()));
      assertTrue(storeScan(List.of(USER), OLD_KEY).isEmpty());
    }
  }

  @Nested
  @DisplayName("Old key removed before re-encoding (the playbook up to 00.87.00)")
  class OldKeyRemoved {

    @Test
    @DisplayName("the right password is answered as INVALID_CREDENTIALS with UNKNOWN_PEPPER_KEY and counts as a failed attempt")
    void rightPasswordIsAWrongPassword() {
      String stored = registerUnderOldKey(CredentialStatus.ACTIVE);

      CredentialVerificationResult.Failed failed = assertInstanceOf(
          CredentialVerificationResult.Failed.class,
          hashing(oldKeyRemoved()).verify(PASSWORD.toCharArray(), stored));
      assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY,
          failed.internalAuditEventType());
      assertFalse(failed.temporarilyUnavailable(),
          "the caller counts it as a failed attempt, not as 'try again later'");
    }

    @Test
    @DisplayName("the password change is refused as CurrentPasswordRejected, also under MUST_CHANGE")
    void changeIsImpossibleEvenUnderMustChange() {
      String stored = registerUnderOldKey(CredentialStatus.ACTIVE);
      PasswordChangeService change = changeService(hashing(oldKeyRemoved()));

      assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE,
          change.change(change(PASSWORD, NEXT_PASSWORD)));

      forceStatus(CredentialStatus.MUST_CHANGE);
      assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE,
          change.change(change(PASSWORD, NEXT_PASSWORD)),
          "MUST_CHANGE does not help an owner whose password can no longer be verified");
      assertEquals(stored, kit.credentials.findByUsername(USER).orElseThrow().encodedHash());
      assertEquals(List.of(USER), storeScan(List.of(USER), OLD_KEY),
          "nothing was re-encoded");
    }

    @Test
    @DisplayName("a reset of a COMPROMISED credential accepts the old password again: SB22 cannot verify against the old hash")
    void resetAcceptsTheOldPasswordAgain() {
      registerUnderOldKey(CredentialStatus.ACTIVE);
      forceStatus(CredentialStatus.COMPROMISED);
      PasswordHashingService removed = hashing(oldKeyRemoved());
      PasswordResetService reset = resetService(removed);
      String link = issueLink(reset);

      assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
          reset.consume(link, SecretValue.ofString(PASSWORD)),
          "without the old key the reuse check sees nothing - why branch (b) keeps the key");
      assertFalse(refusalReasons(reset).contains(PasswordResetRejected.Reason.SAME_AS_CURRENT));
      CredentialRecord after = kit.credentials.findByUsername(USER).orElseThrow();
      assertInstanceOf(CredentialVerificationResult.Verified.class,
          removed.verify(PASSWORD.toCharArray(), after.encodedHash()),
          "the possibly leaked password is in use again, now under the new key");
    }
  }

  @Nested
  @DisplayName("SC178 - the playbook text: stock scan, no key id in the audit stream")
  class PlaybookText {

    private String read(String relative) throws IOException {
      Path repository = Path.of("..").toAbsolutePath().normalize();
      return Files.readString(repository.resolve(relative), StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("pepper-compromise.md decides the decommission by PepperKeyUsageScan, not by audit")
    void playbookUsesTheScan() throws IOException {
      String playbook = read("docs/security/credentials/playbooks/pepper-compromise.md");

      assertTrue(playbook.contains("new PepperKeyUsageScan(credentialStore).scan(usernames, \"pepper-old\")"));
      assertTrue(playbook.contains("report.clean()"));
      assertFalse(playbook.contains("no further verifications using the old pepper key id"));
      assertFalse(playbook.contains("carry `pepperKeyIdPresent=true` with the new id"),
          "no credential audit event carries a key id");
      assertFalse(playbook.contains("so the scan stops at the first one"),
          "the helper counts an undecodable record and goes on");
      assertTrue(playbook.contains("`PEPPER_KEY_ROTATED` last"),
          "the rehash reason has the lowest priority");
    }

    @Test
    @DisplayName("the audit checklist and the PKCS#11 guide point to the scan")
    void siblingsPointToTheScan() throws IOException {
      assertTrue(read("docs/security/credentials/playbooks/audit-review-checklist.md")
          .contains("`PEPPER_KEY_ROTATED` has the lowest priority"));
      assertTrue(read("docs/security/credentials/standards/pkcs11-hsm-pepper-key.md")
          .contains("`PepperKeyUsageScan`"));
    }
  }

  private static PasswordHashPolicy fastTestPolicy() {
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
}
