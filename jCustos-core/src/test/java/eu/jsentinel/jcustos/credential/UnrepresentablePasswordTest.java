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
package eu.jsentinel.jcustos.credential;

import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.password.CountingPasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.DefaultPasswordHashingService;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * SL032 (CWE-203, CWE-755): a new password the hashing algorithm cannot take is
 * refused by the password change before the current password is verified, and by
 * the reset before the link is redeemed; a provider that refuses only inside
 * {@code hash} still ends in an orderly refusal. The provider is the real PBKDF2
 * provider behind {@link CountingPasswordHashProvider}, which cannot hash a
 * password containing {@code #}; no mock library.
 */
@DisplayName("SL032 - a new password the algorithm cannot hash is refused in order")
class UnrepresentablePasswordTest {

  private static final String CURRENT = "correct horse battery";
  private static final String UNHASHABLE = "a perfectly long # passphrase";
  private static final String FRESH = "Harbour-Quartz-Meadow-19";

  private final CredentialTestKit kit = new CredentialTestKit();

  private String register(DefaultPasswordHashingService hashing) {
    String encoded = hashing.hash(CURRENT.toCharArray()).encodedHash();
    kit.credentials.register(new CredentialRecord(
        "alice", encoded, CredentialStatus.ACTIVE, 1L, CredentialTestKit.T0,
        CredentialTestKit.T0));
    return encoded;
  }

  private PasswordChangeService change(DefaultPasswordHashingService hashing) {
    return new PasswordChangeService(kit.credentials, hashing, kit.validator, kit.inputPolicy,
        kit.lifecycle(), kit.clock).withAuditService(kit.audit);
  }

  private PasswordResetService reset(DefaultPasswordHashingService hashing) {
    return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests, hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit);
  }

  private static PasswordChangeCommand command(String current, String next) {
    return new PasswordChangeCommand(
        "alice", SecretValue.ofString(current), SecretValue.ofString(next));
  }

  private static SelectorVerifierToken issue(PasswordResetService reset) {
    return assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", Duration.ofMinutes(15))).token();
  }

  private String stored() {
    return kit.credentials.findByUsername("alice").orElseThrow().encodedHash();
  }

  @Test
  @DisplayName("change: a right and a wrong guess of the current password get the same answer, and no KDF runs")
  void changeAnswersTheSameForEveryGuess() {
    CountingPasswordHashProvider provider = new CountingPasswordHashProvider(true);
    DefaultPasswordHashingService hashing = provider.pipeline(NoLimitKdfExecutionLimiter.INSTANCE);
    String before = register(hashing);
    PasswordChangeService service = change(hashing);
    provider.reset();

    PasswordChangeResult right = service.change(command(CURRENT, UNHASHABLE));
    PasswordChangeResult wrong = service.change(command("a wrong guess of it", UNHASHABLE));

    assertEquals(new PasswordChangeResult.NewPasswordRejected(
        PasswordInputViolation.CONTAINS_CONTROL_CHARACTER), right);
    assertEquals(right, wrong, "the answer must not depend on the current password");
    assertEquals(0, provider.derivations(), "refused before the verification");
    assertEquals(before, stored());
  }

  @Test
  @DisplayName("change: a provider that refuses only in hash ends in NewPasswordRejected, nothing written")
  void changeCatchesTheRefusalOfHash() {
    CountingPasswordHashProvider provider = new CountingPasswordHashProvider(false);
    DefaultPasswordHashingService hashing = provider.pipeline(NoLimitKdfExecutionLimiter.INSTANCE);
    String before = register(hashing);

    PasswordChangeResult result = change(hashing).change(command(CURRENT, UNHASHABLE));

    assertEquals(new PasswordChangeResult.NewPasswordRejected(
        PasswordInputViolation.CONTAINS_CONTROL_CHARACTER), result);
    assertEquals(before, stored());
  }

  @Test
  @DisplayName("reset: refused on the open link - the link stays ISSUED and sets another password")
  void resetKeepsTheLink() {
    CountingPasswordHashProvider provider = new CountingPasswordHashProvider(true);
    DefaultPasswordHashingService hashing = provider.pipeline(NoLimitKdfExecutionLimiter.INSTANCE);
    String before = register(hashing);
    PasswordResetService service = reset(hashing);
    SelectorVerifierToken token = issue(service);

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        service.consume(token.encode(), SecretValue.ofString(UNHASHABLE)));
    assertEquals(before, stored());
    assertEquals(ResetTokenStatus.ISSUED,
        kit.resetTokens.findBySelector(token.selector()).orElseThrow().status());

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        service.consume(token.encode(), SecretValue.ofString(FRESH)));
    assertInstanceOf(eu.jsentinel.jcustos.credential.password.CredentialVerificationResult.Verified.class,
        hashing.verify(FRESH.toCharArray(), stored()));
  }

  @Test
  @DisplayName("reset: a provider that refuses only in hash ends in Failed, not in an exception")
  void resetCatchesTheRefusalOfHash() {
    CountingPasswordHashProvider provider = new CountingPasswordHashProvider(false);
    DefaultPasswordHashingService hashing = provider.pipeline(NoLimitKdfExecutionLimiter.INSTANCE);
    String before = register(hashing);
    PasswordResetService service = reset(hashing);

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        service.consume(issue(service).encode(), SecretValue.ofString(UNHASHABLE)));
    assertEquals(before, stored());
  }
}
