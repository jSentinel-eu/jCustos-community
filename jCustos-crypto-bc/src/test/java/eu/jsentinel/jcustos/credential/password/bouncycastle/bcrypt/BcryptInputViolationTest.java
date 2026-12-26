/*-
 * #%L
 * Security Crypto — BouncyCastle
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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
package eu.jsentinel.jcustos.credential.password.bouncycastle.bcrypt;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidator;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordNotRepresentableException;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;
import eu.jsentinel.jcustos.credential.reset.InMemoryResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SL032 (CWE-203, CWE-755): under a bcrypt policy a new password bcrypt cannot
 * hash - more than 71 UTF-8 bytes, U+0000 - is refused by the password change
 * before the current password is verified, with the same answer for a right and
 * a wrong guess and without a KDF permit, and by the reset before the link is
 * redeemed. Real bcrypt (Bouncy Castle), real in-memory stores, no mock library.
 */
@DisplayName("SL032 - bcrypt input limits are checked before any KDF run")
class BcryptInputViolationTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final String CURRENT = "correct horse battery";
  /** 72 ASCII bytes: one more than bcrypt takes with its terminator. */
  private static final String SEVENTY_TWO = "a".repeat(72);
  private static final String WITH_NUL = "correct horse\u0000battery";

  /** A real limiter that grants every permit and counts them. */
  private static final class CountingLimiter implements KdfExecutionLimiter {
    final AtomicInteger leases = new AtomicInteger();

    @Override
    public Optional<Lease> acquire() {
      leases.incrementAndGet();
      return Optional.of(() -> { });
    }

    @Override
    public Optional<Lease> acquire(ResourceEstimate estimate) {
      return acquire();
    }
  }

  private static final class DiscardingAudit implements JCustosAuditService {
    final List<AuditEvent> events = new ArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }

  private final Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
  private final CountingLimiter limiter = new CountingLimiter();
  private final PasswordHashingService hashing = BouncyCastleHashingServices.modern(
      BcryptDefaults.referencePolicy(), limiter, NoOpPepperService.INSTANCE,
      VerificationCostFloor.of(Duration.ZERO));
  private final InMemoryCredentialStore store = new InMemoryCredentialStore();
  private final InMemoryResetTokenStore resetTokens = new InMemoryResetTokenStore();
  private final DiscardingAudit audit = new DiscardingAudit();
  private final PasswordInputPolicy inputPolicy = PasswordInputPolicy.defaults();

  private String register() {
    String encoded = hashing.hash(CURRENT.toCharArray()).encodedHash();
    store.register(new CredentialRecord("alice", encoded, CredentialStatus.ACTIVE, 1L, T0, T0));
    return encoded;
  }

  private String stored() {
    return store.findByUsername("alice").orElseThrow().encodedHash();
  }

  private PasswordChangeService change() {
    return new PasswordChangeService(store, hashing, new PasswordInputValidator(), inputPolicy,
        new CredentialLifecycleService(store, audit, clock), clock).withAuditService(audit);
  }

  private PasswordResetService reset() {
    return new PasswordResetService(store, resetTokens, new TokenDigestService(), hashing,
        new PasswordInputValidator(), inputPolicy,
        new CredentialLifecycleService(store, audit, clock), clock, audit);
  }

  private static PasswordChangeCommand command(String current, String next) {
    return new PasswordChangeCommand(
        "alice", SecretValue.ofString(current), SecretValue.ofString(next));
  }

  private static PasswordHashPolicy cheapPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>(BcryptDefaults.defaultParameters());
    defaults.put(BcryptParameterNames.COST, "4");
    Map<String, String> min = Map.of(BcryptParameterNames.COST, "4");
    Map<String, String> max = Map.of(BcryptParameterNames.COST, "6");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(BcryptParameterNames.ALGORITHM)
        .preferredProviderId(BcryptParameterNames.PROVIDER_ID)
        .defaultParameters(BcryptParameterNames.ALGORITHM, defaults)
        .minimumParameters(BcryptParameterNames.ALGORITHM, min)
        .maximumParameters(BcryptParameterNames.ALGORITHM, max)
        .build();
  }

  @Test
  @DisplayName("the provider reports in advance exactly what hash refuses, with the same reason")
  void inputViolationAgreesWithHash() {
    BcryptPasswordHashProvider provider = new BcryptPasswordHashProvider();
    PasswordHashPolicy policy = cheapPolicy();
    String twoByte = "é";
    String emoji = Character.toString(0x1F600);
    String unpaired = String.valueOf(Character.highSurrogate(0x1F600));
    List<String> inputs = List.of("", "\u0000", "a\u0000b", "a".repeat(71), SEVENTY_TWO,
        twoByte.repeat(35) + "a", twoByte.repeat(36), emoji.repeat(17) + "abc",
        emoji.repeat(18), unpaired.repeat(71), unpaired.repeat(72), "hunter2");
    for (String input : inputs) {
      Optional<PasswordInputViolation> reported = provider.inputViolation(input.toCharArray());
      if (reported.isEmpty()) {
        provider.hash(input.toCharArray(), policy, Optional.empty());
      } else {
        PasswordNotRepresentableException refused = assertThrows(
            PasswordNotRepresentableException.class,
            () -> provider.hash(input.toCharArray(), policy, Optional.empty()),
            "reported " + reported.get() + " for an input of " + input.length() + " units");
        assertEquals(reported.get(), refused.violation());
      }
    }
    assertEquals(Optional.of(PasswordInputViolation.TOO_LONG),
        provider.inputViolation(SEVENTY_TWO.toCharArray()));
    assertEquals(Optional.of(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER),
        provider.inputViolation(WITH_NUL.toCharArray()));
    assertEquals(Optional.of(PasswordInputViolation.TOO_SHORT),
        provider.inputViolation(new char[0]));
  }

  @Test
  @DisplayName("change, 72 bytes: right and wrong guess both NewPasswordRejected(TOO_LONG), no KDF permit, hash unchanged")
  void changeOverlongIsNoOracle() {
    String before = register();
    PasswordChangeService service = change();
    limiter.leases.set(0);

    PasswordChangeResult right = service.change(command(CURRENT, SEVENTY_TWO));
    PasswordChangeResult wrong = service.change(command("a wrong guess of it", SEVENTY_TWO));

    assertEquals(new PasswordChangeResult.NewPasswordRejected(PasswordInputViolation.TOO_LONG),
        right);
    assertEquals(right, wrong);
    assertEquals(0, limiter.leases.get(), "no KDF may run for a refused new password");
    assertEquals(before, stored());
  }

  @Test
  @DisplayName("change, U+0000: right and wrong guess get the same answer, no KDF permit, hash unchanged")
  void changeNulIsNoOracle() {
    String before = register();
    PasswordChangeService service = change();
    limiter.leases.set(0);

    PasswordChangeResult right = service.change(command(CURRENT, WITH_NUL));
    PasswordChangeResult wrong = service.change(command("a wrong guess of it", WITH_NUL));

    assertEquals(new PasswordChangeResult.NewPasswordRejected(
        PasswordInputViolation.CONTAINS_CONTROL_CHARACTER), right);
    assertEquals(right, wrong);
    assertEquals(0, limiter.leases.get());
    assertEquals(before, stored());
  }

  @Test
  @DisplayName("reset, 72 bytes: Failed without an exception, the link stays ISSUED and then sets a valid password")
  void resetKeepsTheLink() {
    String before = register();
    PasswordResetService service = reset();
    SelectorVerifierToken token = assertInstanceOf(ResetTokenCreationResult.Created.class,
        service.issue("alice", Duration.ofMinutes(15))).token();

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        service.consume(token.encode(), SecretValue.ofString(SEVENTY_TWO)));
    assertEquals(before, stored());
    assertEquals(ResetTokenStatus.ISSUED,
        resetTokens.findBySelector(token.selector()).orElseThrow().status());

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        service.consume(token.encode(), SecretValue.ofString("Harbour-Quartz-Meadow-19")));
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        hashing.verify("Harbour-Quartz-Meadow-19".toCharArray(), stored()));
  }

  @Test
  @DisplayName("the pre-check sees the normalised form: 71 bytes as entered, 72 once NFKC expands a ligature")
  void preCheckUsesTheNormalisedForm() {
    String password = "a".repeat(70) + "ﬁ";
    // as entered: 70 + 3 bytes = 73; the point is the form that is hashed
    assertEquals(Optional.of(PasswordInputViolation.TOO_LONG),
        hashing.inputViolation(password.toCharArray()));
    String fits = "a".repeat(69) + "ﬁ";
    // 69 + "fi" = 71 bytes once normalised, although the ligature takes 3 bytes as entered
    assertEquals(Optional.empty(), hashing.inputViolation(fits.toCharArray()));
    assertEquals(Optional.of(PasswordInputViolation.TOO_LONG),
        new BcryptPasswordHashProvider().inputViolation(fits.toCharArray()),
        "the provider alone sees the 72 bytes of the form as entered");
  }

  @Test
  @DisplayName("BcryptDefaults.inputPolicy() caps ASCII input at the byte limit")
  void inputPolicyCapsAtTheByteLimit() {
    PasswordInputPolicy bcrypt = BcryptDefaults.inputPolicy();
    assertEquals(BcryptParameterNames.MAX_TERMINATED_PASSWORD_BYTES, bcrypt.maxLengthChars());
    assertEquals(PasswordInputPolicy.defaults().minLengthChars(), bcrypt.minLengthChars());
    assertEquals(new eu.jsentinel.jcustos.credential.input.PasswordInputValidationResult.Rejected(
            PasswordInputViolation.TOO_LONG),
        new PasswordInputValidator().validate(SEVENTY_TWO.toCharArray(), bcrypt));
  }
}
