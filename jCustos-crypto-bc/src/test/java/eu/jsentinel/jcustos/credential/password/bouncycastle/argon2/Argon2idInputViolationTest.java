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
package eu.jsentinel.jcustos.credential.password.bouncycastle.argon2;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidator;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.ProviderVerificationResult;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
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

import java.security.SecureRandom;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF04 (completes SL032; CWE-203, CWE-755): under the default Argon2id profile a new
 * password with an unpaired surrogate - which has no UTF-8 encoding - is refused before
 * the current password is verified and before a reset link is redeemed. Up to the fix it
 * passed every pre-check and {@code hash} threw an {@link IllegalStateException} only
 * after a right guess of the current password: an oracle for it, and a spent reset link.
 * Real Argon2id (Bouncy Castle), real in-memory stores, no mock library.
 */
@DisplayName("RF04 - an unpaired surrogate is refused before any Argon2id run")
class Argon2idInputViolationTest {

  private static final Instant T0 = Instant.parse("2026-12-29T10:00:00Z");
  private static final String CURRENT = "right-password-123";
  /** What a JSON escape {@code \ud800} delivers to Java: one lone high surrogate. */
  private static final String UNPAIRED = "new-password-\uD800-xyz";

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

  private static final class CollectingAudit implements JCustosAuditService {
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
      fastPolicy(), limiter, NoOpPepperService.INSTANCE, VerificationCostFloor.of(Duration.ZERO));
  private final InMemoryCredentialStore store = new InMemoryCredentialStore();
  private final InMemoryResetTokenStore resetTokens = new InMemoryResetTokenStore();
  private final CollectingAudit audit = new CollectingAudit();
  /** rejectControlCharacters is off here, so the refusal does not hang on that option. */
  private final PasswordInputPolicy inputPolicy = PasswordInputPolicy.defaults();

  /** Argon2id with the cheapest parameters, so the tests do not wait for 64 MiB runs. */
  private static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Argon2idParameterNames.ITERATIONS, "1");
    defaults.put(Argon2idParameterNames.MEMORY_KIB, "8192");
    defaults.put(Argon2idParameterNames.PARALLELISM, "1");
    defaults.put(Argon2idParameterNames.HASH_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Argon2idParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Argon2idParameterNames.ITERATIONS, "5");
    max.put(Argon2idParameterNames.MEMORY_KIB, "65536");
    max.put(Argon2idParameterNames.PARALLELISM, "4");
    max.put(Argon2idParameterNames.HASH_LENGTH, "64");
    max.put(Argon2idParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Argon2idParameterNames.ALGORITHM)
        .preferredProviderId(Argon2idParameterNames.PROVIDER_ID)
        .defaultParameters(Argon2idParameterNames.ALGORITHM, defaults)
        .minimumParameters(Argon2idParameterNames.ALGORITHM, min)
        .maximumParameters(Argon2idParameterNames.ALGORITHM, max)
        .build();
  }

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

  @Test
  @DisplayName("modern() reports an unpaired surrogate in advance, a surrogate pair is fine")
  void modernReportsTheUnpairedSurrogate() {
    assertEquals(Optional.of(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER),
        BouncyCastleHashingServices.modern().inputViolation("abc\uD800def".toCharArray()));
    assertEquals(Optional.of(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER),
        hashing.inputViolation(UNPAIRED.toCharArray()));
    assertEquals(Optional.empty(),
        hashing.inputViolation(("a" + Character.toString(0x1F600) + "b").toCharArray()));
  }

  @Test
  @DisplayName("the provider reports in advance exactly what hash refuses, with the same reason")
  void inputViolationAgreesWithHash() {
    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider();
    String emoji = Character.toString(0x1F600);
    char high = Character.highSurrogate(0x1F600);
    char low = Character.lowSurrogate(0x1F600);
    List<String> inputs = List.of("", "hunter2", "a" + emoji + "b", emoji.repeat(3),
        "abc\uD800def", "abc\uDC00def", "abc" + high, low + "abc",
        String.valueOf(low) + high, emoji + high, "é€ü");
    for (String input : inputs) {
      Optional<PasswordInputViolation> reported = provider.inputViolation(input.toCharArray());
      if (reported.isEmpty()) {
        provider.hash(input.toCharArray(), fastPolicy(), Optional.empty());
      } else {
        PasswordNotRepresentableException refused = assertThrows(
            PasswordNotRepresentableException.class,
            () -> provider.hash(input.toCharArray(), fastPolicy(), Optional.empty()),
            "reported " + reported.get() + " for an input of " + input.length() + " units");
        assertEquals(reported.get(), refused.violation());
        assertInstanceOf(Argon2idPasswordHashProvider.Argon2idUnpairedSurrogateException.class,
            refused);
        assertFalse(refused.getMessage().contains("abc"), "the message never repeats the password");
      }
    }
    assertEquals(Optional.empty(), provider.inputViolation(new char[0]));
  }

  @Test
  @DisplayName("the hashing service passes the refusal on as PasswordNotRepresentableException, verify stays a provider error")
  void hashThrowsTheTypedRefusal() {
    PasswordNotRepresentableException refused = assertThrows(
        PasswordNotRepresentableException.class, () -> hashing.hash(UNPAIRED.toCharArray()));
    assertEquals(PasswordInputViolation.CONTAINS_CONTROL_CHARACTER, refused.violation());

    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider(
        PasswordHashCodec.DEFAULT, new SecureRandom());
    String encoded = provider.hash("hunter2".toCharArray(), fastPolicy(), Optional.empty())
        .encodedHash();
    assertInstanceOf(ProviderVerificationResult.ProviderError.class,
        provider.verify(UNPAIRED.toCharArray(),
            PasswordHashCodec.DEFAULT.decode(encoded).envelope(), Optional.empty()));
  }

  @Test
  @DisplayName("change: right and wrong guess both NewPasswordRejected, no exception, no KDF permit, hash unchanged")
  void changeIsNoOracle() {
    String before = register();
    PasswordChangeService service = change();
    limiter.leases.set(0);

    PasswordChangeResult right = service.change(command(CURRENT, UNPAIRED));
    PasswordChangeResult wrong = service.change(command("wrong-password-123", UNPAIRED));

    assertEquals(new PasswordChangeResult.NewPasswordRejected(
        PasswordInputViolation.CONTAINS_CONTROL_CHARACTER), right);
    assertEquals(right, wrong, "the answer must not tell a right guess from a wrong one");
    assertEquals(0, limiter.leases.get(), "no KDF may run for a refused new password");
    assertEquals(before, stored());
  }

  @Test
  @DisplayName("reset: Failed without an exception, the link stays ISSUED and then sets a valid password")
  void resetKeepsTheLink() {
    String before = register();
    PasswordResetService service = reset();
    SelectorVerifierToken token = assertInstanceOf(ResetTokenCreationResult.Created.class,
        service.issue("alice", Duration.ofMinutes(15))).token();

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        service.consume(token.encode(), SecretValue.ofString(UNPAIRED)));
    assertTrue(audit.events.stream()
            .filter(PasswordResetRejected.class::isInstance)
            .map(PasswordResetRejected.class::cast)
            .anyMatch(e -> e.reason() == PasswordResetRejected.Reason.NEW_PASSWORD_REJECTED),
        "the refusal is audited as NEW_PASSWORD_REJECTED");
    assertEquals(before, stored());
    assertEquals(ResetTokenStatus.ISSUED,
        resetTokens.findBySelector(token.selector()).orElseThrow().status());

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        service.consume(token.encode(), SecretValue.ofString("Harbour-Quartz-Meadow-19")));
    assertTrue(hashing.verify("Harbour-Quartz-Meadow-19".toCharArray(), stored())
        instanceof CredentialVerificationResult.Verified);
  }
}
