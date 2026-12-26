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

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationContext;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for the policy gates of the verification pipeline: SL030
 * (the policy's acceptable providers are enforced), SL051 (the policy, not the
 * stored envelope, can decide that a pepper is required and which pepper keys
 * are accepted) and SL039 (services built from one
 * {@link InMemoryPepperService.Builder} own their keys, so wiping one leaves
 * the others intact). Real PBKDF2 provider - also under a second provider id -,
 * real validator, real policies, real in-memory pepper service; the dummy
 * service is counted through a JDK proxy over the real one. No mocks.
 */
@DisplayName("SL030, SL039, SL051 - policy gates of the password pipeline")
class PolicyAcceptanceGatesTest {

  private static final char[] PASSWORD = "correct horse battery".toCharArray();
  private static final String SECOND_PROVIDER_ID = "pbkdf2-second";
  private static final SecureRandom RANDOM = new SecureRandom();

  private static PasswordHashPolicy policy(String preferredProviderId,
                                           Consumer<DefaultPasswordHashPolicy.Builder> extra) {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1500");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>();
    min.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    min.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "8000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    DefaultPasswordHashPolicy.Builder builder = DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(preferredProviderId)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max);
    extra.accept(builder);
    return builder.build();
  }

  private static PasswordHashPolicy jdkPolicy(Consumer<DefaultPasswordHashPolicy.Builder> extra) {
    return policy(Pbkdf2ParameterNames.PROVIDER_ID, extra);
  }

  private record Pipeline(DefaultPasswordHashingService service,
                          List<DummyVerificationContext> dummyRuns) { }

  private static Pipeline pipeline(PasswordHashPolicy policy, PepperService pepper) {
    return pipeline(policy, pepper, VerificationCostFloor.of(Duration.ZERO));
  }

  private static Pipeline pipeline(PasswordHashPolicy policy, PepperService pepper,
                                   VerificationCostFloor floor) {
    PasswordHashProviderRegistry registry = new PasswordHashProviderRegistry(List.of(
        new Pbkdf2PasswordHashProvider(), new SecondPbkdf2Provider()));
    DummyVerificationService real =
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT);
    List<DummyVerificationContext> runs = new CopyOnWriteArrayList<>();
    // JDK proxy over the real dummy service: counts every dummy KDF run
    DummyVerificationService counting = (DummyVerificationService) Proxy.newProxyInstance(
        DummyVerificationService.class.getClassLoader(),
        new Class<?>[] {DummyVerificationService.class},
        (proxy, method, args) -> {
          if (method.getName().equals("runDummyKdf")) {
            runs.add((DummyVerificationContext) args[1]);
          }
          return method.invoke(real, args);
        });
    DefaultPasswordHashingService service = new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry,
        pepper,
        policy,
        new RehashDecisionEngine(),
        NoLimitKdfExecutionLimiter.INSTANCE,
        counting,
        floor);
    return new Pipeline(service, runs);
  }

  private static CredentialVerificationResult.Failed refused(Pipeline pipeline, String hash,
                                                             InternalAuditEventType expected) {
    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, pipeline.service().verify(PASSWORD, hash));
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(expected, failed.internalAuditEventType());
    return failed;
  }

  private static byte[] randomKey() {
    byte[] key = new byte[PepperReference.MIN_KEY_BYTES];
    RANDOM.nextBytes(key);
    return key;
  }

  /**
   * A second, really working PBKDF2 provider under its own id - a third-party
   * provider for the same algorithm, as registered through the service loader.
   */
  private static final class SecondPbkdf2Provider implements PasswordHashProvider {
    private final Pbkdf2PasswordHashProvider delegate = new Pbkdf2PasswordHashProvider();

    @Override
    public String providerId() {
      return SECOND_PROVIDER_ID;
    }

    @Override
    public String algorithm() {
      return Pbkdf2ParameterNames.ALGORITHM;
    }

    @Override
    public PasswordHashResult hash(char[] password, PasswordHashPolicy hashPolicy,
                                   Optional<PepperReference> pepper) {
      PasswordHashResult original = delegate.hash(password, hashPolicy, pepper);
      PasswordHashEnvelope envelope =
          PasswordHashCodec.DEFAULT.decode(original.encodedHash()).envelope();
      PasswordHashEnvelope renamed = new PasswordHashEnvelope(envelope.formatVersion(),
          envelope.credentialType(), envelope.algorithm(), SECOND_PROVIDER_ID,
          envelope.policyVersion(), envelope.pepperKeyId(), envelope.parameters(),
          envelope.innerHash());
      return new PasswordHashResult(PasswordHashCodec.DEFAULT.encode(renamed),
          original.credentialType(), original.formatVersion(), original.algorithm(),
          SECOND_PROVIDER_ID, original.policyVersion(), original.pepperKeyId(),
          original.parameters());
    }

    @Override
    public ProviderVerificationResult verify(char[] password, PasswordHashEnvelope envelope,
                                             Optional<PepperReference> pepper) {
      return delegate.verify(password, envelope, pepper);
    }
  }

  @Nested
  @DisplayName("SL030 - the policy's acceptable providers are enforced")
  class ProviderAcceptance {

    /** A hash written by the second provider, with the right password. */
    private String secondProviderHash() {
      return pipeline(policy(SECOND_PROVIDER_ID, b -> { }), NoOpPepperService.INSTANCE)
          .service().hash(PASSWORD).encodedHash();
    }

    @Test
    @DisplayName("a registered provider the policy does not list is refused, with exactly one dummy KDF")
    void registeredButNotAcceptedProviderIsRefused() {
      String hash = secondProviderHash();
      Pipeline jdkOnly = pipeline(jdkPolicy(b -> { }), NoOpPepperService.INSTANCE);

      refused(jdkOnly, hash, InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED);
      assertEquals(List.of(DummyVerificationContext.ENVELOPE_VALIDATION_ERROR),
          jdkOnly.dummyRuns());
    }

    @Test
    @DisplayName("the same hash verifies once the policy accepts the provider, and is reported PROVIDER_DEPRECATED")
    void acceptedButNotPreferredProviderVerifies() {
      String hash = secondProviderHash();
      Pipeline accepting = pipeline(jdkPolicy(b -> b.addAcceptableProviderId(SECOND_PROVIDER_ID)),
          NoOpPepperService.INSTANCE);

      CredentialVerificationResult.Verified verified = assertInstanceOf(
          CredentialVerificationResult.Verified.class,
          accepting.service().verify(PASSWORD, hash));
      assertEquals(SECOND_PROVIDER_ID, verified.providerId());
      RehashDecision.Required rehash = assertInstanceOf(RehashDecision.Required.class,
          accepting.service().needsRehash(hash));
      assertEquals(RehashReason.PROVIDER_DEPRECATED, rehash.reason());
      assertTrue(accepting.dummyRuns().isEmpty(), "no dummy KDF on an evaluated hash");
    }

    @Test
    @DisplayName("a provider id that is not registered stays an unknown provider, accepted or not")
    void unregisteredProviderStaysUnknown() {
      String jdkHash = pipeline(jdkPolicy(b -> { }), NoOpPepperService.INSTANCE)
          .service().hash(PASSWORD).encodedHash();
      PasswordHashEnvelope envelope = PasswordHashCodec.DEFAULT.decode(jdkHash).envelope();
      String ghost = PasswordHashCodec.DEFAULT.encode(new PasswordHashEnvelope(
          envelope.formatVersion(), envelope.credentialType(), envelope.algorithm(),
          "ghost-provider", envelope.policyVersion(), envelope.pepperKeyId(),
          envelope.parameters(), envelope.innerHash()));

      Pipeline notListed = pipeline(jdkPolicy(b -> { }), NoOpPepperService.INSTANCE);
      refused(notListed, ghost, InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER);
      assertEquals(List.of(DummyVerificationContext.PROVIDER_MISSING), notListed.dummyRuns());

      Pipeline listed = pipeline(jdkPolicy(b -> b.addAcceptableProviderId("ghost-provider")),
          NoOpPepperService.INSTANCE);
      refused(listed, ghost, InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER);
      assertEquals(List.of(DummyVerificationContext.PROVIDER_MISSING), listed.dummyRuns());
    }

    @Test
    @DisplayName("an unregistered provider on a newer policy version is still reported NEWER_POLICY_VERSION")
    void newerPolicyVersionKeepsItsClassification() {
      String jdkHash = pipeline(jdkPolicy(b -> { }), NoOpPepperService.INSTANCE)
          .service().hash(PASSWORD).encodedHash();
      PasswordHashEnvelope envelope = PasswordHashCodec.DEFAULT.decode(jdkHash).envelope();
      String newerGhost = PasswordHashCodec.DEFAULT.encode(new PasswordHashEnvelope(
          envelope.formatVersion(), envelope.credentialType(), envelope.algorithm(),
          "ghost-provider", envelope.policyVersion() + 1, envelope.pepperKeyId(),
          envelope.parameters(), envelope.innerHash()));

      Pipeline jdkOnly = pipeline(jdkPolicy(b -> { }), NoOpPepperService.INSTANCE);
      refused(jdkOnly, newerGhost, InternalAuditEventType.VERIFICATION_FAILED_NEWER_POLICY_VERSION);
      assertEquals(List.of(DummyVerificationContext.ENVELOPE_VALIDATION_ERROR),
          jdkOnly.dummyRuns());
    }
  }

  @Nested
  @DisplayName("SL051 - the policy can require the pepper and restrict its keys")
  class RequiredPepper {

    private final byte[] k1 = randomKey();
    private final byte[] k2 = randomKey();

    private InMemoryPepperService activeK1() {
      return InMemoryPepperService.withActiveKey("k1", k1);
    }

    /** A hash without a pepper, as written before a pepper was introduced or planted. */
    private String unpepperedHash() {
      return pipeline(jdkPolicy(b -> { }), NoOpPepperService.INSTANCE)
          .service().hash(PASSWORD).encodedHash();
    }

    @Test
    @DisplayName("with requirePepper a hash without a pepper is refused, with exactly one dummy KDF")
    void requiredPepperRefusesUnpepperedHash() {
      Pipeline required = pipeline(jdkPolicy(b -> b.requirePepper(true)), activeK1());

      refused(required, unpepperedHash(),
          InternalAuditEventType.VERIFICATION_FAILED_PEPPER_REQUIRED);
      assertEquals(List.of(DummyVerificationContext.PEPPER_NOT_ACCEPTED), required.dummyRuns());
    }

    @Test
    @DisplayName("with requirePepper a hash peppered with the active key verifies and needs no rehash")
    void requiredPepperVerifiesPepperedHash() {
      Pipeline required = pipeline(jdkPolicy(b -> b.requirePepper(true)), activeK1());
      String peppered = required.service().hash(PASSWORD).encodedHash();

      CredentialVerificationResult.Verified verified = assertInstanceOf(
          CredentialVerificationResult.Verified.class,
          required.service().verify(PASSWORD, peppered));
      assertEquals(Optional.of("k1"), verified.pepperKeyId());
      assertInstanceOf(RehashDecision.NotRequired.class, required.service().needsRehash(peppered));
      assertTrue(required.dummyRuns().isEmpty(), "no dummy KDF on an evaluated hash");
    }

    @Test
    @DisplayName("without the setting a hash without a pepper still verifies and is reported PEPPER_KEY_ROTATED")
    void withoutSettingUnpepperedHashStillVerifies() {
      Pipeline optional = pipeline(jdkPolicy(b -> { }), activeK1());
      String hash = unpepperedHash();

      assertInstanceOf(CredentialVerificationResult.Verified.class,
          optional.service().verify(PASSWORD, hash));
      RehashDecision.Required rehash = assertInstanceOf(RehashDecision.Required.class,
          optional.service().needsRehash(hash));
      assertEquals(RehashReason.PEPPER_KEY_ROTATED, rehash.reason());
    }

    @Test
    @DisplayName("with accepted key ids {k2} a hash peppered with the still held key k1 is refused through the dummy path")
    void retiredKeyOutsideAcceptedSetIsRefused() {
      String k1Hash = pipeline(jdkPolicy(b -> { }), activeK1()).service()
          .hash(PASSWORD).encodedHash();
      InMemoryPepperService bothKeys = InMemoryPepperService.builder()
          .addKey("k1", k1).addKey("k2", k2).activeKeyId("k2").build();
      Pipeline onlyK2 = pipeline(jdkPolicy(b -> b.acceptPepperKeyId("k2")), bothKeys);

      refused(onlyK2, k1Hash, InternalAuditEventType.VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED);
      assertEquals(List.of(DummyVerificationContext.PEPPER_NOT_ACCEPTED), onlyK2.dummyRuns());

      // the same key set without the restriction verifies it and asks for a rehash to k2
      Pipeline unrestricted = pipeline(jdkPolicy(b -> { }), bothKeys);
      assertInstanceOf(CredentialVerificationResult.Verified.class,
          unrestricted.service().verify(PASSWORD, k1Hash));
    }

    @Test
    @DisplayName("the PEPPER_REQUIRED refusal waits for the same deadline as a peppered verification")
    void requiredPepperRefusalIsPaddedLikeAPepperedVerification() {
      // a hand-driven clock: the pacer records each deadline and moves the clock to it
      AtomicLong clock = new AtomicLong(1_000_000_000L);
      List<Long> deadlines = new CopyOnWriteArrayList<>();
      Duration floorDuration = Duration.ofMillis(150);
      VerificationCostFloor floor = VerificationCostFloor.of(floorDuration, clock::get,
          deadline -> {
            deadlines.add(deadline);
            clock.accumulateAndGet(deadline, Math::max);
          });
      Pipeline required = pipeline(jdkPolicy(b -> b.requirePepper(true)), activeK1(), floor);
      String peppered = required.service().hash(PASSWORD).encodedHash();
      String unpeppered = unpepperedHash();
      char[] wrong = "wrong horse battery".toCharArray();

      List<Runnable> outcomes = List.of(
          () -> required.service().verify(PASSWORD, unpeppered),
          () -> required.service().verify(PASSWORD, peppered),
          () -> required.service().verify(wrong, peppered));
      long start = 5_000_000_000L;
      for (Runnable outcome : outcomes) {
        deadlines.clear();
        clock.set(start);
        outcome.run();
        assertEquals(List.of(start + floorDuration.toNanos()), deadlines,
            "the refusal and both peppered outcomes are padded to start + floor");
        assertEquals(start + floorDuration.toNanos(), clock.get());
        start += 1_000_000_000L;
      }
      assertEquals(List.of(DummyVerificationContext.PEPPER_NOT_ACCEPTED), required.dummyRuns(),
          "only the refusal runs the dummy KDF");
    }

    @Test
    @DisplayName("a pipeline refuses a policy that requires a pepper its pepper service cannot supply")
    void constructionRefusesUnsatisfiablePepperSettings() {
      assertThrows(IllegalStateException.class,
          () -> pipeline(jdkPolicy(b -> b.requirePepper(true)), NoOpPepperService.INSTANCE));
      assertThrows(IllegalStateException.class,
          () -> pipeline(jdkPolicy(b -> b.acceptPepperKeyId("k2")), activeK1()));
    }
  }

  @Nested
  @DisplayName("SL039 - services built from one pepper builder own their keys")
  class SharedPepperBuilder {

    @Test
    @DisplayName("wiping one service leaves the other computing with the real key, not with 32 zero bytes")
    void wipeOfOneServiceKeepsTheOther() {
      byte[] key = randomKey();
      InMemoryPepperService.Builder builder =
          InMemoryPepperService.builder().addKey("k1", key).activeKeyId("k1");
      InMemoryPepperService first = builder.build();
      InMemoryPepperService second = builder.build();
      Pipeline login = pipeline(jdkPolicy(b -> { }), second);
      String before = login.service().hash(PASSWORD).encodedHash();

      first.wipe();

      assertInstanceOf(CredentialVerificationResult.Verified.class,
          login.service().verify(PASSWORD, before),
          "a hash written before the wipe still verifies through the other service");
      String after = login.service().hash(PASSWORD).encodedHash();
      Pipeline zeroKey = pipeline(jdkPolicy(b -> { }),
          InMemoryPepperService.withActiveKey("k1", new byte[PepperReference.MIN_KEY_BYTES]));
      refused(zeroKey, after, InternalAuditEventType.VERIFICATION_FAILED_MISMATCH);
      assertInstanceOf(CredentialVerificationResult.Verified.class,
          login.service().verify(PASSWORD, after));
    }
  }
}
