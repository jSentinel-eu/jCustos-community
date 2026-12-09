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
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB25 (CWE-693, CWE-703): a stored hash written under a newer policy version
 * &mdash; after a rollback of a version increment, or on a node still running
 * the previous policy during a rolling deployment &mdash; is refused by
 * default, as in 00.84.20, but now as its own internal type with a WARN line
 * instead of looking like a wrong password. A policy with
 * {@code rejectNewerPolicyVersions(false)} verifies it when its algorithm and
 * parameters satisfy the active policy. Real PBKDF2 provider,
 * real {@link DefaultPasswordHashValidator}, real policies; the dummy service
 * is counted through a JDK proxy over the real one.
 */
@DisplayName("SB25 - stored hashes of a newer policy version")
class NewerPolicyVersionTest {

  private static final char[] PASSWORD = "correct horse battery".toCharArray();

  private static PasswordHashPolicy policy(int version, int defaultIterations,
                                           int maxIterations,
                                           Consumer<DefaultPasswordHashPolicy.Builder> extra) {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(defaultIterations));
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>();
    min.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    min.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(maxIterations));
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    DefaultPasswordHashPolicy.Builder builder = DefaultPasswordHashPolicy.builder()
        .policyVersion(version)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max);
    extra.accept(builder);
    return builder.build();
  }

  /** The previous policy: version 1. */
  private static PasswordHashPolicy v1(Consumer<DefaultPasswordHashPolicy.Builder> extra) {
    return policy(1, 1500, 8000, extra);
  }

  /** The next policy: version 2 with otherwise identical bounds. */
  private static PasswordHashPolicy v2() {
    return policy(2, 1500, 8000, b -> { });
  }

  private record Pipeline(DefaultPasswordHashingService service,
                          List<DummyVerificationContext> dummyRuns) { }

  private static Pipeline pipeline(PasswordHashPolicy policy) {
    PasswordHashProviderRegistry registry =
        new PasswordHashProviderRegistry(List.of(new Pbkdf2PasswordHashProvider()));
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
        NoOpPepperService.INSTANCE,
        policy,
        new RehashDecisionEngine(),
        NoLimitKdfExecutionLimiter.INSTANCE,
        counting,
        VerificationCostFloor.of(Duration.ZERO));
    return new Pipeline(service, runs);
  }

  private static String hashUnderV2() {
    String hash = pipeline(v2()).service().hash(PASSWORD).encodedHash();
    assertEquals(2, PasswordHashCodec.DEFAULT.decode(hash).envelope().policyVersion());
    return hash;
  }

  @Test
  @DisplayName("rollback with rejectNewerPolicyVersions(false): a v2 hash verifies on a v1 node, is not rehashed, and a wrong password stays a mismatch")
  void rollbackKeepsRehashedAccountsWorking() {
    String v2Hash = hashUnderV2();
    Pipeline v1Node = pipeline(v1(b -> b.rejectNewerPolicyVersions(false)));

    CredentialVerificationResult result = v1Node.service().verify(PASSWORD, v2Hash);
    CredentialVerificationResult.Verified verified =
        assertInstanceOf(CredentialVerificationResult.Verified.class, result);
    assertEquals(2, verified.policyVersion());
    assertInstanceOf(RehashDecision.NotRequired.class, v1Node.service().needsRehash(v2Hash));

    CredentialVerificationResult.Failed wrong = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        v1Node.service().verify("wrong".toCharArray(), v2Hash));
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, wrong.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
        wrong.internalAuditEventType());
    assertTrue(v1Node.dummyRuns().isEmpty(), "no dummy KDF on an evaluated hash");
  }

  @Test
  @DisplayName("with rejectNewerPolicyVersions(false), rejectPolicyVersion(2) still refuses that version, with exactly one dummy KDF")
  void explicitRejectionStays() {
    String v2Hash = hashUnderV2();
    Pipeline v1Node = pipeline(v1(b -> b.rejectNewerPolicyVersions(false).rejectPolicyVersion(2)));

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, v1Node.service().verify(PASSWORD, v2Hash));
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        failed.internalAuditEventType());
    assertEquals(List.of(DummyVerificationContext.ENVELOPE_VALIDATION_ERROR),
        v1Node.dummyRuns());
  }

  @Test
  @DisplayName("with rejectNewerPolicyVersions(false) the bounds decide: a v2 hash above the v1 maximum is refused for its parameters")
  void boundsDecideNotTheVersionLabel() {
    PasswordHashPolicy raisedV2 = policy(2, 9000, 12000, b -> { });
    String v2Hash = pipeline(raisedV2).service().hash(PASSWORD).encodedHash();
    Pipeline v1Node = pipeline(v1(b -> b.rejectNewerPolicyVersions(false)));

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, v1Node.service().verify(PASSWORD, v2Hash));
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        failed.internalAuditEventType());
    assertEquals(1, v1Node.dummyRuns().size());
  }

  @Test
  @DisplayName("rejectNewerPolicyVersions(true): own internal type, INVALID_CREDENTIALS outside, one dummy KDF, WARN with both versions")
  void strictRefusalIsDistinguishableAndLogged() {
    String v2Hash = hashUnderV2();
    PasswordHashPolicy strictV1 = v1(b -> b.rejectNewerPolicyVersions(true));
    assertTrue(strictV1.rejectNewerPolicyVersions());
    Pipeline v1Node = pipeline(strictV1);

    Captured<CredentialVerificationResult> run =
        captureStdErr(() -> v1Node.service().verify(PASSWORD, v2Hash));

    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, run.value());
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_NEWER_POLICY_VERSION,
        failed.internalAuditEventType());
    assertEquals(List.of(DummyVerificationContext.ENVELOPE_VALIDATION_ERROR),
        v1Node.dummyRuns());

    String err = run.stderr();
    assertTrue(err.contains("WARN"), err);
    assertTrue(err.contains(DefaultPasswordHashingService.SYSTEM_FAILURE_LOG_KEY), err);
    assertTrue(err.contains("VERIFICATION_FAILED_NEWER_POLICY_VERSION"), err);
    assertTrue(err.contains("envelopePolicyVersion=2"), err);
    assertTrue(err.contains("activePolicyVersion=1"), err);
    assertFalse(err.contains(v2Hash), "the stored hash must never be logged");
    String derived = PasswordHashCodec.DEFAULT.decode(v2Hash).envelope().innerHash();
    assertFalse(err.contains(derived), "the derived hash must never be logged");
    assertFalse(err.contains(new String(PASSWORD)), "the password must never be logged");

    // a wrong password yields the same public outcome: no enumeration signal
    CredentialVerificationResult.Failed wrong = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        v1Node.service().verify("wrong".toCharArray(), v2Hash));
    assertEquals(failed.publicFailureType(), wrong.publicFailureType());
  }

  @Test
  @DisplayName("the default policy is strict: a v2 hash on a default v1 node is refused as NEWER_POLICY_VERSION, one dummy KDF")
  void defaultIsStrict() {
    String v2Hash = hashUnderV2();
    PasswordHashPolicy defaultV1 = v1(b -> { });
    assertTrue(defaultV1.rejectNewerPolicyVersions());
    Pipeline v1Node = pipeline(defaultV1);

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, v1Node.service().verify(PASSWORD, v2Hash));
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_NEWER_POLICY_VERSION,
        failed.internalAuditEventType());
    assertEquals(List.of(DummyVerificationContext.ENVELOPE_VALIDATION_ERROR),
        v1Node.dummyRuns());
  }

  @Test
  @DisplayName("a custom PasswordHashPolicy without an override keeps the strict default")
  void interfaceDefaultIsStrict() {
    PasswordHashPolicy base = v1(b -> { });
    PasswordHashPolicy custom = (PasswordHashPolicy) Proxy.newProxyInstance(
        PasswordHashPolicy.class.getClassLoader(),
        new Class<?>[] {PasswordHashPolicy.class},
        (proxy, method, args) -> method.isDefault()
            ? InvocationHandler.invokeDefault(proxy, method, args)
            : method.invoke(base, args));
    assertTrue(custom.rejectNewerPolicyVersions());
  }

  @Test
  @DisplayName("rollback-boundaries.md no longer lists the policy version increment as reversible")
  void playbookNoLongerCallsTheIncrementReversible() throws IOException {
    Path playbook = Path.of("../docs/security/credentials/playbooks/rollback-boundaries.md");
    assertTrue(Files.isRegularFile(playbook), "missing " + playbook.toAbsolutePath());
    String text = Files.readString(playbook, StandardCharsets.UTF_8);
    String reversible = section(text, "## Reversible");
    String conditional = section(text, "## Conditionally reversible");
    assertFalse(reversible.contains("Policy version increment"), reversible);
    assertTrue(conditional.contains("Policy version increment"), conditional);
  }

  private static String section(String markdown, String heading) {
    int start = markdown.indexOf("\n" + heading + "\n");
    assertTrue(start >= 0, "heading not found: " + heading);
    int next = markdown.indexOf("\n## ", start + heading.length() + 1);
    return next < 0 ? markdown.substring(start) : markdown.substring(start, next);
  }

  private static <T> Captured<T> captureStdErr(Supplier<T> action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      T value = action.get();
      return new Captured<>(value, buffer.toString(StandardCharsets.UTF_8));
    } finally {
      System.setErr(original);
    }
  }

  private record Captured<T>(T value, String stderr) { }
}
