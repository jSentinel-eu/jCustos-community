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
package eu.jsentinel.jcustos.oidc.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.UpstreamAuthentication;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * B3 (TOTP/bridge concept B.1, item 2; decision BR-2 a): the registry and the one place where a
 * mapper is applied. Real mappers, the log read from the real SLF4J simple logger on
 * {@code System.err}; no mocks.
 */
@DisplayName("B3 — UpstreamAssuranceMappers: unknown values give SINGLE_FACTOR and are logged once")
class UpstreamAssuranceMappersTest {

  private static final String ISSUER = "https://idp.example";
  private static final Instant AUTH_TIME = Instant.parse("2026-12-14T08:00:00Z");
  private static final Instant ACCEPTED = Instant.parse("2026-12-14T08:00:05Z");

  private static final UpstreamAssuranceMapper TABLE = UpstreamAssuranceTable.forIssuer(ISSUER)
      .acr("gold", AssuranceLevel.HARDWARE_BOUND)
      .amr("mfa", AssuranceLevel.MULTI_FACTOR)
      .amr("pwd", AssuranceLevel.SINGLE_FACTOR)
      .build().getOrThrow();

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private static FederatedLoginFacts facts(String acr, List<String> amr) {
    return new FederatedLoginFacts(ISSUER, Optional.ofNullable(acr), amr, Optional.of(AUTH_TIME));
  }

  @Test
  @DisplayName("without a registered mapper every federated login counts as SINGLE_FACTOR")
  void noMapperMeansSingleFactor() {
    assertFalse(UpstreamAssuranceMappers.isConfigured());
    UpstreamAuthentication upstream =
        UpstreamAssuranceMappers.assess(facts("phrh", List.of("hwk", "mfa")));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, upstream.level());
    assertEquals(Optional.of("phrh"), upstream.acr(), "the claims are kept as the provider sent them");
    assertEquals(List.of("hwk", "mfa"), List.copyOf(upstream.amr()));
  }

  @Test
  @DisplayName("use() registers the mapper, resetAll() removes it")
  void registry() {
    UpstreamAssuranceMappers.use(TABLE);
    assertTrue(UpstreamAssuranceMappers.isConfigured());
    assertSame(TABLE, UpstreamAssuranceMappers.current());
    assertEquals(AssuranceLevel.HARDWARE_BOUND,
        UpstreamAssuranceMappers.assess(facts("gold", List.of())).level());

    JCustosServiceResolver.resetAll();

    assertFalse(UpstreamAssuranceMappers.isConfigured());
    assertEquals(AssuranceLevel.SINGLE_FACTOR,
        UpstreamAssuranceMappers.assess(facts("gold", List.of())).level());
  }

  @Test
  @DisplayName("BR-2: unknown acr and amr values give SINGLE_FACTOR, are logged once each and never refuse the login")
  void unknownValuesAreLoggedOnce() {
    String first = capturingLog(() ->
        UpstreamAssuranceMappers.assess(TABLE, facts("silver", List.of("pwd", "face-id"))));
    assertTrue(first.contains("Issuer " + ISSUER + " sent the acr value 'silver'"), first);
    assertTrue(first.contains("sent the amr value 'face-id'"), first);
    assertFalse(first.contains("'pwd'"), "a known value is not logged: " + first);

    List<UpstreamAuthentication> again = new ArrayList<>();
    String second = capturingLog(() -> again.add(
        UpstreamAssuranceMappers.assess(TABLE, facts("silver", List.of("face-id")))));
    assertFalse(second.contains("silver") || second.contains("face-id"),
        "each value is logged once: " + second);
    assertEquals(AssuranceLevel.SINGLE_FACTOR, again.getFirst().level());
  }

  @Test
  @DisplayName("a known acr decides even when an amr value is unknown")
  void knownAcrWithUnknownAmr() {
    UpstreamAuthentication upstream =
        UpstreamAssuranceMappers.assess(TABLE, facts("gold", List.of("vendor-x")));
    assertEquals(AssuranceLevel.HARDWARE_BOUND, upstream.level());
  }

  @Test
  @DisplayName("a failing mapper and a mapper answering null give SINGLE_FACTOR and a warning")
  void misbehavingMappers() {
    UpstreamAssuranceMapper failing = (issuer, acr, amr) -> {
      throw new IllegalStateException("boom");
    };
    List<UpstreamAuthentication> result = new ArrayList<>();
    String log = capturingLog(() -> result.add(
        UpstreamAssuranceMappers.assess(failing, facts("gold", List.of("mfa")))));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, result.getFirst().level());
    assertTrue(log.contains("The upstream assurance mapper failed (java.lang.IllegalStateException) "
        + "for issuer " + ISSUER), log);
    assertFalse(log.contains("boom"), "the exception message is not logged: " + log);

    UpstreamAssuranceMapper answeringNull = (issuer, acr, amr) -> null;
    String nullLog = capturingLog(() -> result.add(
        UpstreamAssuranceMappers.assess(answeringNull, facts("gold", List.of()))));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, result.getLast().level());
    assertTrue(nullLog.contains("answered null"), nullLog);
  }

  @Test
  @DisplayName("a mapper failing only in recognize* keeps its level; only the diagnostic is lost")
  void failingRecognizeKeepsTheLevel() {
    UpstreamAssuranceMapper mapper = new UpstreamAssuranceMapper() {
      @Override
      public Optional<AssuranceLevel> levelOf(String issuer, Optional<String> acr,
                                              Set<String> amr) {
        return Optional.of(AssuranceLevel.MULTI_FACTOR);
      }

      @Override
      public boolean recognizesAmr(String issuer, String amr) {
        throw new IllegalArgumentException("broken");
      }
    };
    List<UpstreamAuthentication> result = new ArrayList<>();
    String log = capturingLog(() -> result.add(
        UpstreamAssuranceMappers.assess(mapper, facts(null, List.of("otp")))));
    assertEquals(AssuranceLevel.MULTI_FACTOR, result.getFirst().level());
    assertTrue(log.contains("while checking for unknown values"), log);
  }

  @Test
  @DisplayName("blank acr and amr values are dropped before rating")
  void blankValuesAreDropped() {
    UpstreamAuthentication upstream =
        UpstreamAssuranceMappers.assess(TABLE, facts(" ", List.of(" ", "mfa", "")));
    assertEquals(Optional.empty(), upstream.acr());
    assertEquals(Set.of("mfa"), upstream.amr());
    assertEquals(AssuranceLevel.MULTI_FACTOR, upstream.level());
  }

  @Test
  @DisplayName("federatedProof is dated with auth_time, without one with UNKNOWN_AUTH_TIME")
  void federatedProofDating() {
    AuthenticationProof proof =
        UpstreamAssuranceMappers.federatedProof(TABLE, facts("gold", List.of()));
    assertEquals(ProofMethod.FEDERATED, proof.method());
    assertEquals(AUTH_TIME, proof.at());
    assertEquals(AssuranceLevel.HARDWARE_BOUND, proof.upstream().orElseThrow().level());

    FederatedLoginFacts withoutAuthTime =
        new FederatedLoginFacts(ISSUER, Optional.empty(), List.of("pwd"), Optional.empty());
    AuthenticationProof undated =
        UpstreamAssuranceMappers.federatedProof(TABLE, withoutAuthTime);
    assertEquals(UpstreamAssuranceMappers.UNKNOWN_AUTH_TIME, undated.at());
    assertEquals(Instant.EPOCH, undated.at());
    assertEquals(AssuranceLevel.SINGLE_FACTOR, undated.upstream().orElseThrow().level());
  }

  @Test
  @DisplayName("federatedProof(facts) rates with the registered mapper, the one the adapters use")
  void federatedProofWithTheRegisteredMapper() {
    assertEquals(AssuranceLevel.SINGLE_FACTOR, UpstreamAssuranceMappers
        .federatedProof(facts("gold", List.of())).upstream().orElseThrow().level());
    UpstreamAssuranceMappers.use(TABLE);
    assertEquals(AssuranceLevel.HARDWARE_BOUND, UpstreamAssuranceMappers
        .federatedProof(facts("gold", List.of())).upstream().orElseThrow().level());
  }

  @Nested
  @DisplayName("a login without auth_time is never fresh for a step-up requirement")
  class WithoutAuthTime {

    private final Instant callback = ACCEPTED;
    private final FederatedLoginFacts undatedMfa =
        new FederatedLoginFacts(ISSUER, Optional.empty(), List.of("mfa"), Optional.empty());
    private final FederatedLoginFacts undatedPwd =
        new FederatedLoginFacts(ISSUER, Optional.empty(), List.of("pwd"), Optional.empty());

    private AuthenticationAssurance assurance(AuthenticationProof... proofs) {
      AuthenticationAssurance assurance = AuthenticationAssurance.first(SessionId.of("s-1"),
          TenantId.DEFAULT, SubjectId.of("alice"), proofs[0], callback);
      for (int i = 1; i < proofs.length; i++) {
        assurance = assurance.withProof(proofs[i], callback);
      }
      return assurance;
    }

    @Test
    @DisplayName("an undated multi-factor login does not meet a fresh MULTI_FACTOR requirement right after the callback")
    void undatedProofIsNotFresh() {
      AuthenticationProof proof = UpstreamAssuranceMappers.federatedProof(TABLE, undatedMfa);
      StepUpRequirement requirement = new StepUpRequirement(StepUpRequirement.DEFAULT_MAX_AGE,
          EnumSet.of(ProofMethod.FEDERATED, ProofMethod.TOTP), false, "fresh login")
          .withMinimumLevel(AssuranceLevel.MULTI_FACTOR);

      assertFalse(requirement.isFresh(proof, callback));
      assertTrue(requirement.satisfiedBy(assurance(proof), callback,
          AssuranceVocabulary.standard()).isEmpty());

      AuthenticationProof dated = UpstreamAssuranceMappers.federatedProof(TABLE,
          new FederatedLoginFacts(ISSUER, Optional.empty(), List.of("mfa"),
              Optional.of(callback.minusSeconds(5))));
      assertTrue(requirement.satisfiedBy(assurance(dated), callback,
          AssuranceVocabulary.standard()).isPresent(), "the same login with auth_time is fresh");
    }

    @Test
    @DisplayName("an undated federated password does not lift a fresh TOTP code to MULTI_FACTOR")
    void undatedPasswordDoesNotLiftFreshTotp() {
      AuthenticationAssurance assurance = assurance(
          UpstreamAssuranceMappers.federatedProof(TABLE, undatedPwd),
          AuthenticationProof.totp(callback));
      StepUpRequirement requirement = StepUpRequirement.secondFactor(
          StepUpRequirement.DEFAULT_MAX_AGE).withMinimumLevel(AssuranceLevel.MULTI_FACTOR);

      assertTrue(requirement.satisfiedBy(assurance, callback, AssuranceVocabulary.standard())
          .isEmpty(), "only the TOTP code is fresh, and it alone is no MULTI_FACTOR");

      AuthenticationAssurance datedPassword = assurance(
          UpstreamAssuranceMappers.federatedProof(TABLE, new FederatedLoginFacts(ISSUER,
              Optional.empty(), List.of("pwd"), Optional.of(callback.minusSeconds(5)))),
          AuthenticationProof.totp(callback));
      assertTrue(requirement.satisfiedBy(datedPassword, callback, AssuranceVocabulary.standard())
          .isPresent(), "a fresh, dated federated password plus the TOTP code is MULTI_FACTOR");
    }
  }

  @Test
  @DisplayName("CWE-117: logged values are cut and stripped of non-printable characters")
  void loggedValuesArePrintable() {
    assertEquals("a?b?c", UpstreamAssuranceMappers.printable("a\nb\u0007c"));
    assertEquals("x".repeat(UpstreamAssuranceMappers.MAX_LOGGED_LENGTH) + "...",
        UpstreamAssuranceMappers.printable("x".repeat(500)));
    assertEquals("caf?", UpstreamAssuranceMappers.printable("café"));

    String log = capturingLog(() -> UpstreamAssuranceMappers.assess(TABLE,
        facts(null, List.of("evil\nINFO forged line"))));
    assertTrue(log.contains("'evil?INFO forged line'"), log);
  }

  @Test
  @DisplayName("at most MAX_LOGGED_VALUES distinct values are remembered; beyond that nothing is logged")
  void loggingIsBounded() {
    for (int i = 0; i < UpstreamAssuranceMappers.MAX_LOGGED_VALUES; i++) {
      UpstreamAssuranceMappers.assess(TABLE, facts(null, List.of("value-" + i)));
    }
    String log = capturingLog(() ->
        UpstreamAssuranceMappers.assess(TABLE, facts(null, List.of("one-too-many"))));
    assertFalse(log.contains("one-too-many"), log);

    JCustosServiceResolver.resetAll();
    String afterReset = capturingLog(() ->
        UpstreamAssuranceMappers.assess(TABLE, facts(null, List.of("one-too-many"))));
    assertTrue(afterReset.contains("one-too-many"), "the reset forgets the memory: " + afterReset);
  }

  @Test
  @DisplayName("RF17: acrOf asks the registered mapper; without one, or for another issuer, it names nothing")
  void acrOfUsesTheRegisteredMapper() {
    assertEquals(Optional.empty(), UpstreamAssuranceMappers.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND),
        "no mapper registered: no acr, never the jCustos vocabulary");
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("gold", AssuranceLevel.HARDWARE_BOUND)
        .acrForLevel(AssuranceLevel.HARDWARE_BOUND, "gold")
        .build().getOrThrow());
    assertEquals(Optional.of("gold"),
        UpstreamAssuranceMappers.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND));
    assertEquals(Optional.empty(),
        UpstreamAssuranceMappers.acrOf("https://other.example", AssuranceLevel.HARDWARE_BOUND));
    assertEquals(Optional.empty(), UpstreamAssuranceMappers.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
  }

  @Test
  @DisplayName("RF17: acrOf never throws for a failing mapper, a null or a blank answer")
  void acrOfToleratesMisbehavingMappers() {
    UpstreamAssuranceMapper failing = new UpstreamAssuranceMapper() {
      @Override
      public Optional<AssuranceLevel> levelOf(String issuer, Optional<String> acr, Set<String> amr) {
        return Optional.empty();
      }

      @Override
      public Optional<String> acrOf(String issuer, AssuranceLevel level) {
        throw new IllegalStateException("mapper down");
      }
    };
    String log = capturingLog(() -> assertEquals(Optional.empty(),
        UpstreamAssuranceMappers.acrOf(failing, ISSUER, AssuranceLevel.MULTI_FACTOR)));
    assertTrue(log.contains("IllegalStateException"), log);
    assertFalse(log.contains("mapper down"), "only the exception class is logged: " + log);

    UpstreamAssuranceMapper nullAnswer = new UpstreamAssuranceMapper() {
      @Override
      public Optional<AssuranceLevel> levelOf(String issuer, Optional<String> acr, Set<String> amr) {
        return Optional.empty();
      }

      @Override
      public Optional<String> acrOf(String issuer, AssuranceLevel level) {
        return null;
      }
    };
    assertEquals(Optional.empty(),
        UpstreamAssuranceMappers.acrOf(nullAnswer, ISSUER, AssuranceLevel.MULTI_FACTOR));

    UpstreamAssuranceMapper blankAnswer = new UpstreamAssuranceMapper() {
      @Override
      public Optional<AssuranceLevel> levelOf(String issuer, Optional<String> acr, Set<String> amr) {
        return Optional.empty();
      }

      @Override
      public Optional<String> acrOf(String issuer, AssuranceLevel level) {
        return Optional.of("  ");
      }
    };
    assertEquals(Optional.empty(),
        UpstreamAssuranceMappers.acrOf(blankAnswer, ISSUER, AssuranceLevel.MULTI_FACTOR));
  }

  private static String capturingLog(Runnable work) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      work.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }
}
