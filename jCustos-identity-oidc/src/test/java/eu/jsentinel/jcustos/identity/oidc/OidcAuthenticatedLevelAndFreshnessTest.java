package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.UpstreamAuthentication;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * B3 (TOTP/bridge concept B.1, items 3 and 5; decision BR-2 a): {@code @OidcAuthenticated}
 * {@code minimumLevel} with precedence and {@code maxAge} against {@code auth_time}. The level is
 * rated by a real {@link UpstreamAssuranceTable} registered with {@link UpstreamAssuranceMappers};
 * local proofs come from a real {@link AuthenticationAssurance} handed over in the access context;
 * time from a fixed {@link Clock}. No mocks.
 */
@DisplayName("B3 — @OidcAuthenticated minimumLevel (precedence) and maxAge (freshness)")
class OidcAuthenticatedLevelAndFreshnessTest {

  private static final String ISSUER = "https://idp.example";
  private static final String OTHER_ISSUER = "https://other.example";
  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");
  private static final JCustosSubject SUBJECT =
      new JCustosSubject("alice", "Alice", Set.of(), Set.of());

  private final OidcAuthenticatedEvaluator evaluator =
      new OidcAuthenticatedEvaluator(Clock.fixed(NOW, ZoneOffset.UTC));

  @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR)
  private static final class MultiFactor {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.PHISHING_RESISTANT)
  private static final class PhishingResistant {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.HARDWARE_BOUND)
  private static final class HardwareBound {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.SINGLE_FACTOR, maxAge = -5)
  private static final class NothingExtra {
  }

  @OidcAuthenticated(maxAge = 300)
  private static final class FiveMinutes {
  }

  @OidcAuthenticated(maxAge = 0)
  private static final class RightNow {
  }

  @OidcAuthenticated(maxAge = Long.MAX_VALUE)
  private static final class Unlimited {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR, maxAge = 300)
  private static final class MultiFactorWithinFiveMinutes {
  }

  @OidcAuthenticated(acrValues = {"loa2"}, minimumLevel = AssuranceLevel.HARDWARE_BOUND,
      maxAge = 60)
  private static final class AllThree {
  }

  @BeforeEach
  void registerMapper() {
    JCustosServiceResolver.resetAll();
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa1", AssuranceLevel.SINGLE_FACTOR)
        .acr("loa2", AssuranceLevel.MULTI_FACTOR)
        .acr("loa3", AssuranceLevel.PHISHING_RESISTANT)
        .acr("loa4", AssuranceLevel.HARDWARE_BOUND)
        .amr("pwd", AssuranceLevel.SINGLE_FACTOR)
        .amr("mfa", AssuranceLevel.MULTI_FACTOR)
        .build().getOrThrow());
  }

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private static OidcAuthenticated annotation(Class<?> holder) {
    return holder.getAnnotation(OidcAuthenticated.class);
  }

  private static Map<String, Object> login(String issuer, String acr, List<String> amr,
                                           Instant authTime) {
    return new FederatedLoginFacts(issuer, Optional.ofNullable(acr), amr,
        Optional.ofNullable(authTime)).toAttributes();
  }

  private AuthorizationDecision evaluate(Map<String, Object> attributes, Class<?> holder) {
    return evaluator.evaluate(
        new AccessContext(Optional.of(SUBJECT), "route", "Secure", "view", attributes),
        annotation(holder));
  }

  private static AuthorizationDecision.StepUpRequired stepUp(AuthorizationDecision decision) {
    return assertInstanceOf(AuthorizationDecision.StepUpRequired.class, decision);
  }

  @Nested
  @DisplayName("minimumLevel with precedence")
  class MinimumLevel {

    @Test
    @DisplayName("the level the mapper assigns meets the same requirement")
    void sameLevelGranted() {
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, "loa2", List.of(), NOW), MultiFactor.class));
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, "loa4", List.of(), NOW), HardwareBound.class));
    }

    @Test
    @DisplayName("precedence: a stronger level meets a weaker requirement")
    void strongerLevelMeetsWeakerRequirement() {
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, "loa4", List.of(), NOW), MultiFactor.class));
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, "loa3", List.of(), NOW), PhishingResistant.class));
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, null, List.of("pwd", "mfa"), NOW), MultiFactor.class));
    }

    @Test
    @DisplayName("a weaker level asks for a step-up whose method follows the missing level")
    void weakerLevelStepsUp() {
      AuthorizationDecision.StepUpRequired mfa =
          stepUp(evaluate(login(ISSUER, "loa1", List.of("mfa"), NOW), MultiFactor.class));
      assertEquals("MFA", mfa.method());
      assertTrue(mfa.reason().contains("MULTI_FACTOR"), mfa.reason());

      assertEquals("HARDWARE",
          stepUp(evaluate(login(ISSUER, "loa2", List.of(), NOW), PhishingResistant.class)).method());
      assertEquals("HARDWARE",
          stepUp(evaluate(login(ISSUER, "loa3", List.of(), NOW), HardwareBound.class)).method());
    }

    @Test
    @DisplayName("BR-2: unknown acr/amr values count as SINGLE_FACTOR - step-up, never a refusal")
    void unknownValuesAreSingleFactor() {
      AuthorizationDecision decision =
          evaluate(login(ISSUER, "platinum", List.of("retina-x"), NOW), MultiFactor.class);
      assertEquals("MFA", stepUp(decision).method());
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, "platinum", List.of("retina-x"), NOW), NothingExtra.class),
          "the login itself stays valid");
    }

    @Test
    @DisplayName("B1-D2: another issuer's claims are not rated by the issuer-bound mapper")
    void otherIssuerIsSingleFactor() {
      assertEquals("MFA",
          stepUp(evaluate(login(OTHER_ISSUER, "loa4", List.of("mfa"), NOW), MultiFactor.class))
              .method());
    }

    @Test
    @DisplayName("without a registered mapper every federated login is SINGLE_FACTOR")
    void noMapperIsSingleFactor() {
      JCustosServiceResolver.resetAll();
      assertEquals("MFA",
          stepUp(evaluate(login(ISSUER, "loa4", List.of("mfa"), NOW), MultiFactor.class)).method());
    }

    @Test
    @DisplayName("a failing mapper counts as SINGLE_FACTOR")
    void failingMapperIsSingleFactor() {
      UpstreamAssuranceMappers.use((issuer, acr, amr) -> {
        throw new IllegalStateException("mapper down");
      });
      assertEquals("MFA",
          stepUp(evaluate(login(ISSUER, "loa4", List.of(), NOW), MultiFactor.class)).method());
    }

    @Test
    @DisplayName("SINGLE_FACTOR and a negative maxAge ask for nothing beyond the OIDC login")
    void defaultsAskForNothing() {
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, null, List.of(), null), NothingExtra.class));
      OidcAuthenticated plain = annotation(PlainAnnotation.class);
      assertEquals(AssuranceLevel.SINGLE_FACTOR, plain.minimumLevel());
      assertEquals(-1L, plain.maxAge());
    }
  }

  @OidcAuthenticated
  private static final class PlainAnnotation {
  }

  @Nested
  @DisplayName("local proofs of the session (concept B.1, item 5)")
  class LocalProofs {

    private Map<String, Object> withAssurance(Map<String, Object> login,
                                              AuthenticationAssurance assurance) {
      Map<String, Object> attributes = new HashMap<>(login);
      attributes.put(AuthenticationAssuranceLookups.ATTRIBUTE_KEY, assurance);
      return attributes;
    }

    private AuthenticationAssurance assurance(String subject, AuthenticationProof... proofs) {
      AuthenticationAssurance assurance = AuthenticationAssurance.first(SessionId.of("s-1"),
          TenantId.DEFAULT, SubjectId.of(subject), proofs[0], NOW);
      for (int i = 1; i < proofs.length; i++) {
        assurance = assurance.withProof(proofs[i], NOW);
      }
      return assurance;
    }

    @Test
    @DisplayName("a federated password login plus a local TOTP code reaches MULTI_FACTOR")
    void localTotpRaisesFederatedPassword() {
      Map<String, Object> login = login(ISSUER, null, List.of("pwd"), NOW);
      assertEquals("MFA", stepUp(evaluate(login, MultiFactor.class)).method());

      AuthorizationDecision decision = evaluate(
          withAssurance(login, assurance("alice", AuthenticationProof.totp(NOW))),
          MultiFactor.class);
      assertInstanceOf(AuthorizationDecision.Granted.class, decision);
    }

    @Test
    @DisplayName("a local device-bound key raises the level to HARDWARE_BOUND, the maximum of both sides")
    void localKeyRaisesToHardware() {
      AuthorizationDecision decision = evaluate(
          withAssurance(login(ISSUER, "loa1", List.of(), NOW),
              assurance("alice", AuthenticationProof.deviceBoundKey(NOW, true))),
          HardwareBound.class);
      assertInstanceOf(AuthorizationDecision.Granted.class, decision);
    }

    @Test
    @DisplayName("the stored federated proof is not read: the facts are re-rated with the mapper the adapters record with")
    void storedFederatedProofIsReplacedByTheFacts() {
      UpstreamAuthentication inflated = new UpstreamAuthentication(ISSUER, Optional.of("loa1"),
          Set.of(), AssuranceLevel.HARDWARE_BOUND);
      AuthorizationDecision decision = evaluate(
          withAssurance(login(ISSUER, "loa1", List.of(), NOW),
              assurance("alice", AuthenticationProof.federated(NOW, inflated))),
          HardwareBound.class);
      assertEquals("HARDWARE", stepUp(decision).method());
    }

    @Test
    @DisplayName("CWE-863: an assurance naming another issuer contributes nothing")
    void assuranceOfAnotherIssuerIsIgnored() {
      UpstreamAuthentication other = new UpstreamAuthentication(OTHER_ISSUER, Optional.empty(),
          Set.of(), AssuranceLevel.SINGLE_FACTOR);
      AuthorizationDecision decision = evaluate(
          withAssurance(login(ISSUER, "loa1", List.of(), NOW),
              assurance("alice", AuthenticationProof.federated(NOW, other),
                  AuthenticationProof.deviceBoundKey(NOW, true))),
          HardwareBound.class);
      assertEquals("HARDWARE", stepUp(decision).method());
    }

    @Test
    @DisplayName("CWE-384: an assurance of another subject contributes nothing")
    void assuranceOfAnotherSubjectIsIgnored() {
      AuthorizationDecision decision = evaluate(
          withAssurance(login(ISSUER, "loa1", List.of(), NOW),
              assurance("mallory", AuthenticationProof.deviceBoundKey(NOW, true))),
          HardwareBound.class);
      assertEquals("HARDWARE", stepUp(decision).method());
    }
  }

  @Nested
  @DisplayName("maxAge against auth_time")
  class Freshness {

    @Test
    @DisplayName("an auth_time within maxAge is fresh, the boundary included")
    void withinMaxAgeIsFresh() {
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, null, List.of(), NOW.minusSeconds(299)), FiveMinutes.class));
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, null, List.of(), NOW.minusSeconds(300)), FiveMinutes.class));
    }

    @Test
    @DisplayName("an older auth_time asks for a new authentication (STRONG)")
    void olderIsStale() {
      AuthorizationDecision.StepUpRequired stale = stepUp(
          evaluate(login(ISSUER, null, List.of(), NOW.minusSeconds(301)), FiveMinutes.class));
      assertEquals(OidcAuthenticatedEvaluator.METHOD_STRONG, stale.method());
      assertTrue(stale.reason().contains("300"), stale.reason());
    }

    @Test
    @DisplayName("a login without auth_time is not fresh")
    void missingAuthTimeIsStale() {
      assertEquals("STRONG",
          stepUp(evaluate(login(ISSUER, null, List.of(), null), FiveMinutes.class)).method());
    }

    @Test
    @DisplayName("an auth_time more than a minute in the future is not fresh; within the skew it is")
    void futureAuthTime() {
      assertEquals("STRONG", stepUp(evaluate(
          login(ISSUER, null, List.of(), NOW.plus(Duration.ofSeconds(61))), FiveMinutes.class))
          .method());
      assertInstanceOf(AuthorizationDecision.Granted.class, evaluate(
          login(ISSUER, null, List.of(), NOW.plus(Duration.ofSeconds(60))), FiveMinutes.class));
    }

    @Test
    @DisplayName("maxAge 0 is met only by an auth_time that is not in the past")
    void zeroMaxAge() {
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, null, List.of(), NOW), RightNow.class));
      assertEquals("STRONG",
          stepUp(evaluate(login(ISSUER, null, List.of(), NOW.minusSeconds(1)), RightNow.class))
              .method());
    }

    @Test
    @DisplayName("a maxAge beyond the range of Instant (Long.MAX_VALUE) asks for any auth_time and never throws")
    void hugeMaxAgeDoesNotThrow() {
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, null, List.of(), Instant.EPOCH), Unlimited.class));
      assertInstanceOf(AuthorizationDecision.Granted.class,
          evaluate(login(ISSUER, null, List.of(), Instant.MIN), Unlimited.class));
      assertEquals("STRONG",
          stepUp(evaluate(login(ISSUER, null, List.of(), null), Unlimited.class)).method(),
          "without auth_time the login is still not fresh");
      assertEquals(Instant.MIN, OidcAuthenticatedEvaluator.oldestFresh(NOW, Long.MAX_VALUE));
      assertEquals(NOW.minusSeconds(300), OidcAuthenticatedEvaluator.oldestFresh(NOW, 300));
      long reachable = NOW.getEpochSecond() - Instant.MIN.getEpochSecond();
      assertEquals(Instant.MIN, OidcAuthenticatedEvaluator.oldestFresh(NOW, reachable));
      assertEquals(Instant.MIN.plusSeconds(1),
          OidcAuthenticatedEvaluator.oldestFresh(NOW, reachable - 1));
    }

    @Test
    @DisplayName("a local proof does not refresh the federated login")
    void localProofDoesNotRefresh() {
      Map<String, Object> attributes =
          new HashMap<>(login(ISSUER, "loa2", List.of(), NOW.minusSeconds(3600)));
      attributes.put(AuthenticationAssuranceLookups.ATTRIBUTE_KEY,
          AuthenticationAssurance.first(SessionId.of("s-1"), TenantId.DEFAULT,
              SubjectId.of("alice"), AuthenticationProof.totp(NOW), NOW));
      assertEquals("STRONG", stepUp(evaluate(attributes, MultiFactorWithinFiveMinutes.class))
          .method());
    }
  }

  @Nested
  @DisplayName("combined requirements")
  class Combined {

    @Test
    @DisplayName("level and freshness both met grant access")
    void bothMet() {
      assertInstanceOf(AuthorizationDecision.Granted.class, evaluate(
          login(ISSUER, "loa2", List.of(), NOW.minusSeconds(10)),
          MultiFactorWithinFiveMinutes.class));
    }

    @Test
    @DisplayName("every unmet requirement is named; the method is the strongest one")
    void allUnmet() {
      AuthorizationDecision.StepUpRequired decision = stepUp(evaluate(
          login(ISSUER, "loa1", List.of(), NOW.minusSeconds(3600)), AllThree.class));
      assertEquals("HARDWARE", decision.method());
      assertTrue(decision.reason().contains("acr [loa2] required"), decision.reason());
      assertTrue(decision.reason().contains("HARDWARE_BOUND"), decision.reason());
      assertTrue(decision.reason().contains("60"), decision.reason());
    }

    @Test
    @DisplayName("acrValues keeps its exact comparison: a stronger acr does not match it")
    void acrValuesStaysExact() {
      AuthorizationDecision.StepUpRequired decision = stepUp(evaluate(
          login(ISSUER, "loa4", List.of(), NOW), AllThree.class));
      assertEquals("STRONG", decision.method(),
          "only the acr list is unmet (its method derives from the value as before); level and "
              + "freshness are met");
      assertEquals("acr [loa2] required", decision.reason());
    }

    @Test
    @DisplayName("staleness alone after a met level keeps the STRONG method, an unmet level outranks it")
    void methodRanking() {
      assertEquals("STRONG", stepUp(evaluate(
          login(ISSUER, "loa2", List.of(), NOW.minusSeconds(301)),
          MultiFactorWithinFiveMinutes.class)).method());
      assertEquals("MFA", stepUp(evaluate(
          login(ISSUER, "loa1", List.of(), NOW.minusSeconds(301)),
          MultiFactorWithinFiveMinutes.class)).method());
    }

    @Test
    @DisplayName("the issuer checks still come first: no OIDC login is Unauthenticated, not a step-up")
    void noLoginIsUnauthenticated() {
      assertInstanceOf(AuthorizationDecision.Unauthenticated.class, evaluator.evaluate(
          new AccessContext(Optional.of(SUBJECT), "route", "Secure", "view", Map.of()),
          annotation(AllThree.class)));
    }
  }

  @Test
  @DisplayName("the mapper registry is the one the adapters use")
  void sharedMapper() {
    UpstreamAssuranceMapper registered = UpstreamAssuranceMappers.current();
    assertTrue(registered.recognizesAcr(ISSUER, "loa3"));
  }
}
