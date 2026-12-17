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

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * B4 (TOTP/bridge concept B.1, item 4): what a step-up at the identity provider asks for, derived
 * from {@link OidcAuthenticated}, and the hints the evaluator names for the REST challenge.
 * Table-driven over real annotations; no mocking framework.
 */
@DisplayName("B4 — FederatedStepUpRequest: acr_values, max_age and prompt of a step-up at the IdP")
class FederatedStepUpRequestTest {

  private static final String ISSUER = "https://idp.example";
  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");

  @OidcAuthenticated
  private static final class OidcOnly {
  }

  @OidcAuthenticated(acrValues = {"gold", "silver"})
  private static final class ExactAcr {
  }

  @OidcAuthenticated(acrValues = {"gold"}, minimumLevel = AssuranceLevel.HARDWARE_BOUND)
  private static final class ExactAcrAndLevel {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR)
  private static final class MultiFactor {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.PHISHING_RESISTANT)
  private static final class PhishingResistant {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.HARDWARE_BOUND, maxAge = 0)
  private static final class HardwareRightNow {
  }

  @OidcAuthenticated(maxAge = 300)
  private static final class FiveMinutes {
  }

  @OidcAuthenticated(acrValues = {"gold\"", "bad value"})
  private static final class UnsafeAcr {
  }

  @OidcAuthenticated(acrValues = {"gold\"", "silver"})
  private static final class PartlyUnsafeAcr {
  }

  @BeforeEach
  @AfterEach
  void resetMapper() {
    JCustosServiceResolver.resetAll();
  }

  private static OidcAuthenticated annotation(Class<?> holder) {
    return holder.getAnnotation(OidcAuthenticated.class);
  }

  private static FederatedStepUpRequest request(Class<?> holder) {
    return FederatedStepUpRequest.forAnnotation(annotation(holder)).orElseThrow(
        () -> new AssertionError("a step-up is expected for " + holder.getSimpleName()));
  }

  @Test
  @DisplayName("an annotation that only asks for an OIDC login asks nothing of a step-up")
  void nothingToAsk() {
    assertEquals(Optional.empty(), FederatedStepUpRequest.forAnnotation(annotation(OidcOnly.class)));
  }

  @Test
  @DisplayName("acrValues are requested exactly, in order; a level next to them adds no acr")
  void exactAcrValues() {
    assertEquals(new FederatedStepUpRequest(List.of("gold", "silver"), Optional.empty(), false),
        request(ExactAcr.class));
    assertEquals(List.of("gold"), request(ExactAcrAndLevel.class).acrValues(),
        "the evaluator compares acrValues exactly; any other acr could never meet it");
  }

  @Test
  @DisplayName("minimumLevel requests the acr of that level and every stronger one, weakest first (BR-1)")
  void levelToAcr() {
    assertEquals(List.of("urn:jcustos:acr:mfa", "phr", "phrh"),
        request(MultiFactor.class).acrValues());
    assertEquals(List.of("phr", "phrh"), request(PhishingResistant.class).acrValues());
    assertFalse(request(PhishingResistant.class).reauthenticate());
  }

  @Test
  @DisplayName("maxAge is requested as max_age with prompt=login")
  void freshness() {
    FederatedStepUpRequest fiveMinutes = request(FiveMinutes.class);
    assertEquals(Optional.of(Duration.ofSeconds(300)), fiveMinutes.maxAge());
    assertTrue(fiveMinutes.reauthenticate());
    assertEquals(List.of(), fiveMinutes.acrValues());

    FederatedStepUpRequest now = request(HardwareRightNow.class);
    assertEquals(List.of("phrh"), now.acrValues());
    assertEquals(Optional.of(Duration.ZERO), now.maxAge());
    assertTrue(now.reauthenticate());
  }

  @Test
  @DisplayName("a provider without acr for the level: only prompt=login is sent")
  void noAcrForTheLevel() {
    FederatedStepUpRequest request = FederatedStepUpRequest.forAnnotation(
        annotation(MultiFactor.class), level -> Optional.empty()).orElseThrow();

    assertEquals(List.of(), request.acrValues());
    assertTrue(request.reauthenticate(), "the provider must at least authenticate again");
  }

  @Test
  @DisplayName("RF17: no acr for the required level itself - stronger levels are not requested on their own, only prompt=login")
  void noAcrForTheRequiredLevel() {
    FederatedStepUpRequest request = FederatedStepUpRequest.forAnnotation(
        annotation(MultiFactor.class),
        level -> level == AssuranceLevel.MULTI_FACTOR ? Optional.empty() : Optional.of("c"))
        .orElseThrow();

    assertEquals(List.of(), request.acrValues(),
        "asking for the stronger value alone would demand more than MULTI_FACTOR");
    assertTrue(request.reauthenticate());
    assertEquals(Map.of("prompt", "login"), request.challengeHints());

    assertEquals(List.of(), FederatedStepUpRequest.forAnnotation(annotation(MultiFactor.class),
        level -> {
          if (level == AssuranceLevel.MULTI_FACTOR) {
            throw new IllegalStateException("broken");
          }
          return Optional.of("phr");
        }).orElseThrow().acrValues(), "a failure for the required level names nothing either");
    assertEquals(List.of(), FederatedStepUpRequest.forAnnotation(annotation(MultiFactor.class),
        level -> level == AssuranceLevel.MULTI_FACTOR
            ? Optional.of("bad value") : Optional.of("phr")).orElseThrow().acrValues(),
        "an unsafe value for the required level names nothing either");
  }

  @Test
  @DisplayName("a failing, null-answering or unsafe acrForLevel is left out, never thrown")
  void misbehavingAcrForLevel() {
    assertEquals(List.of(), FederatedStepUpRequest.forAnnotation(annotation(MultiFactor.class),
        level -> {
          throw new IllegalStateException("broken");
        }).orElseThrow().acrValues());
    assertEquals(List.of(), FederatedStepUpRequest.forAnnotation(annotation(MultiFactor.class),
        level -> null).orElseThrow().acrValues());
    assertEquals(List.of("phr"), FederatedStepUpRequest.forAnnotation(
        annotation(PhishingResistant.class),
        level -> level == AssuranceLevel.PHISHING_RESISTANT
            ? Optional.of("phr") : Optional.of("x\"\r\nInjected: 1")).orElseThrow().acrValues());
  }

  @Test
  @DisplayName("unsafe acrValues of the annotation are left out; all unsafe means no step-up at all")
  void unsafeAnnotationValues() {
    assertEquals(Optional.empty(), FederatedStepUpRequest.forAnnotation(annotation(UnsafeAcr.class)));
    assertEquals(List.of("silver"), request(PartlyUnsafeAcr.class).acrValues());
  }

  @Test
  @DisplayName("applyTo replaces acr_values, max_age and prompt and keeps nonce and the rest")
  void applyTo() {
    StartRequestParams base = new StartRequestParams(Set.of("profile"), Map.of("ui_locales", "de"),
        Optional.of("n-1"), Optional.of(URI.create("b4-target")));

    StartRequestParams params = request(HardwareRightNow.class).applyTo(base);

    assertEquals(List.of("phrh"), params.acrValues());
    assertEquals(Optional.of(Duration.ZERO), params.maxAge());
    assertEquals(Set.of(AuthorizationCodeFlow.Prompt.LOGIN), params.prompt());
    assertEquals(Optional.of("n-1"), params.nonce());
    assertEquals(Set.of("profile"), params.additionalScopes());
    assertEquals(Map.of("ui_locales", "de"), params.additionalParams());
    assertEquals(Optional.of(URI.create("b4-target")), params.resumeTarget());
    assertEquals(Set.of(), request(PhishingResistant.class).applyTo(base).prompt());
  }

  @Test
  @DisplayName("challengeHints: acr_values space-separated, max_age in seconds, prompt - in this order")
  void challengeHints() {
    SequencedMap<String, String> hints = request(HardwareRightNow.class).challengeHints();
    assertEquals(List.of("acr_values", "max_age", "prompt"), List.copyOf(hints.keySet()));
    assertEquals("phrh", hints.get("acr_values"));
    assertEquals("0", hints.get("max_age"));
    assertEquals("login", hints.get("prompt"));
    assertEquals("urn:jcustos:acr:mfa phr phrh",
        request(MultiFactor.class).challengeHints().get("acr_values"));
    assertEquals(List.of("acr_values"),
        List.copyOf(request(ExactAcr.class).challengeHints().keySet()));
  }

  @Test
  @DisplayName("the components are validated")
  void validation() {
    assertThrows(IllegalArgumentException.class,
        () -> new FederatedStepUpRequest(List.of("a b"), Optional.empty(), false));
    assertThrows(IllegalArgumentException.class,
        () -> new FederatedStepUpRequest(List.of("a", "a"), Optional.empty(), false));
    assertThrows(IllegalArgumentException.class,
        () -> new FederatedStepUpRequest(List.of(""), Optional.empty(), false));
    assertThrows(IllegalArgumentException.class,
        () -> new FederatedStepUpRequest(List.of("a\\b"), Optional.empty(), false));
    assertThrows(IllegalArgumentException.class,
        () -> new FederatedStepUpRequest(List.of(), Optional.of(Duration.ofSeconds(-1)), false));
  }

  private static OidcAuthenticatedEvaluator evaluator() {
    return new OidcAuthenticatedEvaluator(Clock.fixed(NOW, ZoneOffset.UTC));
  }

  private static AccessContext passwordLogin(String issuer) {
    return new AccessContext(
        Optional.of(new JCustosSubject("alice", "Alice", Set.of(), Set.of())), "route", "Secure",
        "view", new FederatedLoginFacts(issuer, Optional.empty(), List.of("pwd"),
        Optional.of(NOW.minusSeconds(3600))).toAttributes());
  }

  private static SequencedMap<String, String> hints(AccessContext context, Class<?> holder) {
    OidcAuthenticatedEvaluator evaluator = evaluator();
    OidcAuthenticated annotation = annotation(holder);
    AuthorizationDecision.StepUpRequired decision = assertInstanceOf(
        AuthorizationDecision.StepUpRequired.class, evaluator.evaluate(context, annotation));
    return evaluator.stepUpHints(context, annotation, decision);
  }

  @Test
  @DisplayName("the evaluator names the hints of its StepUpRequired; the decision is unchanged")
  void evaluatorHints() {
    UpstreamAssuranceMappers.use(
        UpstreamAssuranceMapper.standard(ISSUER, AssuranceVocabulary.standard()).getOrThrow());
    OidcAuthenticatedEvaluator evaluator = evaluator();
    AccessContext context = passwordLogin(ISSUER);
    OidcAuthenticated annotation = annotation(HardwareRightNow.class);

    AuthorizationDecision.StepUpRequired decision = assertInstanceOf(
        AuthorizationDecision.StepUpRequired.class, evaluator.evaluate(context, annotation));
    SequencedMap<String, String> hints = evaluator.stepUpHints(context, annotation, decision);

    assertEquals("HARDWARE", decision.method());
    assertEquals(request(HardwareRightNow.class).challengeHints(), hints,
        "a provider registered with the standard vocabulary is asked for the jCustos acr values");
    assertTrue(evaluator.stepUpHints(context, annotation(OidcOnly.class), decision).isEmpty());
  }

  @Test
  @DisplayName("RF17: the acr_values hint names what the registered mapper names for the session's issuer")
  void hintsFollowTheRegisteredMapper() {
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa2", AssuranceLevel.MULTI_FACTOR)
        .acr("loa3", AssuranceLevel.PHISHING_RESISTANT)
        .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
        .acrForLevel(AssuranceLevel.PHISHING_RESISTANT, "loa3")
        .build().getOrThrow());

    SequencedMap<String, String> hints = hints(passwordLogin(ISSUER), MultiFactor.class);

    assertEquals(Map.of("acr_values", "loa2 loa3"), hints,
        "the provider's own values, weakest first; HARDWARE_BOUND has none, and no prompt is "
            + "needed while an acr is requested");
  }

  @Test
  @DisplayName("RF17: an issuer without a mapping - also with no mapper registered - is asked for prompt=login, never the jCustos acr values")
  void issuerWithoutMappingGetsPromptLogin() {
    SequencedMap<String, String> unregistered = hints(passwordLogin(ISSUER), MultiFactor.class);
    assertEquals(List.of("prompt"), List.copyOf(unregistered.keySet()), unregistered.toString());
    assertEquals("login", unregistered.get("prompt"));

    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer("https://other.example")
        .acr("loa2", AssuranceLevel.MULTI_FACTOR)
        .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
        .build().getOrThrow());
    assertEquals(Map.of("prompt", "login"), hints(passwordLogin(ISSUER), MultiFactor.class),
        "the mapping of another issuer is never used");
    assertEquals(Map.of("max_age", "0", "prompt", "login"),
        hints(passwordLogin(ISSUER), HardwareRightNow.class));
  }

  @Test
  @DisplayName("RF17: a mapper that names an acr for a stronger level only gives prompt=login, not the stronger value")
  void strongerLevelOnlyGivesPromptLogin() {
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa3", AssuranceLevel.HARDWARE_BOUND)
        .acrForLevel(AssuranceLevel.HARDWARE_BOUND, "loa3")
        .build().getOrThrow());

    assertEquals(Map.of("prompt", "login"), hints(passwordLogin(ISSUER), MultiFactor.class));
    assertEquals(Map.of("acr_values", "loa3", "max_age", "0", "prompt", "login"),
        hints(passwordLogin(ISSUER), HardwareRightNow.class),
        "the required level itself has a value: it is requested (prompt for maxAge = 0)");
  }

  @Test
  @DisplayName("RF17: the annotation's own acrValues are named as they stand, whatever the mapper names")
  void exactAcrValuesUnchanged() {
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa2", AssuranceLevel.MULTI_FACTOR)
        .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
        .build().getOrThrow());
    assertEquals(Map.of("acr_values", "gold silver"), hints(passwordLogin(ISSUER), ExactAcr.class));
  }
}
