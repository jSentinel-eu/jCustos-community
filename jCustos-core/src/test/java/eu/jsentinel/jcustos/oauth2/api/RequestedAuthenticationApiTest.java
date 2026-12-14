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
package eu.jsentinel.jcustos.oauth2.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.Prompt;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayName("oauth2/api — requested authentication of the RP request (00.86.00 B2, G17)")
class RequestedAuthenticationApiTest {

  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");

  @Nested
  @DisplayName("RequestedAuthentication")
  class Record {

    @Test
    @DisplayName("keeps the acr values in order and renders the wire parameters")
    void wireParameters() {
      RequestedAuthentication requested = new RequestedAuthentication(
          List.of("phrh", "phr"), Optional.of(Duration.ofSeconds(300)), NOW);
      assertEquals(Optional.of("phrh phr"), requested.acrValuesParameter());
      assertEquals(Optional.of("300"), requested.maxAgeParameter());
      assertFalse(requested.isEmpty());
      assertTrue(new RequestedAuthentication(List.of(), Optional.empty(), NOW).isEmpty());
    }

    @Test
    @DisplayName("a fraction of a second is cut off - the check gets stricter, never laxer")
    void maxAgeWholeSeconds() {
      RequestedAuthentication requested = new RequestedAuthentication(
          List.of(), Optional.of(Duration.ofMillis(90_900)), NOW);
      assertEquals(Optional.of(Duration.ofSeconds(90)), requested.maxAge());
      assertEquals(Optional.of("90"), requested.maxAgeParameter());
      assertEquals(Optional.of(Duration.ZERO),
          new RequestedAuthentication(List.of(), Optional.of(Duration.ZERO), NOW).maxAge(),
          "max_age=0 (forced re-authentication) is allowed");
    }

    @Test
    @DisplayName("refuses blank, white-space, repeated acr values and a negative max_age")
    void validation() {
      assertThrows(IllegalArgumentException.class,
          () -> new RequestedAuthentication(List.of(" "), Optional.empty(), NOW));
      assertThrows(IllegalArgumentException.class,
          () -> new RequestedAuthentication(List.of("a b"), Optional.empty(), NOW));
      assertThrows(IllegalArgumentException.class,
          () -> new RequestedAuthentication(List.of("a", "a"), Optional.empty(), NOW));
      assertThrows(IllegalArgumentException.class,
          () -> new RequestedAuthentication(List.of(), Optional.of(Duration.ofSeconds(-1)), NOW));
      assertThrows(NullPointerException.class,
          () -> new RequestedAuthentication(List.of(), Optional.empty(), null));
    }

    @Test
    @DisplayName("round-trips through the state extras; an empty request occupies none")
    void stateExtraRoundTrip() {
      RequestedAuthentication requested = new RequestedAuthentication(
          List.of("urn:jcustos:acr:mfa"), Optional.of(Duration.ofMinutes(5)), NOW);
      Map<String, String> extra = requested.toStateExtra();
      assertEquals(Map.of(StateEntry.EXTRA_REQUESTED_ACR_VALUES, "urn:jcustos:acr:mfa",
          StateEntry.EXTRA_REQUESTED_MAX_AGE, "300"), extra);
      assertEquals(Optional.of(requested), RequestedAuthentication.fromStateExtra(extra, NOW));
      assertEquals(Map.of(),
          new RequestedAuthentication(List.of(), Optional.empty(), NOW).toStateExtra());
      assertEquals(Optional.empty(), RequestedAuthentication.fromStateExtra(Map.of(), NOW));
    }
  }

  @Nested
  @DisplayName("StateEntry")
  class State {

    @Test
    @DisplayName("reads the requested authentication from its extras, with createdAt as time of request")
    void requestedAuthentication() {
      StateEntry entry = new StateEntry("verifier", Optional.empty(), Optional.empty(),
          Map.of(StateEntry.EXTRA_REQUESTED_ACR_VALUES, "phr",
              StateEntry.EXTRA_EXPECTED_ISSUER, "https://idp.example"), NOW);
      RequestedAuthentication requested = entry.requestedAuthentication().orElseThrow();
      assertEquals(List.of("phr"), requested.acrValues());
      assertEquals(Optional.empty(), requested.maxAge());
      assertEquals(NOW, requested.issuedAt());
      assertEquals(Optional.of("https://idp.example"), entry.expectedIssuer());
    }

    @Test
    @DisplayName("a state without requested authentication reports none")
    void noRequestedAuthentication() {
      StateEntry entry = new StateEntry("verifier", Optional.empty(), Optional.empty(), Map.of(), NOW);
      assertEquals(Optional.empty(), entry.requestedAuthentication());
    }

    @Test
    @DisplayName("a malformed request in the extras is refused, not read as a request without requirements")
    void malformedExtraRefused() {
      assertThrows(IllegalArgumentException.class, () -> new StateEntry("v", Optional.empty(),
          Optional.empty(), Map.of(StateEntry.EXTRA_REQUESTED_MAX_AGE, "five minutes"), NOW));
      assertThrows(IllegalArgumentException.class, () -> new StateEntry("v", Optional.empty(),
          Optional.empty(), Map.of(StateEntry.EXTRA_REQUESTED_MAX_AGE, "-5"), NOW));
      assertThrows(IllegalArgumentException.class, () -> new StateEntry("v", Optional.empty(),
          Optional.empty(), Map.of(StateEntry.EXTRA_REQUESTED_ACR_VALUES, " "), NOW));
      assertThrows(IllegalArgumentException.class, () -> new StateEntry("v", Optional.empty(),
          Optional.empty(), Map.of(StateEntry.EXTRA_REQUESTED_ACR_VALUES, "a  b"), NOW));
    }

    @Test
    @DisplayName("toString shows neither the verifier nor the extras")
    void toStringMasks() {
      StateEntry entry = new StateEntry("secret-verifier", Optional.of("n"), Optional.empty(),
          Map.of(StateEntry.EXTRA_REQUESTED_ACR_VALUES, "phr"), NOW);
      assertFalse(entry.toString().contains("secret-verifier"));
    }
  }

  @Nested
  @DisplayName("StartRequestParams")
  class Params {

    @Test
    @DisplayName("the four-argument constructor and empty() request no authentication")
    void compatibility() {
      StartRequestParams legacy = new StartRequestParams(Set.of("email"), Map.of("ui_locales", "de"),
          Optional.of("n"), Optional.of(URI.create("/home")));
      assertEquals(List.of(), legacy.acrValues());
      assertEquals(Optional.empty(), legacy.maxAge());
      assertEquals(Set.of(), legacy.prompt());
      assertEquals(Optional.empty(), legacy.requestedAuthentication(NOW));
      assertEquals(Optional.empty(), legacy.promptParameter());
      assertEquals(Optional.empty(), StartRequestParams.empty().requestedAuthentication(NOW));
    }

    @Test
    @DisplayName("the withers set the typed parameters and keep the rest")
    void withers() {
      StartRequestParams params = new StartRequestParams(Set.of("email"), Map.of(),
          Optional.of("n"), Optional.empty())
          .withAcrValues("phrh", "phr")
          .withMaxAge(Duration.ofMinutes(10))
          .withPrompt(Prompt.CONSENT, Prompt.LOGIN, Prompt.LOGIN);
      assertEquals(Set.of("email"), params.additionalScopes());
      assertEquals(Optional.of("n"), params.nonce());
      assertEquals(List.of("phrh", "phr"), params.acrValues());
      assertEquals(Optional.of(Duration.ofMinutes(10)), params.maxAge());
      assertEquals(Optional.of("login consent"), params.promptParameter(),
          "prompt values follow the order of the enum");
      assertEquals(Optional.of(new RequestedAuthentication(List.of("phrh", "phr"),
          Optional.of(Duration.ofMinutes(10)), NOW)), params.requestedAuthentication(NOW));
    }

    @Test
    @DisplayName("max_age alone is a requested authentication; prompt alone is not")
    void whatIsRecorded() {
      assertEquals(Optional.of(Duration.ZERO), StartRequestParams.empty().withMaxAge(Duration.ZERO)
          .requestedAuthentication(NOW).orElseThrow().maxAge());
      assertEquals(Optional.empty(),
          StartRequestParams.empty().withPrompt(Prompt.LOGIN).requestedAuthentication(NOW));
    }

    @Test
    @DisplayName("prompt none is refused next to another value (OIDC Core §3.1.2.1)")
    void promptNoneAlone() {
      assertEquals(Optional.of("none"),
          StartRequestParams.empty().withPrompt(Prompt.NONE).promptParameter());
      assertThrows(IllegalArgumentException.class,
          () -> StartRequestParams.empty().withPrompt(Prompt.NONE, Prompt.LOGIN));
    }

    @Test
    @DisplayName("a typed parameter next to the raw parameter of the same name is refused")
    void rawDuplicateRefused() {
      StartRequestParams raw = new StartRequestParams(Set.of(), Map.of(
          "acr_values", "x", "max_age", "5", "prompt", "login"), Optional.empty(), Optional.empty());
      assertEquals(Optional.empty(), raw.requestedAuthentication(NOW),
          "a raw parameter is sent as before but not recorded");
      assertThrows(IllegalArgumentException.class, () -> raw.withAcrValues("phr"));
      assertThrows(IllegalArgumentException.class, () -> raw.withMaxAge(Duration.ZERO));
      assertThrows(IllegalArgumentException.class, () -> raw.withPrompt(Prompt.LOGIN));
    }

    @Test
    @DisplayName("invalid typed values are refused")
    void invalidValues() {
      assertThrows(IllegalArgumentException.class,
          () -> StartRequestParams.empty().withAcrValues("a b"));
      assertThrows(IllegalArgumentException.class,
          () -> StartRequestParams.empty().withAcrValues(""));
      assertThrows(IllegalArgumentException.class,
          () -> StartRequestParams.empty().withMaxAge(Duration.ofSeconds(-1)));
      assertThrows(NullPointerException.class, () -> new StartRequestParams(Set.of(), Map.of(),
          Optional.empty(), Optional.empty(), List.of(), Optional.empty(), null));
    }
  }

  @Nested
  @DisplayName("CallbackResult and IdTokenExpectations.forRequest")
  class Expectations {

    private final TokenResponse tokens = new TokenResponse("at", Optional.empty(), Optional.empty(),
        "Bearer", Optional.empty(), Set.of());

    @Test
    @DisplayName("CallbackResult.of carries nonce, resume target and requested authentication of the state")
    void callbackResultFromState() {
      Map<String, String> extra = new HashMap<>(new RequestedAuthentication(List.of("phr"),
          Optional.of(Duration.ofSeconds(60)), NOW).toStateExtra());
      StateEntry state = new StateEntry("v", Optional.of("n-1"), Optional.of(URI.create("/back")),
          extra, NOW);
      CallbackResult result = CallbackResult.of(tokens, state);
      assertEquals(Optional.of("n-1"), result.nonce());
      assertEquals(Optional.of(URI.create("/back")), result.resumeTarget());
      assertEquals(state.requestedAuthentication(), result.requestedAuthentication());
      assertEquals(Optional.empty(),
          new CallbackResult(tokens, Optional.empty(), Optional.empty()).requestedAuthentication(),
          "the three-argument constructor carries no requested authentication");
    }

    @Test
    @DisplayName("forRequest takes nonce, acr values and max_age from the callback result")
    void forRequestWithRequestedAuthentication() {
      CallbackResult result = new CallbackResult(tokens, Optional.of("n-1"), Optional.empty(),
          Optional.of(new RequestedAuthentication(List.of("phrh", "phr"),
              Optional.of(Duration.ofSeconds(120)), NOW)));
      IdTokenExpectations e = IdTokenExpectations.forRequest("https://idp.example", "rp", result);
      assertEquals("https://idp.example", e.expectedIssuer());
      assertEquals("rp", e.expectedAudience());
      assertEquals(Optional.of("n-1"), e.expectedNonce());
      assertEquals(Set.of("phrh", "phr"), e.requestedAcr());
      assertEquals(Optional.of(Duration.ofSeconds(120)), e.maxAge());
      assertEquals(IdTokenExpectations.DEFAULT_CLOCK_SKEW, e.clockSkew());
      assertEquals(Optional.empty(), e.accessTokenForAtHash());
      assertEquals(Optional.empty(), e.codeForCHash());
    }

    @Test
    @DisplayName("forRequest without requested authentication equals of(...)")
    void forRequestWithoutRequestedAuthentication() {
      CallbackResult result = new CallbackResult(tokens, Optional.of("n-1"), Optional.empty());
      assertEquals(IdTokenExpectations.of("https://idp.example", "rp", Optional.of("n-1")),
          IdTokenExpectations.forRequest("https://idp.example", "rp", result));
    }
  }
}
