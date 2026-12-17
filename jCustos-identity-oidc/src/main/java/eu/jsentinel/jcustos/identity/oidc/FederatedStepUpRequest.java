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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.Set;
import java.util.function.Function;

/**
 * What a step-up at the identity provider asks for, derived from an {@link OidcAuthenticated}
 * annotation (TOTP/bridge concept B.1, item 4, since 00.86.00): the {@code acr_values}, the
 * {@code max_age} and whether the provider must authenticate the user again
 * ({@code prompt=login}).
 *
 * <ul>
 *   <li><strong>{@code acr_values}.</strong> The annotation's {@code acrValues}, in their order,
 *       when it names any - the evaluator compares them exactly, so a request for anything else
 *       could never meet it. Otherwise, for a {@code minimumLevel} above
 *       {@link AssuranceLevel#SINGLE_FACTOR}, the {@code acr} of that level and of every stronger
 *       level, weakest first, as the {@code acrForLevel} function names them (by default the
 *       standard vocabulary of decision BR-1: {@code urn:jcustos:acr:mfa}, {@code phr},
 *       {@code phrh}); a stronger answer of the provider is then not refused by the
 *       {@code acr} check of the callback. A stronger level the function names no {@code acr} for
 *       is left out. When it names none for the required level itself, no {@code acr_values} are
 *       requested at all (RF17): asking only for a stronger level would demand more than the
 *       annotation does, and the callback would refuse the provider's own {@code acr} for the
 *       required level.</li>
 *   <li><strong>{@code max_age}.</strong> The annotation's {@code maxAge} in seconds when it asks
 *       for freshness ({@code maxAge >= 0}).</li>
 *   <li><strong>{@code prompt=login}.</strong> When freshness is asked for, and when a level is
 *       required but no {@code acr} could be named for it: the provider must then at least
 *       authenticate the user again instead of answering from its own session.</li>
 * </ul>
 *
 * <p>The request is sent with {@link #applyTo(StartRequestParams)} (the Vaadin adapter's
 * {@code FederatedStepUp}) or named to the client as auth-params of the REST step-up challenge
 * with {@link #challengeHints()}. Because the callback enforces the requested {@code acr_values}
 * and {@code max_age} ({@code IdTokenExpectations.forRequest}), an {@code acrForLevel} that names
 * values the provider does not know makes every step-up end with a refused ID token - and the
 * session with it. For such a provider pass a function that answers empty (only
 * {@code prompt=login} and {@code max_age} are then sent).
 *
 * @param acrValues      the requested {@code acr_values}, in order of preference; no blank
 *                       value, none with white space, a double quote, a backslash or a control
 *                       character, no duplicate
 * @param maxAge         the requested {@code max_age}, if any; not negative
 * @param reauthenticate whether {@code prompt=login} is sent
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record FederatedStepUpRequest(List<String> acrValues, Optional<Duration> maxAge,
                                     boolean reauthenticate) {

  /** The auth-param of the step-up challenge that names the {@code acr_values}. */
  public static final String HINT_ACR_VALUES = AuthorizationCodeFlow.PARAM_ACR_VALUES;

  /** The auth-param of the step-up challenge that names the {@code max_age} in seconds. */
  public static final String HINT_MAX_AGE = AuthorizationCodeFlow.PARAM_MAX_AGE;

  /** The auth-param of the step-up challenge that names the {@code prompt}. */
  public static final String HINT_PROMPT = AuthorizationCodeFlow.PARAM_PROMPT;

  /**
   * Validates and copies the components.
   *
   * @throws IllegalArgumentException for a blank, duplicate or unsafe {@code acr} value or a
   *                                  negative {@code maxAge}
   */
  public FederatedStepUpRequest {
    Objects.requireNonNull(acrValues, "acrValues");
    Set<String> seen = new LinkedHashSet<>();
    for (String value : acrValues) {
      if (!isSafeAcr(value)) {
        throw new IllegalArgumentException(
            "an acr value must not be blank or contain white space, quotes, backslashes or "
                + "control characters");
      }
      if (!seen.add(value)) {
        throw new IllegalArgumentException("an acr value must not repeat");
      }
    }
    acrValues = List.copyOf(acrValues);
    Objects.requireNonNull(maxAge, "maxAge");
    if (maxAge.isPresent() && maxAge.get().isNegative()) {
      throw new IllegalArgumentException("maxAge must not be negative");
    }
  }

  /**
   * The {@code acr} of a level in the standard vocabulary (decision BR-1 a).
   *
   * @param level the level; non-null
   * @return the {@code acr}, if the vocabulary names one
   */
  public static Optional<String> standardAcr(AssuranceLevel level) {
    return AssuranceVocabulary.standard().acrOf(level);
  }

  /**
   * The step-up for {@code annotation} with the standard vocabulary ({@link #standardAcr}).
   *
   * @param annotation the annotation of the route or method; non-null
   * @return the request, or empty when the annotation asks for nothing a step-up could deliver
   *     (no {@code acrValues}, no level above {@link AssuranceLevel#SINGLE_FACTOR}, no
   *     {@code maxAge})
   */
  public static Optional<FederatedStepUpRequest> forAnnotation(OidcAuthenticated annotation) {
    return forAnnotation(annotation, FederatedStepUpRequest::standardAcr);
  }

  /**
   * The step-up for {@code annotation}, with the {@code acr} of a level named by
   * {@code acrForLevel}. Never throws for the annotation's values: an unsafe {@code acr} of the
   * annotation, or a function that fails, answers {@code null} or names an unsafe value, leaves
   * that value out (and is logged).
   *
   * @param annotation  the annotation of the route or method; non-null
   * @param acrForLevel the {@code acr} the identity provider uses for a level; non-null
   * @return the request, or empty when the annotation asks for nothing a step-up could deliver
   */
  public static Optional<FederatedStepUpRequest> forAnnotation(
      OidcAuthenticated annotation, Function<AssuranceLevel, Optional<String>> acrForLevel) {
    Objects.requireNonNull(annotation, "annotation");
    Objects.requireNonNull(acrForLevel, "acrForLevel");
    Set<String> acr = new LinkedHashSet<>();
    boolean levelRequired = false;
    if (annotation.acrValues().length > 0) {
      for (String value : annotation.acrValues()) {
        addSafe(acr, value);
      }
      if (acr.isEmpty()) {
        // every value is unusable on the wire: the exact acr check can never be met by a step-up
        return Optional.empty();
      }
    } else if (annotation.minimumLevel() != AssuranceLevel.SINGLE_FACTOR) {
      levelRequired = true;
      Set<String> requiredLevelAcr = new LinkedHashSet<>();
      acrFor(acrForLevel, annotation.minimumLevel())
          .ifPresent(value -> addSafe(requiredLevelAcr, value));
      // RF17: no acr for the required level itself means no acr_values at all - a request for a
      // stronger level alone over-demands, and the callback refuses the provider's real acr
      if (!requiredLevelAcr.isEmpty()) {
        acr.addAll(requiredLevelAcr);
        for (AssuranceLevel level : AssuranceLevel.values()) {
          if (level != annotation.minimumLevel() && level.satisfies(annotation.minimumLevel())) {
            acrFor(acrForLevel, level).ifPresent(value -> addSafe(acr, value));
          }
        }
      }
    }
    Optional<Duration> maxAge = annotation.maxAge() >= 0
        ? Optional.of(Duration.ofSeconds(annotation.maxAge()))
        : Optional.empty();
    boolean reauthenticate = maxAge.isPresent() || (levelRequired && acr.isEmpty());
    if (acr.isEmpty() && maxAge.isEmpty() && !reauthenticate) {
      return Optional.empty();
    }
    return Optional.of(new FederatedStepUpRequest(new ArrayList<>(acr), maxAge, reauthenticate));
  }

  /**
   * The authorisation request of the step-up: {@code base} with these {@code acr_values},
   * {@code max_age} and - when {@link #reauthenticate()} - {@code prompt=login}. A typed
   * {@code acr_values}, {@code max_age} or {@code prompt} of {@code base} is replaced.
   *
   * @param base the further parameters of the request (scopes, nonce, ...); non-null
   * @return the parameters of the step-up request
   */
  public StartRequestParams applyTo(StartRequestParams base) {
    Objects.requireNonNull(base, "base");
    return new StartRequestParams(base.additionalScopes(), base.additionalParams(), base.nonce(),
        base.resumeTarget(), acrValues, maxAge,
        reauthenticate ? Set.of(AuthorizationCodeFlow.Prompt.LOGIN) : Set.of());
  }

  /**
   * The request as auth-params of the REST step-up challenge, in this order:
   * {@value #HINT_ACR_VALUES} (space-separated, as on the wire), {@value #HINT_MAX_AGE} (seconds)
   * and {@value #HINT_PROMPT}; each only when the request asks for it.
   *
   * @return the hints; unmodifiable
   */
  public SequencedMap<String, String> challengeHints() {
    SequencedMap<String, String> hints = new LinkedHashMap<>();
    if (!acrValues.isEmpty()) {
      hints.put(HINT_ACR_VALUES, String.join(" ", acrValues));
    }
    maxAge.ifPresent(age -> hints.put(HINT_MAX_AGE, Long.toString(age.toSeconds())));
    if (reauthenticate) {
      hints.put(HINT_PROMPT, AuthorizationCodeFlow.Prompt.LOGIN.parameterValue());
    }
    return Collections.unmodifiableSequencedMap(hints);
  }

  private static Optional<String> acrFor(Function<AssuranceLevel, Optional<String>> acrForLevel,
                                         AssuranceLevel level) {
    try {
      Optional<String> acr = acrForLevel.apply(level);
      return acr == null ? Optional.empty() : acr;
    } catch (RuntimeException mappingFailure) {
      HasLogger.staticLogger().warn("step-up/acr-for-level-failed: no acr is requested for {} ({})",
          level, mappingFailure.getClass().getName());
      return Optional.empty();
    }
  }

  private static void addSafe(Set<String> acr, String value) {
    if (isSafeAcr(value)) {
      acr.add(value);
    } else {
      HasLogger.staticLogger().warn("step-up/acr-unsafe: an acr value that cannot be sent in a "
          + "request parameter or a challenge is left out");
    }
  }

  /**
   * An {@code acr} value as RFC 6749 §3.3 allows a space-separated list element - visible ASCII
   * without space - and without the double quote and the backslash, so that it can be sent as a
   * quoted string of a challenge (CWE-113).
   */
  static boolean isSafeAcr(String value) {
    if (value == null || value.isEmpty()) {
      return false;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c <= 0x20 || c >= 0x7f || c == '"' || c == '\\') {
        return false;
      }
    }
    return true;
  }
}
