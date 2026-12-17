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
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.UpstreamAuthentication;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.StepUpChallengeHints;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.Set;
import java.util.function.Function;

/**
 * Evaluates {@link OidcAuthenticated} (V00.78): requires a subject whose session was
 * established by an OIDC login - the {@link AccessContext} carries the issuer under
 * {@link #ISSUER_ATTRIBUTE} - and, when {@code issuers} are given, that issuer among them.
 * When {@code acrValues} are given, the {@code acr} of that login ({@link #ACR_ATTRIBUTE}) must
 * be among them - otherwise a step-up is required. The step-up method is derived from the
 * requested acr: hardware ({@code hwk}) beats MFA beats a generic strong re-auth
 * (OIDC Core §7.4 mapping).
 *
 * <p><strong>Level and freshness (since 00.86.00, TOTP/bridge concept B.1, items 3 and 5).</strong>
 * <ul>
 *   <li>{@code minimumLevel}: the {@code acr}/{@code amr} of the login are rated with
 *       {@link UpstreamAssuranceMappers#assess(FederatedLoginFacts)} - an unknown value, a missing
 *       mapper or a failing one give {@link AssuranceLevel#SINGLE_FACTOR} (decision BR-2). When the
 *       session's {@link AuthenticationAssurance} ({@link AuthenticationAssuranceLookups#find}) holds
 *       local proofs, they are rated together with the federated login by the standard
 *       {@link AssuranceVocabulary}, so a local key or TOTP code can raise a federated login (an
 *       assurance whose federated proof names another issuer is ignored). The level meets the
 *       requirement when it is at least as strong ({@link AssuranceLevel#satisfies}).
 *       The {@code FEDERATED} proof stored in the assurance is not read: the facts are re-rated
 *       with the same process-wide mapper the adapters record that proof with
 *       ({@link UpstreamAssuranceMappers#federatedProof(FederatedLoginFacts)}), so the evaluator
 *       and the step-up policies rate a login alike, and a stored level never counts for more
 *       than the registered mapper grants.</li>
 *   <li>{@code maxAge}: the {@code auth_time} of the login ({@link FederatedLoginFacts#AUTH_TIME_ATTRIBUTE})
 *       must lie at most {@code maxAge} seconds back and no more than
 *       {@link StepUpRequirement#MAX_FUTURE_SKEW} ahead; without {@code auth_time} the login is
 *       not fresh. A {@code maxAge} so large that it reaches back before {@link Instant#MIN}
 *       asks for any {@code auth_time} at all.</li>
 * </ul>
 * Every unmet requirement goes into one {@code StepUpRequired}; its method is the strongest of the
 * vocabulary of Architecture-WebAuthn 4.3: {@value StepUpRequirement#METHOD_HARDWARE} for
 * {@link AssuranceLevel#PHISHING_RESISTANT} and {@link AssuranceLevel#HARDWARE_BOUND} (only a
 * security key or passkey meets them), {@value StepUpRequirement#METHOD_MFA} for
 * {@link AssuranceLevel#MULTI_FACTOR}, {@value #METHOD_STRONG} for a login that is only too old.
 *
 * <p><strong>Step-up hints (since 00.86.00, TOTP/bridge concept B.1, item 4).</strong> As a
 * {@link StepUpChallengeHints} the evaluator names, for a {@code StepUpRequired} it returned, the
 * {@code acr_values}, {@code max_age} and {@code prompt} of a step-up at the identity provider
 * ({@link FederatedStepUpRequest#forAnnotation(OidcAuthenticated, java.util.function.Function)}).
 * The {@code acr} of a level is the one the registered mapper names for the session's issuer
 * ({@link UpstreamAssuranceMappers#acrOf(String, AssuranceLevel)}, RF17): with the Okta preset
 * registered, {@code minimumLevel = MULTI_FACTOR} asks for
 * {@code urn:okta:loa:2fa:any phr phrh}. An issuer the mapper names no value for - also while no
 * mapper is registered - is asked for {@code prompt=login} without {@code acr_values}, never for
 * the jCustos vocabulary, which a provider that does not know it would answer with an
 * {@code acr} the callback refuses. The {@code acrValues} of the annotation are named as they
 * stand. The REST adapter sends the hints with the challenge; the decision itself is unchanged.
 *
 * <p>SB82 (CWE-863): the {@code oidc.*} attributes are the {@link FederatedLoginFacts} the
 * adapters take from the session of the login - see {@link OidcAuthenticated}. Until 00.85.00
 * the evaluator checked only for a subject, so any login method satisfied the annotation, and
 * no shipped adapter supplied the {@code acr}.
 */
public final class OidcAuthenticatedEvaluator
    implements AuthorizationEvaluator<OidcAuthenticated>, StepUpChallengeHints<OidcAuthenticated>,
    HasLogger {

  /**
   * The {@link AccessContext} attribute holding the {@code acr} of the OIDC login; the same key
   * as {@link FederatedLoginFacts#ACR_ATTRIBUTE}.
   */
  public static final String ACR_ATTRIBUTE = FederatedLoginFacts.ACR_ATTRIBUTE;

  /**
   * The {@link AccessContext} attribute holding the issuer of the OIDC login; the same key as
   * {@link FederatedLoginFacts#ISSUER_ATTRIBUTE}.
   *
   * @since 00.85.00
   */
  public static final String ISSUER_ATTRIBUTE = FederatedLoginFacts.ISSUER_ATTRIBUTE;

  /**
   * Step-up method of a login that is only too old: a new authentication of any strength.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final String METHOD_STRONG = "STRONG";

  /** Deny reason when the subject's session carries no OIDC login. */
  static final String REASON_OIDC_REQUIRED = "OIDC authentication required";

  /** Deny reason when the OIDC login came from an issuer the annotation does not accept. */
  static final String REASON_ISSUER_NOT_ACCEPTED = "OIDC issuer not accepted";

  /** Step-up reason prefix when the login does not reach {@code minimumLevel}. */
  static final String REASON_LEVEL = "assurance level required: ";

  /** Step-up reason prefix when the login is older than {@code maxAge}. */
  static final String REASON_MAX_AGE = "authentication within seconds required: ";

  private final Clock clock;

  /** Uses the UTC system clock; the constructor the annotation scanner calls. */
  public OidcAuthenticatedEvaluator() {
    this(Clock.systemUTC());
  }

  /**
   * An evaluator with its own clock, for tests and for applications that keep time themselves.
   *
   * @param clock the clock the freshness of {@code maxAge} is measured with; non-null
   * @since 00.86.00
   */
  public OidcAuthenticatedEvaluator(Clock clock) {
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  @Override
  public AuthorizationDecision evaluate(AccessContext context, OidcAuthenticated annotation) {
    if (context.subject().isEmpty()) {
      return AuthorizationDecision.unauthenticated(REASON_OIDC_REQUIRED);
    }
    // SB82 (CWE-863): a subject of any other login method carries no issuer
    if (!(context.attributes().get(ISSUER_ATTRIBUTE) instanceof String issuer)
        || issuer.isBlank()) {
      return AuthorizationDecision.unauthenticated(REASON_OIDC_REQUIRED);
    }
    if (annotation.issuers().length > 0
        && !Arrays.asList(annotation.issuers()).contains(issuer)) {
      return AuthorizationDecision.unauthenticated(REASON_ISSUER_NOT_ACCEPTED);
    }
    List<String> unmet = new ArrayList<>(3);
    String method = null;
    if (annotation.acrValues().length > 0) {
      Set<String> required = Set.of(annotation.acrValues());
      if (!(context.attributes().get(ACR_ATTRIBUTE) instanceof String present
          && required.contains(present))) {
        unmet.add("acr " + required + " required");
        method = stronger(method, stepUpMethod(required));
      }
    }
    AssuranceLevel minimum = annotation.minimumLevel();
    if (minimum != AssuranceLevel.SINGLE_FACTOR) {
      FederatedLoginFacts facts = factsOf(issuer, context.attributes());
      if (!levelOf(context, facts).satisfies(minimum)) {
        unmet.add(REASON_LEVEL + minimum);
        method = stronger(method, methodFor(minimum));
      }
    }
    if (annotation.maxAge() >= 0
        && !isFresh(context.attributes().get(FederatedLoginFacts.AUTH_TIME_ATTRIBUTE),
        annotation.maxAge())) {
      unmet.add(REASON_MAX_AGE + annotation.maxAge());
      method = stronger(method, METHOD_STRONG);
    }
    if (unmet.isEmpty()) {
      return AuthorizationDecision.granted();
    }
    return AuthorizationDecision.stepUpRequired(String.join("; ", unmet), method);
  }

  /**
   * The {@code acr_values}, {@code max_age} and {@code prompt} of a step-up at the identity
   * provider that meets {@code annotation}, as auth-params of the step-up challenge. The
   * {@code acr} of a level is the one the registered mapper names for the issuer of the session
   * ({@link UpstreamAssuranceMappers#acrOf(String, AssuranceLevel)}); without one the hints ask
   * for {@code prompt=login} (RF17). Never throws.
   *
   * @param context    the context of the decision; its issuer ({@link #ISSUER_ATTRIBUTE}) is read
   * @param annotation the annotation the decision was made for; non-null
   * @param decision   the step-up decision; not read beyond its presence
   * @return the hints; empty when the annotation asks for nothing a step-up could deliver
   * @since 00.86.00
   */
  @Override
  @ExperimentalJCustosApi
  public SequencedMap<String, String> stepUpHints(AccessContext context,
                                                  OidcAuthenticated annotation,
                                                  AuthorizationDecision.StepUpRequired decision) {
    try {
      Function<AssuranceLevel, Optional<String>> acrForLevel =
          context.attributes().get(ISSUER_ATTRIBUTE) instanceof String issuer && !issuer.isBlank()
              ? level -> UpstreamAssuranceMappers.acrOf(issuer, level)
              : level -> Optional.empty();
      return FederatedStepUpRequest.forAnnotation(annotation, acrForLevel)
          .map(FederatedStepUpRequest::challengeHints)
          .orElseGet(java.util.LinkedHashMap::new);
    } catch (RuntimeException hintFailure) {
      logger().warn("step-up/hints-failed: the step-up challenge is sent without hints ({})",
          hintFailure.getClass().getName());
      return new java.util.LinkedHashMap<>();
    }
  }

  /**
   * The level of the login: its federated proof rated by the registered mapper - the proof the
   * adapters record - together with the local proofs of the session's assurance.
   */
  private AssuranceLevel levelOf(AccessContext context, FederatedLoginFacts facts) {
    AuthenticationProof federated = UpstreamAssuranceMappers.federatedProof(facts);
    UpstreamAuthentication upstream = federated.upstream().orElseThrow();
    List<AuthenticationProof> proofs = new ArrayList<>();
    proofs.add(federated);
    proofs.addAll(localProofsOf(context, facts.issuer()));
    try {
      return AssuranceVocabulary.standard().levelOf(proofs);
    } catch (RuntimeException ratingFailure) {
      logger().warn("Rating the proofs of the session failed ({}); only the federated login "
          + "counts", ratingFailure.getClass().getName());
      return upstream.level();
    }
  }

  /** The local proofs of the session's assurance; none when it names another issuer. */
  private List<AuthenticationProof> localProofsOf(AccessContext context, String issuer) {
    Optional<AuthenticationAssurance> assurance = AuthenticationAssuranceLookups.find(context);
    if (assurance.isEmpty()) {
      return List.of();
    }
    List<AuthenticationProof> proofs = assurance.get().proofs();
    boolean otherIssuer = proofs.stream()
        .flatMap(proof -> proof.upstream().stream())
        .anyMatch(upstream -> !upstream.issuer().equals(issuer));
    if (otherIssuer) {
      // CWE-863: the assurance belongs to another federated login; none of its proofs count
      logger().warn("The session's assurance names another issuer than the federated login; "
          + "its proofs are ignored");
      return List.of();
    }
    return proofs.stream().filter(proof -> proof.method() != ProofMethod.FEDERATED).toList();
  }

  private boolean isFresh(Object authTime, long maxAgeSeconds) {
    if (!(authTime instanceof Instant at)) {
      return false;
    }
    Instant now = clock.instant();
    if (at.isAfter(now.plus(StepUpRequirement.MAX_FUTURE_SKEW))) {
      return false;
    }
    return !at.isBefore(oldestFresh(now, maxAgeSeconds));
  }

  /**
   * The oldest fresh {@code auth_time}: {@code now} minus {@code maxAgeSeconds}, or
   * {@link Instant#MIN} for a {@code maxAge} that reaches back further (such as
   * {@link Long#MAX_VALUE}), instead of an exception out of the access decision.
   */
  static Instant oldestFresh(Instant now, long maxAgeSeconds) {
    long reachable = now.getEpochSecond() - Instant.MIN.getEpochSecond();
    return maxAgeSeconds >= reachable
        ? Instant.MIN
        : now.minus(Duration.ofSeconds(maxAgeSeconds));
  }

  /** Rebuilds the facts of the login from the attributes the adapters took from the session. */
  private static FederatedLoginFacts factsOf(String issuer, Map<String, Object> attributes) {
    Optional<String> acr = attributes.get(ACR_ATTRIBUTE) instanceof String value
        ? Optional.of(value)
        : Optional.empty();
    List<String> amr = new ArrayList<>();
    if (attributes.get(FederatedLoginFacts.AMR_ATTRIBUTE) instanceof List<?> values) {
      for (Object value : values) {
        if (value instanceof String text) {
          amr.add(text);
        }
      }
    }
    Optional<Instant> authTime =
        attributes.get(FederatedLoginFacts.AUTH_TIME_ATTRIBUTE) instanceof Instant value
            ? Optional.of(value)
            : Optional.empty();
    return new FederatedLoginFacts(issuer, acr, amr, authTime);
  }

  private static String methodFor(AssuranceLevel level) {
    return switch (level) {
      case HARDWARE_BOUND, PHISHING_RESISTANT -> StepUpRequirement.METHOD_HARDWARE;
      case MULTI_FACTOR -> StepUpRequirement.METHOD_MFA;
      case SINGLE_FACTOR -> METHOD_STRONG;
    };
  }

  /** The stronger of two method tokens: HARDWARE, then MFA, then STRONG. */
  private static String stronger(String current, String candidate) {
    return current == null || rank(candidate) > rank(current) ? candidate : current;
  }

  private static int rank(String method) {
    return switch (method) {
      case StepUpRequirement.METHOD_HARDWARE -> 2;
      case StepUpRequirement.METHOD_MFA -> 1;
      default -> 0;
    };
  }

  private static String stepUpMethod(Set<String> required) {
    if (containsToken(required, "hwk")) {
      return StepUpRequirement.METHOD_HARDWARE;
    }
    if (containsToken(required, "mfa")) {
      return StepUpRequirement.METHOD_MFA;
    }
    return METHOD_STRONG;
  }

  private static boolean containsToken(Set<String> values, String token) {
    return values.stream().anyMatch(v -> v.toLowerCase(Locale.ROOT).contains(token));
  }
}
