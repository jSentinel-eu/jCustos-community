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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * What a step-up asks for (Architecture 4.3, 5.4 of 00.86.00; TOTP/bridge concept 0.1): a proof
 * of one of the {@code accepted} methods that is no older than {@code maxAge}, with the WebAuthn
 * user-verification flag when {@code userVerification} is set, and - when a
 * {@code minimumLevel} is given - fresh proofs that together reach that
 * {@link AssuranceLevel}.
 *
 * <p><strong>How a session meets it</strong> ({@link #satisfiedBy}). Only the <em>fresh</em>
 * proofs of the session count: a proof is fresh when it is at most {@code maxAge} old and not
 * dated more than {@link #MAX_FUTURE_SKEW} into the future (a proof from the future, such as a
 * federated {@code auth_time} far ahead of the clock, would otherwise stay fresh for as long as
 * it lies ahead). Among the fresh proofs one must be of an accepted method; a security-key
 * proof counts only with the UV flag when {@code userVerification} is set. With a
 * {@code minimumLevel}, the level that the fresh proofs reach together, rated by the
 * {@link AssuranceVocabulary}, must be at least that level - a security-key proof that fails
 * the user verification asked for is left out of that rating as well, so it cannot lift a
 * TOTP code to {@link AssuranceLevel#PHISHING_RESISTANT}. A password from the start of the
 * session does not lift a fresh TOTP code to {@link AssuranceLevel#MULTI_FACTOR} - the
 * conservative reading of "level and freshness" (bridge concept B.1, 3). Everything that cannot
 * be decided - no assurance, a vocabulary that breaks its contract - does not meet the
 * requirement (fail closed).
 *
 * <p><strong>Method token.</strong> {@link #stepUpMethod()} is the token of the adapters'
 * vocabulary that {@code AuthorizationDecision.StepUpRequired} carries and REST sends in
 * {@code WWW-Authenticate: StepUp method="..."}: {@value #METHOD_HARDWARE} when a security key
 * is the only accepted method, {@value #METHOD_MFA} otherwise (Architecture 4.3).
 * {@code PolicyDecision.StepUpMethod} keeps its two constants; the decision carries the
 * requirement instead.
 *
 * <p>{@link ProofMethod#ENROLMENT_LINK} is not an authentication factor and is refused as an
 * accepted method.
 *
 * @param maxAge           the oldest a proof may be; positive
 * @param accepted         the methods whose proof meets the step-up; non-empty, without
 *                         {@link ProofMethod#ENROLMENT_LINK}
 * @param userVerification a security-key proof counts only with the UV flag; requires
 *                         {@link ProofMethod#SECURITY_KEY} among {@code accepted}
 * @param minimumLevel     the level the fresh proofs must reach together, when present
 * @param reason           adapter-neutral diagnostic shown with the challenge; non-blank
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record StepUpRequirement(
    Duration maxAge,
    Set<ProofMethod> accepted,
    boolean userVerification,
    Optional<AssuranceLevel> minimumLevel,
    String reason) {

  /** The default maximum age of a step-up proof: five minutes (open point 6). */
  public static final Duration DEFAULT_MAX_AGE = Duration.ofMinutes(5);

  /**
   * How far a proof may be dated into the future and still count as fresh: tolerance for clock
   * skew between the nodes and an upstream provider's {@code auth_time}.
   */
  public static final Duration MAX_FUTURE_SKEW = Duration.ofMinutes(1);

  /** Method token of a step-up that only a security key meets. */
  public static final String METHOD_HARDWARE = "HARDWARE";

  /** Method token of every other step-up. */
  public static final String METHOD_MFA = "MFA";

  /** Default reason of {@link #securityKey(Duration)}. */
  public static final String SECURITY_KEY_REASON = "Confirmation with a security key required";

  /** Default reason of {@link #secondFactor(Duration)}. */
  public static final String SECOND_FACTOR_REASON = "Confirmation with a second factor required";

  /**
   * Validates the components and copies {@code accepted}.
   *
   * @throws IllegalArgumentException for a non-positive {@code maxAge}, no accepted method,
   *                                  {@link ProofMethod#ENROLMENT_LINK}, user verification
   *                                  without the security key, or a blank reason
   */
  public StepUpRequirement {
    Objects.requireNonNull(maxAge, "maxAge must not be null");
    if (maxAge.isZero() || maxAge.isNegative()) {
      throw new IllegalArgumentException("maxAge must be positive");
    }
    Objects.requireNonNull(accepted, "accepted must not be null");
    if (accepted.isEmpty()) {
      throw new IllegalArgumentException("a step-up accepts at least one method");
    }
    accepted = Collections.unmodifiableSet(EnumSet.copyOf(accepted));
    if (accepted.contains(ProofMethod.ENROLMENT_LINK)) {
      throw new IllegalArgumentException("an enrolment link is no authentication factor");
    }
    if (userVerification && !accepted.contains(ProofMethod.SECURITY_KEY)) {
      throw new IllegalArgumentException(
          "user verification applies to a security key, which the step-up does not accept");
    }
    Objects.requireNonNull(minimumLevel, "minimumLevel must not be null");
    Objects.requireNonNull(reason, "reason must not be null");
    if (reason.isBlank()) {
      throw new IllegalArgumentException("reason must not be blank");
    }
  }

  /**
   * The shape of the architecture sketch: no minimum level.
   *
   * @param maxAge           see {@link #maxAge()}
   * @param accepted         see {@link #accepted()}
   * @param userVerification see {@link #userVerification()}
   * @param reason           see {@link #reason()}
   */
  public StepUpRequirement(Duration maxAge, Set<ProofMethod> accepted, boolean userVerification,
                           String reason) {
    this(maxAge, accepted, userVerification, Optional.empty(), reason);
  }

  /**
   * A fresh security-key proof with user verification - the step-up of a sensitive action for an
   * account with a key (method token {@value #METHOD_HARDWARE}).
   *
   * @param maxAge the oldest the proof may be; positive
   * @param reason the diagnostic; non-blank
   * @return the requirement
   */
  public static StepUpRequirement securityKey(Duration maxAge, String reason) {
    return new StepUpRequirement(maxAge, EnumSet.of(ProofMethod.SECURITY_KEY), true, reason);
  }

  /**
   * {@link #securityKey(Duration, String)} with {@link #SECURITY_KEY_REASON}.
   *
   * @param maxAge the oldest the proof may be; positive
   * @return the requirement
   */
  public static StepUpRequirement securityKey(Duration maxAge) {
    return securityKey(maxAge, SECURITY_KEY_REASON);
  }

  /**
   * A fresh proof of a second factor: a security key (user verification not required) or a
   * TOTP code (method token {@value #METHOD_MFA}). Recovery codes are not accepted; a
   * requirement that admits them names them explicitly.
   *
   * @param maxAge the oldest the proof may be; positive
   * @param reason the diagnostic; non-blank
   * @return the requirement
   */
  public static StepUpRequirement secondFactor(Duration maxAge, String reason) {
    return new StepUpRequirement(maxAge, EnumSet.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP),
        false, reason);
  }

  /**
   * {@link #secondFactor(Duration, String)} with {@link #SECOND_FACTOR_REASON}.
   *
   * @param maxAge the oldest the proof may be; positive
   * @return the requirement
   */
  public static StepUpRequirement secondFactor(Duration maxAge) {
    return secondFactor(maxAge, SECOND_FACTOR_REASON);
  }

  /**
   * The copy that also asks for a minimum level of the fresh proofs.
   *
   * @param level the level; non-null
   * @return the copy
   */
  public StepUpRequirement withMinimumLevel(AssuranceLevel level) {
    return new StepUpRequirement(maxAge, accepted, userVerification,
        Optional.of(Objects.requireNonNull(level, "level must not be null")), reason);
  }

  /**
   * The method token for the adapters: {@value #METHOD_HARDWARE} when a security key is the
   * only accepted method, otherwise {@value #METHOD_MFA}.
   *
   * @return the token
   */
  public String stepUpMethod() {
    return accepted.equals(EnumSet.of(ProofMethod.SECURITY_KEY)) ? METHOD_HARDWARE : METHOD_MFA;
  }

  /**
   * Whether a proof is of an accepted method and, for a security key under
   * {@code userVerification}, carries the UV flag. Its age is not considered.
   *
   * @param proof the proof; non-null
   * @return {@code true} when the proof's kind meets the requirement
   */
  public boolean accepts(AuthenticationProof proof) {
    Objects.requireNonNull(proof, "proof must not be null");
    return accepted.contains(proof.method()) && meetsUserVerification(proof);
  }

  /**
   * {@code false} only for a security-key proof without the UV flag under
   * {@code userVerification}; such a proof neither meets the requirement nor counts towards
   * its minimum level.
   */
  private boolean meetsUserVerification(AuthenticationProof proof) {
    return !userVerification || proof.method() != ProofMethod.SECURITY_KEY
        || proof.userVerified();
  }

  /**
   * Whether a proof is fresh at {@code now}: at most {@link #maxAge()} old and not dated more
   * than {@link #MAX_FUTURE_SKEW} after {@code now}. A proof exactly {@code maxAge} old is
   * still fresh.
   *
   * @param proof the proof; non-null
   * @param now   the time of the check; non-null
   * @return {@code true} when the proof is fresh
   */
  public boolean isFresh(AuthenticationProof proof, Instant now) {
    Objects.requireNonNull(proof, "proof must not be null");
    Objects.requireNonNull(now, "now must not be null");
    Instant at = proof.at();
    return !at.isBefore(now.minus(maxAge)) && !at.isAfter(now.plus(MAX_FUTURE_SKEW));
  }

  /**
   * The proof by which a session meets this requirement: the newest fresh proof of an accepted
   * method, provided the fresh proofs together reach {@link #minimumLevel()} - leaving out a
   * security-key proof that fails the user verification asked for.
   *
   * @param assurance  the session's assurance; non-null
   * @param now        the time of the check; non-null
   * @param vocabulary rates the fresh proofs for the minimum level; non-null
   * @return the proof, or empty when the session does not meet the requirement
   */
  public Optional<AuthenticationProof> satisfiedBy(AuthenticationAssurance assurance, Instant now,
                                                   AssuranceVocabulary vocabulary) {
    Objects.requireNonNull(assurance, "assurance must not be null");
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(vocabulary, "vocabulary must not be null");
    List<AuthenticationProof> fresh = assurance.proofs().stream()
        .filter(proof -> isFresh(proof, now))
        .toList();
    Optional<AuthenticationProof> newest = fresh.stream()
        .filter(this::accepts)
        .max(Comparator.comparing(AuthenticationProof::at));
    if (newest.isEmpty() || minimumLevel.isEmpty()) {
      return newest;
    }
    AssuranceLevel minimum = minimumLevel.get();
    // a key proof that fails user verification is no proof for this requirement, so it does
    // not lift the level either
    List<AuthenticationProof> rated = fresh.stream()
        .filter(this::meetsUserVerification)
        .toList();
    boolean reached = AuthenticationContext.from(rated, vocabulary)
        .map(context -> context.satisfies(minimum))
        .getOrElse(Boolean.FALSE);
    return reached ? newest : Optional.empty();
  }
}
