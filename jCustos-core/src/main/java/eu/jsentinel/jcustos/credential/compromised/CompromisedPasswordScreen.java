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
package eu.jsentinel.jcustos.credential.compromised;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * The compromised-password step for a password that is about to be set: asks
 * the {@link CompromisedPasswordChecker} and applies the
 * {@link CompromisedPasswordPolicy} to its verdict (NIST SP 800-63B §5.1.1.2,
 * since 00.84.00).
 *
 * <p>{@code PasswordChangeService} and {@code PasswordResetService} run it
 * after the structural check of the new password and before the first KDF
 * run; an adapter that sets a password elsewhere - a registration, the first
 * administrator - runs the same step.</p>
 *
 * <ul>
 *   <li>{@link CompromisedPasswordPolicy#checkOnSetOrChange()} {@code false},
 *       or the {@link NoOpCompromisedPasswordChecker}: the checker is not
 *       asked, the outcome is {@link Outcome#ACCEPTED}.</li>
 *   <li>{@link CompromisedPasswordResult.Pwned}: {@link Outcome#LISTED}.</li>
 *   <li>{@link CompromisedPasswordResult.CheckFailed}, a {@code null} verdict
 *       or a thrown exception: decided by
 *       {@link CompromisedPasswordPolicy#onFailure()} -
 *       {@link CheckFailurePolicy#BLOCK} answers {@link Outcome#UNAVAILABLE},
 *       {@link CheckFailurePolicy#WARN} and {@link CheckFailurePolicy#ALLOW}
 *       answer {@link Outcome#ACCEPTED_UNCHECKED}. All three log
 *       {@code credential/compromised-check-failed} at WARN with the failure
 *       reason; {@code ALLOW} lets the first failure through and then at most one
 *       line a minute, with the number of failed checks so far.</li>
 *   <li>A {@link CompositeCompromisedPasswordChecker} that counted a failed
 *       checker as clean ({@code ALLOW} or {@code WARN} on the composite) is
 *       {@link Outcome#ACCEPTED_UNCHECKED} as well.</li>
 * </ul>
 *
 * <p>Since 00.87.00 (SL034, CWE-778, CWE-636) a check without a verdict is
 * distinguishable from a clean one: up to 00.86.00 both were
 * {@link Outcome#ACCEPTED}, and {@code ALLOW} - the policy of
 * {@link CompromisedPasswordPolicy#defaults()} - logged the failure at debug
 * level only, so a checker that failed for good stayed unnoticed.
 * {@link #assess(SecretValue)} carries the failure reason as well; the password
 * services publish it as the audit event
 * {@code eu.jsentinel.jcustos.audit.CompromisedPasswordCheckFailed}.</p>
 *
 * <p>When it is built, the step logs at WARN
 * {@code credential/compromised-check-fails-open} for a composite that counts
 * failures as clean under a {@code BLOCK} policy,
 * {@code credential/compromised-check-on-login-not-supported} for a policy with
 * the ineffective {@code checkOnLogin} (SL035), and
 * {@code credential/compromised-blocklist-empty} for a
 * {@link LocalBlocklistCompromisedPasswordChecker} without entries, also inside
 * a composite (SL042).</p>
 *
 * <p>Nothing is logged about the password itself, and a hit is not logged at
 * all: the outcome carries it (CWE-532).</p>
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class CompromisedPasswordScreen implements HasLogger {

  /** Shortest time between two {@code ALLOW} warnings about failed checks (SL034). */
  static final Duration FAILURE_WARNING_INTERVAL = Duration.ofMinutes(1);
  /** Key of the WARN line about a check without a verdict. */
  static final String CHECK_FAILED = "credential/compromised-check-failed";
  /** Key of the WARN line about a policy with {@code checkOnLogin} set (SL035). */
  static final String CHECK_ON_LOGIN_NOT_SUPPORTED =
      "credential/compromised-check-on-login-not-supported";
  /** Key of the WARN line about a local blocklist without entries (SL042). */
  static final String BLOCKLIST_EMPTY = "credential/compromised-blocklist-empty";

  /**
   * What the step decided for the new password.
   *
   * <p><strong>Implementers of an exhaustive {@code switch}:</strong> 00.87.00
   * adds {@link #ACCEPTED_UNCHECKED}; a caller that compares with
   * {@link #ACCEPTED} only must decide whether a password accepted without a
   * verdict may be set.</p>
   */
  public enum Outcome {
    /** The password may be set: the checker does not list it, or it was not asked. */
    ACCEPTED,
    /**
     * The password may be set, but the check gave no verdict: it failed under
     * {@code ALLOW} or {@code WARN} (since 00.87.00, SL034). Up to 00.86.00
     * this was {@link #ACCEPTED}.
     */
    ACCEPTED_UNCHECKED,
    /** The checker lists the password; it must not be set. */
    LISTED,
    /**
     * The check could not be carried out and the policy is {@code BLOCK}: the
     * password must not be set now. This says nothing about the password -
     * the answer is "try again later", not "choose another one".
     */
    UNAVAILABLE
  }

  /**
   * The outcome of {@link #assess(SecretValue)} with the reason a check gave no verdict.
   *
   * @param outcome       what the step decided; non-null
   * @param failureReason why the check gave no verdict - present for
   *                      {@link Outcome#ACCEPTED_UNCHECKED} and {@link Outcome#UNAVAILABLE},
   *                      empty otherwise; non-null
   * @param checker       simple class name of the checker that gave no verdict - inside a
   *                      composite the first one that failed - or of the checker asked; never
   *                      the password or anything derived from it; non-null
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public record Screening(Outcome outcome,
                          Optional<CompromisedPasswordResult.FailureReason> failureReason,
                          String checker) {

    /** Validates the components. */
    public Screening {
      Objects.requireNonNull(outcome, "outcome");
      Objects.requireNonNull(failureReason, "failureReason");
      Objects.requireNonNull(checker, "checker");
      boolean failed = outcome == Outcome.ACCEPTED_UNCHECKED || outcome == Outcome.UNAVAILABLE;
      if (failed != failureReason.isPresent()) {
        throw new IllegalArgumentException(
            "a failure reason belongs to ACCEPTED_UNCHECKED and UNAVAILABLE only");
      }
    }

    /**
     * @return whether the checker gave a verdict on the password (or was not asked)
     */
    public boolean checked() {
      return failureReason.isEmpty();
    }
  }

  private final CompromisedPasswordChecker checker;
  private final CompromisedPasswordPolicy policy;
  /** SL034: lets the {@code ALLOW} warning through once per interval. */
  private final RateLimitedWarning allowWarning;

  /**
   * @param checker the checker; non-null
   * @param policy  when it runs and how a failed check counts; non-null
   */
  public CompromisedPasswordScreen(CompromisedPasswordChecker checker,
                                   CompromisedPasswordPolicy policy) {
    this(checker, policy, System::nanoTime);
  }

  /** Test seam: {@code nanoTime} drives the interval of the {@code ALLOW} warning. */
  CompromisedPasswordScreen(CompromisedPasswordChecker checker,
                            CompromisedPasswordPolicy policy, LongSupplier nanoTime) {
    this.checker = Objects.requireNonNull(checker, "checker");
    this.policy = Objects.requireNonNull(policy, "policy");
    this.allowWarning = new RateLimitedWarning(FAILURE_WARNING_INTERVAL,
        Objects.requireNonNull(nanoTime, "nanoTime"));
    if (checker instanceof CompositeCompromisedPasswordChecker composite
        && composite.onFailure() != CheckFailurePolicy.BLOCK
        && policy.onFailure() == CheckFailurePolicy.BLOCK
        && policy.checkOnSetOrChange()) {
      logger().warn("credential/compromised-check-fails-open: the composite checker counts a"
          + " failed check as clean ({}), so the BLOCK policy never sees one; build the"
          + " composite with CheckFailurePolicy.BLOCK", composite.onFailure());
    }
    if (checkOnLoginRequested(policy)) {
      logger().warn("{}: the policy asks for a check at login, which jCustos never runs;"
              + " checkOnLogin has no effect and is deprecated for removal",
          CHECK_ON_LOGIN_NOT_SUPPORTED);
    }
    if (policy.checkOnSetOrChange() && hasEmptyBlocklist(checker)) {
      logger().warn("{}: a local blocklist without entries is wired; it lists no password",
          BLOCKLIST_EMPTY);
    }
  }

  @SuppressWarnings("removal")
  private static boolean checkOnLoginRequested(CompromisedPasswordPolicy policy) {
    return policy.checkOnLogin();
  }

  /** SL042: a local blocklist with no entries, on its own or inside a composite. */
  private static boolean hasEmptyBlocklist(CompromisedPasswordChecker checker) {
    if (checker instanceof LocalBlocklistCompromisedPasswordChecker local) {
      return local.size() == 0;
    }
    if (checker instanceof CompositeCompromisedPasswordChecker composite) {
      return composite.checkers().stream()
          .anyMatch(CompromisedPasswordScreen::hasEmptyBlocklist);
    }
    return false;
  }

  /**
   * @return the step that never asks a checker - the default of the password services
   */
  public static CompromisedPasswordScreen none() {
    return new CompromisedPasswordScreen(
        NoOpCompromisedPasswordChecker.INSTANCE, CompromisedPasswordPolicy.disabled());
  }

  /**
   * @return whether {@link #screen(SecretValue)} asks the checker at all
   */
  public boolean isActive() {
    return policy.checkOnSetOrChange()
        && !(checker instanceof NoOpCompromisedPasswordChecker);
  }

  /**
   * @return the checker
   */
  public CompromisedPasswordChecker checker() {
    return checker;
  }

  /**
   * @return the policy
   */
  public CompromisedPasswordPolicy policy() {
    return policy;
  }

  /**
   * Decides whether {@code newPassword} may be set.
   *
   * @param newPassword the proposed password; non-null, left intact
   * @return the outcome; {@link Outcome#ACCEPTED_UNCHECKED} since 00.87.00 for a
   *     check without a verdict that the policy lets pass
   */
  public Outcome screen(SecretValue newPassword) {
    return assess(newPassword).outcome();
  }

  /**
   * Decides whether {@code newPassword} may be set, and why a check gave no verdict (SL034).
   *
   * @param newPassword the proposed password; non-null, left intact
   * @return the outcome with the failure reason
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Screening assess(SecretValue newPassword) {
    Objects.requireNonNull(newPassword, "newPassword");
    String asked = checker.getClass().getSimpleName();
    if (!isActive()) {
      return new Screening(Outcome.ACCEPTED, Optional.empty(), asked);
    }
    CompromisedPasswordResult verdict;
    CompromisedPasswordResult.CheckFailed hiddenFailure = null;
    String failedChecker = asked;
    try {
      if (checker instanceof CompositeCompromisedPasswordChecker composite) {
        CompositeCompromisedPasswordChecker.Combined combined = composite.combine(newPassword);
        verdict = combined.verdict();
        hiddenFailure = combined.firstFailure();
        if (combined.firstFailedChecker() != null) {
          failedChecker = combined.firstFailedChecker();
        }
      } else {
        verdict = checker.check(newPassword);
      }
    } catch (RuntimeException failure) {
      // Class name only: the message of a third-party checker might repeat its input.
      logger().warn("credential/compromised-checker-threw: {} threw {}; counted as a failed"
          + " check", asked, failure.getClass().getName());
      verdict = null;
    }
    if (verdict instanceof CompromisedPasswordResult.Pwned) {
      return new Screening(Outcome.LISTED, Optional.empty(), asked);
    }
    if (verdict instanceof CompromisedPasswordResult.Clean) {
      // SL034: a composite under ALLOW or WARN reports a failed checker as clean; it has
      // logged the failure itself.
      return hiddenFailure == null
          ? new Screening(Outcome.ACCEPTED, Optional.empty(), asked)
          : new Screening(Outcome.ACCEPTED_UNCHECKED, Optional.of(hiddenFailure.reason()),
              failedChecker);
    }
    CompromisedPasswordResult.FailureReason reason =
        verdict instanceof CompromisedPasswordResult.CheckFailed failed
            ? failed.reason() : CompromisedPasswordResult.FailureReason.UNKNOWN;
    String name = failedChecker;
    return switch (policy.onFailure()) {
      case ALLOW -> {
        allowWarning.occurred(count -> logger().warn("{}: no verdict ({}) from {}; {} checks"
                + " without verdict so far, each password accepted (CheckFailurePolicy.ALLOW)",
            CHECK_FAILED, reason, name, count));
        yield new Screening(Outcome.ACCEPTED_UNCHECKED, Optional.of(reason), name);
      }
      case WARN -> {
        logger().warn("{}: no verdict ({}) from {}; the password is accepted"
            + " (CheckFailurePolicy.WARN)", CHECK_FAILED, reason, name);
        yield new Screening(Outcome.ACCEPTED_UNCHECKED, Optional.of(reason), name);
      }
      case BLOCK -> {
        logger().warn("{}: no verdict ({}) from {}; the password is not set"
            + " (CheckFailurePolicy.BLOCK)", CHECK_FAILED, reason, name);
        yield new Screening(Outcome.UNAVAILABLE, Optional.of(reason), name);
      }
    };
  }
}
