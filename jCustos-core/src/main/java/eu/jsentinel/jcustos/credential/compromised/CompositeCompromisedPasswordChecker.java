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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Asks several {@link CompromisedPasswordChecker}s in turn - the local
 * blocklist first, the online range query of {@code jCustos-credentials-hibp}
 * second - and combines their verdicts (since 00.84.00).
 *
 * <ul>
 *   <li><strong>First hit wins.</strong> The first
 *       {@link CompromisedPasswordResult.Pwned} is returned at once; the
 *       checkers after it are not asked. With the local list first, a common
 *       password never reaches the network.</li>
 *   <li><strong>A failure is decided by {@link #onFailure()}.</strong> A checker
 *       that answers {@link CompromisedPasswordResult.CheckFailed}, answers
 *       {@code null} or throws counts as failed; the remaining checkers are
 *       still asked, because a later hit outweighs an earlier failure. When
 *       none of them lists the password, {@link CheckFailurePolicy#BLOCK}
 *       returns the first failure, {@link CheckFailurePolicy#ALLOW} and
 *       {@link CheckFailurePolicy#WARN} return
 *       {@link CompromisedPasswordResult.Clean} - {@code WARN} logs
 *       {@code credential/compromised-check-failed} at WARN for every failed
 *       checker, {@code ALLOW} logs it at WARN for the first failure and then at
 *       most once a minute, with the number of failed checks so far (since
 *       00.87.00, SL034, CWE-778; up to 00.86.00 {@code ALLOW} logged at debug
 *       level only, so a checker that failed for good stayed unnoticed). A
 *       thrown exception is logged with its class name only.</li>
 * </ul>
 *
 * <p><strong>With the password services</strong>
 * ({@code PasswordChangeService}, {@code PasswordResetService}) the service's
 * {@link CompromisedPasswordPolicy#onFailure()} decides on every
 * {@code CheckFailed} the composite returns - give the composite the same
 * {@link CheckFailurePolicy}. A composite with {@code ALLOW} or {@code WARN}
 * has already counted the failure as clean, so a service policy of
 * {@code BLOCK} never sees it; {@link CompromisedPasswordScreen} logs
 * {@code credential/compromised-check-fails-open} for that combination.</p>
 *
 * <p>No checker's verdict, reason or exception message carries the password,
 * and this class adds none (CWE-532).</p>
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class CompositeCompromisedPasswordChecker
    implements CompromisedPasswordChecker, HasLogger {

  private final List<CompromisedPasswordChecker> checkers;
  private final CheckFailurePolicy onFailure;
  /** SL034: lets the {@code ALLOW} warning through once per interval. */
  private final RateLimitedWarning allowWarning;

  private CompositeCompromisedPasswordChecker(
      List<CompromisedPasswordChecker> checkers, CheckFailurePolicy onFailure,
      LongSupplier nanoTime) {
    this.checkers = checkers;
    this.onFailure = onFailure;
    this.allowWarning =
        new RateLimitedWarning(CompromisedPasswordScreen.FAILURE_WARNING_INTERVAL, nanoTime);
  }

  /**
   * Combines {@code first} and {@code more}, asked in this order.
   *
   * @param onFailure how a failed checker counts; non-null
   * @param first     the checker asked first - the local blocklist; non-null
   * @param more      the checkers asked after it - the online service; no
   *                  {@code null} element
   * @return the composite
   */
  public static CompositeCompromisedPasswordChecker of(
      CheckFailurePolicy onFailure,
      CompromisedPasswordChecker first,
      CompromisedPasswordChecker... more) {
    Objects.requireNonNull(first, "first");
    Objects.requireNonNull(more, "more");
    List<CompromisedPasswordChecker> all = new ArrayList<>(1 + more.length);
    all.add(first);
    all.addAll(List.of(more));
    return of(onFailure, all);
  }

  /**
   * Combines {@code checkers}, asked in list order.
   *
   * @param onFailure how a failed checker counts; non-null
   * @param checkers  at least one checker, the local blocklist first; no
   *                  {@code null} element
   * @return the composite
   * @throws IllegalArgumentException if {@code checkers} is empty
   */
  public static CompositeCompromisedPasswordChecker of(
      CheckFailurePolicy onFailure,
      List<? extends CompromisedPasswordChecker> checkers) {
    return of(onFailure, checkers, System::nanoTime);
  }

  /** Test seam: {@code nanoTime} drives the interval of the {@code ALLOW} warning. */
  static CompositeCompromisedPasswordChecker of(
      CheckFailurePolicy onFailure,
      List<? extends CompromisedPasswordChecker> checkers,
      LongSupplier nanoTime) {
    Objects.requireNonNull(onFailure, "onFailure");
    Objects.requireNonNull(checkers, "checkers");
    Objects.requireNonNull(nanoTime, "nanoTime");
    List<CompromisedPasswordChecker> copy = List.copyOf(checkers);
    if (copy.isEmpty()) {
      throw new IllegalArgumentException("a composite needs at least one checker");
    }
    return new CompositeCompromisedPasswordChecker(copy, onFailure, nanoTime);
  }

  /**
   * @return how a failed checker counts in the combined verdict
   */
  public CheckFailurePolicy onFailure() {
    return onFailure;
  }

  /**
   * @return the checkers, in the order they are asked
   */
  List<CompromisedPasswordChecker> checkers() {
    return checkers;
  }

  @Override
  public CompromisedPasswordResult check(SecretValue password) {
    return combine(password).verdict();
  }

  /**
   * The combined verdict together with the first failure behind it (SL034):
   * {@link CompromisedPasswordScreen} reports a {@link CompromisedPasswordResult.Clean} that
   * {@code ALLOW} or {@code WARN} made of a failed check as accepted without a verdict.
   */
  Combined combine(SecretValue password) {
    Objects.requireNonNull(password, "password");
    CompromisedPasswordResult.CheckFailed firstFailure = null;
    String firstFailedChecker = null;
    for (CompromisedPasswordChecker checker : checkers) {
      CompromisedPasswordResult verdict = ask(checker, password);
      if (verdict instanceof CompromisedPasswordResult.Pwned) {
        return new Combined(verdict, null, null);
      }
      if (verdict instanceof CompromisedPasswordResult.CheckFailed failed) {
        String name = checker.getClass().getSimpleName();
        if (firstFailure == null) {
          firstFailure = failed;
          firstFailedChecker = name;
        }
        logFailure(name, failed.reason());
      }
    }
    if (firstFailure != null && onFailure == CheckFailurePolicy.BLOCK) {
      return new Combined(firstFailure, firstFailure, firstFailedChecker);
    }
    return new Combined(CompromisedPasswordResult.Clean.INSTANCE, firstFailure,
        firstFailedChecker);
  }

  /**
   * {@code WARN}: every failure at WARN. {@code ALLOW}: the first failure and then one per
   * interval at WARN, with the count (SL034, CWE-778). {@code BLOCK}: debug only - the
   * failure is the verdict, and the screen above logs it.
   */
  private void logFailure(String checker, CompromisedPasswordResult.FailureReason reason) {
    if (onFailure == CheckFailurePolicy.WARN) {
      logger().warn("credential/compromised-check-failed: {} gave no verdict ({}); the password"
          + " counts as not listed (CheckFailurePolicy.WARN)", checker, reason);
    } else if (onFailure == CheckFailurePolicy.ALLOW) {
      allowWarning.occurred(count -> logger().warn(
          "credential/compromised-check-failed: {} gave no verdict ({}); {} failed checks so"
              + " far, each counted as not listed (CheckFailurePolicy.ALLOW)",
          checker, reason, count));
    } else {
      logger().debug("credential/compromised-check-failed: {} gave no verdict ({}); {}",
          checker, reason, onFailure);
    }
  }

  /**
   * @param verdict            the combined verdict {@link #check(SecretValue)} returns
   * @param firstFailure       the first failure among the checkers, or {@code null}
   * @param firstFailedChecker the simple class name of the checker that failed first, or
   *                           {@code null}
   */
  record Combined(CompromisedPasswordResult verdict,
                  CompromisedPasswordResult.CheckFailed firstFailure,
                  String firstFailedChecker) {
  }

  /** A checker that throws or answers {@code null} gave no verdict. */
  private CompromisedPasswordResult ask(CompromisedPasswordChecker checker, SecretValue password) {
    try {
      CompromisedPasswordResult verdict = checker.check(password);
      return verdict != null ? verdict
          : new CompromisedPasswordResult.CheckFailed(
              CompromisedPasswordResult.FailureReason.UNKNOWN);
    } catch (RuntimeException failure) {
      // Class name only: the message of a third-party checker is not ours to
      // vouch for, and it might repeat its input (CWE-532).
      logger().warn("credential/compromised-checker-threw: {} threw {}; counted as a failed"
          + " check", checker.getClass().getSimpleName(), failure.getClass().getName());
      return new CompromisedPasswordResult.CheckFailed(
          CompromisedPasswordResult.FailureReason.UNKNOWN);
    }
  }
}
