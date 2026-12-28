package eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.rest.bootstrap.RestJCustosBootstrap;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.ServiceLoader;

/**
 * Helper that aggregates every registered {@link BootstrapExtension}
 * via {@link ServiceLoader}, sorts them by {@link BootstrapExtension#order()},
 * and applies them in a single {@code .audit(...)} / {@code .sessions(...)}
 * / {@code .credentials(...)} call on the fluent
 * {@code RestSecurity.bootstrap()} chain. The login throttle of the
 * highest-order extension that contributes one goes to
 * {@code .bruteForce(...)} (SL099).
 */
public final class BootstrapBuilder {

  /**
   * Minimum length, in code points, of every account password (SL091): the
   * first administrator's and every account {@code POST /api/users} creates or
   * {@code PUT /api/users/{id}/password} changes.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MIN_PASSWORD_LENGTH = 12;

  private BootstrapBuilder() {
  }

  public static RestJCustosBootstrap apply(RestJCustosBootstrap builder) {
    List<BootstrapExtension> extensions = extensions();
    logApplied(extensions);
    RestJCustosBootstrap configured = builder
        .audit(a -> extensions.forEach(e -> e.contributeAudit(a)))
        .sessions(s -> extensions.forEach(e -> e.contributeSessions(s)))
        .credentials(c -> extensions.forEach(e -> e.contributeCredentials(c)));
    return loginAttemptPolicy(extensions)
        .map(configured::bruteForce)
        .orElse(configured);
  }

  /**
   * The login throttle of the extension with the highest
   * {@link BootstrapExtension#order()} that contributes one; empty when none
   * does, and the resolver default applies.
   */
  private static Optional<LoginAttemptPolicy> loginAttemptPolicy(
      List<BootstrapExtension> extensions) {
    Optional<LoginAttemptPolicy> winner = Optional.empty();
    for (BootstrapExtension extension : extensions) {
      Optional<LoginAttemptPolicy> answer = extension.loginAttemptPolicy();
      if (answer.isPresent()) {
        winner = answer;
      }
    }
    return winner;
  }

  /**
   * The password policy for the first administrator: {@code base}, passed
   * through every extension's
   * {@link BootstrapExtension#initialAdminPasswordPolicy(PasswordPolicy)}.
   */
  public static PasswordPolicy initialAdminPasswordPolicy(PasswordPolicy base) {
    PasswordPolicy policy = base;
    for (BootstrapExtension extension : extensions()) {
      policy = extension.initialAdminPasswordPolicy(policy);
    }
    return policy;
  }

  /**
   * The password policy of the first administrator (SL091): at least
   * {@link #MIN_PASSWORD_LENGTH} code points, passed through every extension's
   * {@link BootstrapExtension#initialAdminPasswordPolicy(PasswordPolicy)}. The
   * first-administrator bootstrap of the persistence layer applies it.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static PasswordPolicy firstAdministratorPasswordPolicy() {
    return initialAdminPasswordPolicy(new MinimumLengthPasswordPolicy(MIN_PASSWORD_LENGTH));
  }

  /**
   * The password policy of every account the user API creates or changes
   * (SL091, CWE-521): at least {@link #MIN_PASSWORD_LENGTH} code points, passed
   * through every extension's
   * {@link BootstrapExtension#accountPasswordPolicy(PasswordPolicy)} - in the
   * hardening layer that adds the {@code PasswordPreflight}. {@code UsersHandler}
   * applies it in {@code create} and {@code changePassword}; the first
   * administrator follows {@link #firstAdministratorPasswordPolicy()}, which
   * has the same floor and, by default, the same checks.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static PasswordPolicy accountPasswordPolicy() {
    PasswordPolicy policy = new MinimumLengthPasswordPolicy(MIN_PASSWORD_LENGTH);
    for (BootstrapExtension extension : extensions()) {
      policy = extension.accountPasswordPolicy(policy);
    }
    return policy;
  }

  private static List<BootstrapExtension> extensions() {
    List<BootstrapExtension> extensions = new ArrayList<>();
    ServiceLoader.load(BootstrapExtension.class).forEach(extensions::add);
    extensions.sort(Comparator.comparingInt(BootstrapExtension::order));
    return extensions;
  }

  /**
   * Code of the INFO line that names every applied extension with its
   * {@link BootstrapExtension#order()} (SL087).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String APPLIED_EXTENSIONS_CODE = "security/bootstrap-extensions";

  /**
   * Writes which extensions the start applies (SL087, CWE-636): a layer whose
   * {@code META-INF/services} line is missing shows up as a gap in this line instead of passing
   * unnoticed. No extension at all is logged on WARN.
   */
  private static void logApplied(List<BootstrapExtension> extensions) {
    if (extensions.isEmpty()) {
      HasLogger.staticLogger().warn("{}: no BootstrapExtension is registered",
          APPLIED_EXTENSIONS_CODE);
      return;
    }
    HasLogger.staticLogger().info("{}: {}", APPLIED_EXTENSIONS_CODE, extensions.stream()
        .map(e -> e.getClass().getSimpleName() + "(order " + e.order() + ")")
        .toList());
  }
}
