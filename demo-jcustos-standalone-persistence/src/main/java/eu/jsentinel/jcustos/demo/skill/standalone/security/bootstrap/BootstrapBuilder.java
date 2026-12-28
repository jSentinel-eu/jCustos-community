package eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneJCustosBootstrap;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.ServiceLoader;

/**
 * Helper that aggregates every registered {@link BootstrapExtension}
 * via {@link ServiceLoader}, sorts them by {@link BootstrapExtension#order()},
 * and applies them in a single {@code .audit / .sessions / .credentials}
 * call on the fluent {@code StandaloneSecurity.bootstrap()} chain. The
 * login throttle of the highest-order extension that contributes one
 * goes to {@code .bruteForce(...)} (SB80).
 */
public final class BootstrapBuilder {

  /**
   * Minimum length, in code points, of every account password: the first
   * administrator's and every account the user directory creates (SL061).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MIN_PASSWORD_LENGTH = 12;

  private BootstrapBuilder() {
  }

  public static StandaloneJCustosBootstrap apply(StandaloneJCustosBootstrap builder) {
    List<BootstrapExtension> extensions = extensions();
    logApplied(extensions);
    StandaloneJCustosBootstrap configured = builder
        .audit(a -> extensions.forEach(e -> e.contributeAudit(a)))
        .sessions(s -> extensions.forEach(e -> e.contributeSessions(s)))
        .credentials(c -> extensions.forEach(e -> e.contributeCredentials(c)));
    return loginAttemptPolicy(extensions)
        .map(configured::bruteForce)
        .orElse(configured);
  }

  /**
   * The login throttle of the extension with the highest
   * {@link BootstrapExtension#order()} that contributes one; empty when
   * none does, and the resolver default applies.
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
   * The password policy of every account (SL061): at least
   * {@link #MIN_PASSWORD_LENGTH} code points, passed through every
   * extension's
   * {@link BootstrapExtension#initialAdminPasswordPolicy(PasswordPolicy)} -
   * in the hardening layer that adds the {@code PasswordPreflight}. The user
   * directory applies it in {@code addUser}, and the first-administrator
   * bootstrap of the persistence layer applies it on top of the directory's
   * policy, so the first administrator and every later account follow one
   * rule.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static PasswordPolicy accountPasswordPolicy() {
    return new AccountPasswordPolicy(
        initialAdminPasswordPolicy(new MinimumLengthPasswordPolicy(MIN_PASSWORD_LENGTH)));
  }

  /**
   * The account policy with {@code additional} on top (SL061): a password has
   * to be at least {@link #MIN_PASSWORD_LENGTH} code points long and pass
   * {@code additional}, and the result runs through every extension's
   * {@link BootstrapExtension#initialAdminPasswordPolicy(PasswordPolicy)}, so
   * the checks of the extensions - in the hardening layer the
   * {@code PasswordPreflight} with its block list and breach check
   * (JS-SEC-134) - apply whatever {@code additional} is. An application rule
   * can therefore only tighten the account policy, never loosen it.
   * {@code additional} that already is an account policy - the answer of
   * {@link #accountPasswordPolicy()} or of this method - is returned as it is,
   * so the checks do not run twice.
   *
   * @param additional the application's own rule; non-{@code null}
   * @return a policy that requires the account policy and {@code additional}
   * @throws NullPointerException if {@code additional} is {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static PasswordPolicy accountPasswordPolicy(PasswordPolicy additional) {
    Objects.requireNonNull(additional, "additional");
    if (additional instanceof AccountPasswordPolicy) {
      return additional;
    }
    return new AccountPasswordPolicy(initialAdminPasswordPolicy(
        bothOf(new MinimumLengthPasswordPolicy(MIN_PASSWORD_LENGTH), additional)));
  }

  /** {@code first}, then {@code second}; the first violation is the answer. */
  private static PasswordPolicy bothOf(PasswordPolicy first, PasswordPolicy second) {
    return new PasswordPolicy() {
      @Override
      public PasswordPolicyResult validate(char[] password) {
        PasswordPolicyResult outcome = first.validate(password);
        return outcome.valid() ? second.validate(password) : outcome;
      }

      @Override
      public OptionalInt minLength() {
        OptionalInt a = first.minLength();
        OptionalInt b = second.minLength();
        if (a.isEmpty()) return b;
        if (b.isEmpty()) return a;
        return OptionalInt.of(Math.max(a.getAsInt(), b.getAsInt()));
      }
    };
  }

  /**
   * Marks a policy that already holds the account floor and every
   * extension's checks, so {@link #accountPasswordPolicy(PasswordPolicy)}
   * does not wrap it again.
   */
  private record AccountPasswordPolicy(PasswordPolicy delegate) implements PasswordPolicy {

    @Override
    public PasswordPolicyResult validate(char[] password) {
      return delegate.validate(password);
    }

    @Override
    public OptionalInt minLength() {
      return delegate.minLength();
    }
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
