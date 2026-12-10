package eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap;

import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneJCustosBootstrap;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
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

  private BootstrapBuilder() {
  }

  public static StandaloneJCustosBootstrap apply(StandaloneJCustosBootstrap builder) {
    List<BootstrapExtension> extensions = extensions();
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

  private static List<BootstrapExtension> extensions() {
    List<BootstrapExtension> extensions = new ArrayList<>();
    ServiceLoader.load(BootstrapExtension.class).forEach(extensions::add);
    extensions.sort(Comparator.comparingInt(BootstrapExtension::order));
    return extensions;
  }
}
