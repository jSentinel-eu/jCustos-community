package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.ServiceLoader;

/**
 * Helper that aggregates every registered {@link BootstrapExtension}
 * via {@link ServiceLoader}, sorts them by {@link BootstrapExtension#order()},
 * and applies them in a single {@code .audit(...)} / {@code .sessions(...)}
 * / {@code .credentials(...)} call on the fluent
 * {@code VaadinSecurity.bootstrap()} chain.
 *
 * <p>This is the central seam that makes Layer 2 / Layer 3 / future
 * additive: any number of skills can each ship one extension; none
 * of them touches the entry-point listener.
 *
 * <p>Defaults are registered by {@link JCustosBootstrapInitListener}'s
 * static initialiser before the first {@link #apply(VaadinJCustosBootstrap)}
 * call.
 *
 * <p>It also composes the password policy of every account the user directory
 * creates ({@link #accountPasswordPolicy()}, SL066).
 */
public final class BootstrapBuilder {

  /**
   * Minimum length, in code points, of every account password (SL066, CWE-521): the accounts
   * the role administration creates and - in the persistence layer - the first
   * administrator's. The same floor as the REST and standalone skill demos.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MIN_PASSWORD_LENGTH = 12;

  private BootstrapBuilder() {
  }

  /**
   * Applies every registered {@link BootstrapExtension} to the
   * supplied builder. The single {@code .audit / .sessions / .credentials}
   * calls let multiple contributors stack their sub-config on the
   * same builder without resetting each other.
   *
   * @param builder a fresh fluent bootstrap chain (already configured
   *                with {@code authentication / authorization /
   *                loginRoute} etc.)
   * @return the same builder, for chaining {@code .install()}
   */
  public static VaadinJCustosBootstrap apply(VaadinJCustosBootstrap builder) {
    List<BootstrapExtension> extensions = extensions();
    logApplied(extensions);
    return builder
        .audit(a -> extensions.forEach(e -> e.contributeAudit(a)))
        .sessions(s -> extensions.forEach(e -> e.contributeSessions(s)))
        .credentials(c -> extensions.forEach(e -> e.contributeCredentials(c)));
  }

  /**
   * The password policy of every account the user directory creates (SL066, CWE-521): at
   * least {@link #MIN_PASSWORD_LENGTH} code points, passed through every extension's
   * {@link BootstrapExtension#accountPasswordPolicy(PasswordPolicy)} - in the hardening layer
   * that adds the {@code PasswordPreflight}. {@code UserDirectory.createUser} applies it before
   * it hashes anything, so no caller - the "New user" dialog or any other - can create an
   * account past it.
   *
   * @return the composed policy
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
