package eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap;

import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.AuditBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.CredentialBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;

import java.util.Optional;

/**
 * Project-local SPI for additive bootstrap configuration.
 *
 * <p>Layer 1 (this skill) defines the contract; higher layers ship
 * implementations registered via
 * {@code META-INF/services/{@value #SERVICE_NAME}}.
 *
 * <p>{@link BootstrapBuilder#apply(Object)} loads every registered
 * implementation through {@link java.util.ServiceLoader}, sorts by
 * {@link #order()}, and invokes the three {@code contribute*} hooks
 * inside a single {@code .audit / .sessions / .credentials} call on
 * the fluent {@code StandaloneSecurity.bootstrap()} chain — multiple
 * layers can configure the same sub-aspect without overwriting each
 * other. The login throttle is a single object, not a sub-builder:
 * {@link #loginAttemptPolicy()} answers with one, and the answer of the
 * extension with the highest {@link #order()} wins.
 */
public interface BootstrapExtension {

  String SERVICE_NAME = "eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapExtension";

  default void contributeAudit(AuditBootstrap a) {
  }

  default void contributeSessions(SessionBootstrap s) {
  }

  default void contributeCredentials(CredentialBootstrap c) {
  }

  /**
   * Adds checks to the password policy of every account: the first
   * administrator, whom the bootstrap-token flow of the persistence layer
   * creates, and every account the user directory creates through
   * {@code addUser} (SL061; the name of the hook predates that). Return
   * {@code base} combined with further checks; the default keeps
   * {@code base}. Applied in {@link #order()} by
   * {@link BootstrapBuilder#initialAdminPasswordPolicy(PasswordPolicy)} and
   * {@link BootstrapBuilder#accountPasswordPolicy()}.
   */
  default PasswordPolicy initialAdminPasswordPolicy(PasswordPolicy base) {
    return base;
  }

  /**
   * Contributes the login throttle; the highest-order non-empty answer
   * wins and goes to {@code .bruteForce(...)}. Without any answer the
   * resolver default applies: an {@code InMemoryLoginAttemptPolicy}
   * whose counters live in the heap and end with the process.
   *
   * <p>SB80 (CWE-307): a CLI starts once per login, so a throttle that
   * forgets its counters with the process never locks an account that
   * outlives it. A layer that keeps accounts across restarts contributes
   * a policy over a persistent {@code LoginAttemptStore} here.
   *
   * @return the login throttle of this layer, or empty to leave the
   *         decision to other layers
   */
  default Optional<LoginAttemptPolicy> loginAttemptPolicy() {
    return Optional.empty();
  }

  default int order() {
    return 0;
  }
}
