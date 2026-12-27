package eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.AuditBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.CredentialBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;

import java.util.Optional;

/**
 * Project-local SPI for additive bootstrap configuration.
 *
 * <p>Layer-1 (this skill) defines the contract; higher layers
 * ({@code jcustos-rest-persistence}, {@code jcustos-rest-hardening},
 * future {@code -mfa} / {@code -multi-tenant} etc.) each ship one
 * implementation registered via
 * {@code META-INF/services/{@value #SERVICE_NAME}}.
 *
 * <p>{@link BootstrapBuilder#apply(Object)} loads every registered
 * implementation through {@link java.util.ServiceLoader}, sorts by
 * {@link #order()}, and invokes the three {@code contribute*} hooks
 * inside a single {@code .audit(...)} / {@code .sessions(...)}
 * / {@code .credentials(...)} call on the fluent
 * {@code RestSecurity.bootstrap()} chain — so multiple layers can
 * configure the same sub-aspect without overwriting each other. The
 * login throttle is a single object, not a sub-builder:
 * {@link #loginAttemptPolicy()} answers with one, and the answer of the
 * extension with the highest {@link #order()} wins (SL099).
 *
 * <p>No hook adds anything by default — a layer overrides only
 * the sub-aspects it cares about.
 */
public interface BootstrapExtension {

  /** The SPI service-file name for this interface. */
  String SERVICE_NAME = "eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapExtension";

  /** Adds audit-related configuration. */
  default void contributeAudit(AuditBootstrap a) {
  }

  /** Adds session-related configuration. */
  default void contributeSessions(SessionBootstrap s) {
  }

  /** Adds credential / hashing configuration. */
  default void contributeCredentials(CredentialBootstrap c) {
  }

  /**
   * Adds checks to the password policy of the first administrator — the
   * account the bootstrap-token flow of the persistence layer creates.
   * Return {@code base} combined with further checks. The default applies
   * {@link #accountPasswordPolicy(PasswordPolicy)} (since 00.87.00, SL091),
   * so a layer that adds checks for every account adds them for the first
   * administrator too; override it only to hold the first administrator to a
   * stricter rule. Applied in {@link #order()} by
   * {@link BootstrapBuilder#initialAdminPasswordPolicy(PasswordPolicy)}.
   */
  default PasswordPolicy initialAdminPasswordPolicy(PasswordPolicy base) {
    return accountPasswordPolicy(base);
  }

  /**
   * Adds checks to the password policy of every account the user API creates
   * or changes (SL091, CWE-521): {@code POST /api/users} and
   * {@code PUT /api/users/{id}/password}. Return {@code base} combined with
   * further checks; the default keeps {@code base}. Applied in
   * {@link #order()} by {@link BootstrapBuilder#accountPasswordPolicy()}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default PasswordPolicy accountPasswordPolicy(PasswordPolicy base) {
    return base;
  }

  /**
   * Contributes the login throttle (SL099); the highest-order non-empty
   * answer wins and goes to {@code .bruteForce(...)}. Without any answer the
   * resolver default applies: an {@code InMemoryLoginAttemptPolicy} whose
   * counters live in the heap and end with the process. A layer that keeps
   * accounts and sessions across restarts contributes a policy over a
   * persistent {@code LoginAttemptStore} here; otherwise every restart
   * forgets every lockout ({@code bruteforce/in-memory-with-shared-sessions}).
   *
   * @return the login throttle of this layer, or empty to leave the decision
   *         to other layers
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<LoginAttemptPolicy> loginAttemptPolicy() {
    return Optional.empty();
  }

  /**
   * Order in which extensions are invoked. Layer 1 default: 0;
   * persistence: 10; hardening: 20.
   */
  default int order() {
    return 0;
  }
}
