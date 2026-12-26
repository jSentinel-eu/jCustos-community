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
package eu.jsentinel.jcustos.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.BootstrapAdminCreated;
import eu.jsentinel.jcustos.audit.BootstrapSetupRejected;
import eu.jsentinel.jcustos.audit.BootstrapTokenRejected;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * Single-entry orchestrator that converts a {@link CreateInitialAdminCommand}
 * into either a freshly created administrator or a non-leaking failure
 * code.
 * <p>
 * The double-check + create + invalidate sequence runs inside a
 * {@link ReentrantLock}, so two parallel setup requests cannot both create
 * an administrator. The {@code password} array is wiped before the method
 * returns regardless of outcome.
 * <p>
 * Once the administrator has been persisted, the service records the
 * completion through {@link BootstrapStateTracker#recordCompletion()}, before
 * the bootstrap token is invalidated (ER38). Should the record fail, the
 * administrator stays created, a warning is logged, and this instance keeps
 * the set-up closed: after a {@code Created} result every further call
 * answers {@code AlreadyInitialized}, even if the administrator store is
 * emptied afterwards.
 * <p>
 * Since 00.87.00 the constructors take any {@link BootstrapStateTracker};
 * passing a {@link BootstrapStateService} compiles as before.
 * <p>
 * <strong>Token lifetime (SL005, CWE-613).</strong> The service judges the
 * age of the stored token against its own {@code tokenValidity}, while
 * {@link BootstrapStartup#initializeIfRequired} judges it against
 * {@link BootstrapConfiguration#tokenValidity()} when it decides whether to
 * reuse or replace the token. Both must be the same value. Build the service
 * from the same {@link BootstrapConfiguration} that goes to the start-up,
 * {@link #InitialAdminBootstrapService(BootstrapStateTracker, BootstrapTokenStore,
 * AdministratorAccountStore, PasswordHashingService, PasswordPolicy,
 * BootstrapConfiguration, Clock)}, normally loaded by
 * {@link BootstrapConfigurationLoader} from {@code security.bootstrap.token.ttl}.
 * The five-argument constructor fixes the lifetime at 24 hours whatever is
 * configured and is deprecated for removal.
 * <p>
 * <strong>Audit (SL001, CWE-778, CWE-223).</strong> Every attempt that
 * reaches the token check leaves one event carrying the
 * {@link CreateInitialAdminCommand#clientAddress() client address} of the
 * command: {@link BootstrapTokenRejected} for a rejected token,
 * {@link BootstrapSetupRejected} for a valid token followed by an invalid
 * user name, a password policy violation or an internal error, and
 * {@link BootstrapAdminCreated} on success. Until 00.87.00 the address was
 * always {@code null} and the attempts with a valid token left no event.
 */
public final class InitialAdminBootstrapService implements HasLogger {

  private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9._-]{1,64}");

  private final BootstrapStateTracker stateService;
  /** ER33 (CWE-778): a failing sink is reported, not dropped without a trace. */
  private final SafeAuditPublisher audit = new SafeAuditPublisher(InitialAdminBootstrapService.class);
  private final BootstrapTokenStore tokenStore;
  private final AdministratorAccountStore administratorStore;
  private final PasswordHashingService passwordHashingService;
  private final PasswordPolicy passwordPolicy;
  private final Duration tokenValidity;
  private final Clock clock;
  private final ReentrantLock lock = new ReentrantLock();
  /** Set under {@link #lock} once this instance has created the administrator. */
  private boolean completed;

  /**
   * Builds a service that accepts a token for 24 hours
   * ({@link BootstrapConfiguration#DEFAULT_VALIDITY}) on the system clock.
   *
   * @param stateService           bootstrap state; non-null
   * @param tokenStore             token store; non-null
   * @param administratorStore     administrator accounts; non-null
   * @param passwordHashingService hashes the administrator password; non-null
   * @param passwordPolicy         password policy; non-null
   * @deprecated since 00.87.00, for removal (SL005, CWE-613, CWE-1188): this
   *     constructor ignores {@code security.bootstrap.token.ttl}. With a
   *     shorter configured lifetime the service still accepts a token for 24
   *     hours; with a longer one it rejects a token the start-up keeps
   *     handing out. Use
   *     {@link #InitialAdminBootstrapService(BootstrapStateTracker, BootstrapTokenStore,
   *     AdministratorAccountStore, PasswordHashingService, PasswordPolicy,
   *     BootstrapConfiguration)} with the configuration that goes to
   *     {@link BootstrapStartup#initializeIfRequired}.
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public InitialAdminBootstrapService(
      BootstrapStateTracker stateService,
      BootstrapTokenStore tokenStore,
      AdministratorAccountStore administratorStore,
      PasswordHashingService passwordHashingService,
      PasswordPolicy passwordPolicy) {
    this(stateService, tokenStore, administratorStore, passwordHashingService, passwordPolicy,
        BootstrapConfiguration.DEFAULT_VALIDITY, Clock.systemUTC());
  }

  /**
   * Builds a service whose token lifetime is the one of the given
   * configuration, on the system clock (SL005). Pass the same configuration
   * to {@link BootstrapStartup#initializeIfRequired}, so that the start-up and
   * the service agree on when a token has expired; load it with
   * {@link BootstrapConfigurationLoader#load()}.
   * <p>
   * Experimental: {@code ExperimentalJCustosApi} cannot be placed on a
   * constructor, so this note is the marker.
   *
   * @param stateService           bootstrap state; non-null
   * @param tokenStore             token store; non-null
   * @param administratorStore     administrator accounts; non-null
   * @param passwordHashingService hashes the administrator password; non-null
   * @param passwordPolicy         password policy; non-null
   * @param configuration          bootstrap configuration; its
   *                               {@link BootstrapConfiguration#tokenValidity()}
   *                               is used; non-null
   * @since 00.87.00
   */
  public InitialAdminBootstrapService(
      BootstrapStateTracker stateService,
      BootstrapTokenStore tokenStore,
      AdministratorAccountStore administratorStore,
      PasswordHashingService passwordHashingService,
      PasswordPolicy passwordPolicy,
      BootstrapConfiguration configuration) {
    this(stateService, tokenStore, administratorStore, passwordHashingService, passwordPolicy,
        configuration, Clock.systemUTC());
  }

  /**
   * As {@link #InitialAdminBootstrapService(BootstrapStateTracker, BootstrapTokenStore,
   * AdministratorAccountStore, PasswordHashingService, PasswordPolicy,
   * BootstrapConfiguration)}, on the given clock. Pass the same clock to
   * {@link BootstrapStartup#initializeIfRequired(BootstrapStateTracker,
   * BootstrapTokenStore, BootstrapTokenGenerator, BootstrapTokenOutput,
   * BootstrapConfiguration, Clock)}.
   * <p>
   * Experimental: {@code ExperimentalJCustosApi} cannot be placed on a
   * constructor, so this note is the marker.
   *
   * @param stateService           bootstrap state; non-null
   * @param tokenStore             token store; non-null
   * @param administratorStore     administrator accounts; non-null
   * @param passwordHashingService hashes the administrator password; non-null
   * @param passwordPolicy         password policy; non-null
   * @param configuration          bootstrap configuration; non-null
   * @param clock                  time source for the token age and the
   *                               audit timestamps; non-null
   * @since 00.87.00
   */
  public InitialAdminBootstrapService(
      BootstrapStateTracker stateService,
      BootstrapTokenStore tokenStore,
      AdministratorAccountStore administratorStore,
      PasswordHashingService passwordHashingService,
      PasswordPolicy passwordPolicy,
      BootstrapConfiguration configuration,
      Clock clock) {
    this(stateService, tokenStore, administratorStore, passwordHashingService, passwordPolicy,
        Objects.requireNonNull(configuration, "configuration").tokenValidity(), clock);
  }

  /**
   * Builds a service with an explicit token lifetime.
   * <p>
   * {@code tokenValidity} must be the
   * {@link BootstrapConfiguration#tokenValidity()} of the configuration that
   * goes to {@link BootstrapStartup#initializeIfRequired}; otherwise the
   * start-up and the service disagree on when a token has expired (SL005).
   * Prefer the constructors that take the {@link BootstrapConfiguration}.
   *
   * @param stateService           bootstrap state; non-null
   * @param tokenStore             token store; non-null
   * @param administratorStore     administrator accounts; non-null
   * @param passwordHashingService hashes the administrator password; non-null
   * @param passwordPolicy         password policy; non-null
   * @param tokenValidity          how long a token is accepted after its
   *                               creation; non-null
   * @param clock                  time source; non-null
   */
  public InitialAdminBootstrapService(
      BootstrapStateTracker stateService,
      BootstrapTokenStore tokenStore,
      AdministratorAccountStore administratorStore,
      PasswordHashingService passwordHashingService,
      PasswordPolicy passwordPolicy,
      Duration tokenValidity,
      Clock clock) {
    this.stateService = Objects.requireNonNull(stateService);
    this.tokenStore = Objects.requireNonNull(tokenStore);
    this.administratorStore = Objects.requireNonNull(administratorStore);
    this.passwordHashingService = Objects.requireNonNull(passwordHashingService);
    this.passwordPolicy = Objects.requireNonNull(passwordPolicy);
    this.tokenValidity = Objects.requireNonNull(tokenValidity);
    this.clock = Objects.requireNonNull(clock);
  }

  public InitialAdminCreationResult createInitialAdmin(CreateInitialAdminCommand command) {
    Objects.requireNonNull(command, "command");
    try {
      lock.lock();
      try {
        if (completed || !stateService.bootstrapRequired()) {
          return new InitialAdminCreationResult.AlreadyInitialized();
        }
        if (administratorStore.hasAnyAdministrator()) {
          return new InitialAdminCreationResult.AlreadyInitialized();
        }
        Optional<BootstrapToken> stored = tokenStore.load();
        if (stored.isEmpty()) {
          auditTokenRejected("Unknown", command.clientAddress());
          return new InitialAdminCreationResult.InvalidBootstrapToken();
        }
        if (!stored.get().matches(command.bootstrapToken())) {
          auditTokenRejected("Mismatch", command.clientAddress());
          return new InitialAdminCreationResult.InvalidBootstrapToken();
        }
        if (stored.get().isExpired(clock.instant(), tokenValidity)) {
          // Expired tokens are treated like invalid ones — same outcome,
          // generic message. Persistent mode regenerates on next startup.
          auditTokenRejected("Expired", command.clientAddress());
          return new InitialAdminCreationResult.InvalidBootstrapToken();
        }
        if (command.username() == null
            || !USERNAME.matcher(command.username()).matches()) {
          auditSetupRejected(BootstrapSetupRejected.REASON_INVALID_USERNAME, command.clientAddress());
          return new InitialAdminCreationResult.InvalidUsername(
              "username must be 1-64 chars of [A-Za-z0-9._-]");
        }
        var policyResult = Objects.requireNonNull(
            passwordPolicy.validate(command.password()), "password policy returned no result");
        if (policyResult instanceof PasswordPolicy.PasswordPolicyResult.Violation(String reason)) {
          auditSetupRejected(BootstrapSetupRejected.REASON_PASSWORD_POLICY_VIOLATION,
              command.clientAddress());
          return new InitialAdminCreationResult.PasswordPolicyViolation(reason);
        }
        String passwordHash;
        try {
          PasswordHashResult result = passwordHashingService.hash(command.password());
          passwordHash = result.encodedHash();
        } catch (RuntimeException e) {
          logger().warn("Initial-admin creation failed while hashing password for user '{}'",
              command.username(), e);
          auditSetupRejected(BootstrapSetupRejected.REASON_INTERNAL_ERROR, command.clientAddress());
          return new InitialAdminCreationResult.InternalError("could not hash password", e);
        }
        try {
          administratorStore.createAdministrator(new NewAdministrator(
              command.username(),
              command.displayName(),
              command.email(),
              passwordHash));
        } catch (RuntimeException e) {
          logger().warn("Initial-admin creation failed while persisting administrator '{}'",
              command.username(), e);
          auditSetupRejected(BootstrapSetupRejected.REASON_INTERNAL_ERROR, command.clientAddress());
          return new InitialAdminCreationResult.InternalError("could not persist administrator", e);
        }
        completed = true;
        recordCompletion(command.username());
        try {
          tokenStore.invalidate();
        } catch (RuntimeException e) {
          // Setup succeeded but the token store could not be cleaned up.
          // Surface a clear warning (without ever printing the token value)
          // so operators can manually remove the stale token file.
          logger().warn(
              "Bootstrap setup completed for user '{}' but invalidating the bootstrap token failed. "
                  + "Manual cleanup of the token store is required. "
                  + "(The token value is never logged.)",
              command.username(), e);
          auditAdminCreated(command.username(), command.clientAddress());
          return new InitialAdminCreationResult.Created(command.username());
        }
        auditAdminCreated(command.username(), command.clientAddress());
        return new InitialAdminCreationResult.Created(command.username());
      } finally {
        lock.unlock();
      }
    } finally {
      Arrays.fill(command.password(), '\0');
    }
  }

  /**
   * ER38: writes the completion record. A failure leaves the administrator
   * created and the set-up closed for this instance ({@link #completed}); it
   * is logged, never thrown, so the token is still invalidated.
   */
  private void recordCompletion(String username) {
    try {
      stateService.recordCompletion();
    } catch (RuntimeException e) {
      logger().warn("Administrator '{}' was created but recording the bootstrap completion failed; "
              + "the set-up stays closed for this instance, check the bootstrap-state store.",
          username, e);
    }
  }

  private void auditAdminCreated(String username, String clientAddress) {
    // never block bootstrap because the audit sink failed - but report it (ER33); null resolves
    // JCustosServiceResolver.securityAuditService() on every call
    audit.publish(null, () -> new BootstrapAdminCreated(Instant.now(clock), username, clientAddress));
  }

  private void auditTokenRejected(String reason, String clientAddress) {
    audit.publish(null, () -> new BootstrapTokenRejected(Instant.now(clock), reason, clientAddress));
  }

  /** SL001: a valid token was presented, the set-up failed afterwards. No user name, no password. */
  private void auditSetupRejected(String reason, String clientAddress) {
    audit.publish(null, () -> new BootstrapSetupRejected(Instant.now(clock), reason, clientAddress));
  }
}
