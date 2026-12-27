package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfigurationLoader;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.BootstrapStartup;
import eu.jsentinel.jcustos.bootstrap.BootstrapStateService;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenGenerator;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InitialAdminBootstrapService;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.ConfiguredHashingService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;

import java.nio.file.Path;
import java.time.Clock;
import java.util.ServiceLoader;

/**
 * Wires the first-admin bootstrap flow.
 *
 * <p>Lazy singleton: the first call constructs the chain once and
 * caches it. Layers:
 *
 * <ol>
 *   <li>{@link BootstrapStateService} reads
 *       {@code AdministratorAccountStore.hasAnyAdministrator()} to
 *       decide whether the system is uninitialised, and keeps the
 *       completion record in the framework storage
 *       ({@code JCustosStorageProvider.framework().bootstrapStateStore()}):
 *       once the first administrator has been created, the set-up stays
 *       closed, even when no administrator is left later (ER38).</li>
 *   <li>{@link BootstrapStartup#initializeIfRequired} generates a
 *       one-time token on first start, persists it to
 *       {@code ./data/jcustos-vaadin-persistence/bootstrap.token} (owner-only on a
 *       POSIX file system) and prints the path of that file, never the
 *       token, to stdout ({@code FileBootstrapTokenOutput}).
 *       {@code ConsoleBootstrapTokenOutput} would print the token itself,
 *       into every log that collects stdout; it is meant for local
 *       development only (SL100).</li>
 *   <li>{@link InitialAdminBootstrapService} validates the token from
 *       the {@code SetupView} form and creates the admin via the
 *       {@link AdministratorAccountStoreImpl} adapter.</li>
 * </ol>
 *
 * <p>The administrator's password is hashed with
 * {@link ConfiguredHashingService} - the service the bootstrap configured
 * and the user directory verifies with (JS-SEC-134). Hashing it with any
 * other service produced an envelope the directory could not verify, and
 * the administrator the setup created could never log in. The password
 * must pass the {@link PasswordPolicy} a layer registers through
 * {@code META-INF/services/eu.jsentinel.jcustos.bootstrap.PasswordPolicy}
 * (the hardening layer registers its preflight), otherwise
 * {@link #DEFAULT_MIN_PASSWORD_LENGTH} characters. Every later account
 * passes the user directory's account policy
 * ({@link BootstrapBuilder#accountPasswordPolicy()}, SL066) with the same
 * minimum length.
 *
 * <p>Mode, token file and token validity can be overridden with the
 * {@link BootstrapConfigurationLoader} properties
 * ({@code security.bootstrap.mode}, {@code security.bootstrap.token.file},
 * {@code security.bootstrap.token.ttl}) or their environment variables.
 *
 * <p>The token file lives at {@code ./data/jcustos-vaadin-persistence/bootstrap.token} —
 * deleting it together with the administrator rows no longer forces a
 * re-bootstrap (ER38), because the completion record keeps the set-up
 * closed. To re-bootstrap, delete the whole storage directory, or reset
 * the record deliberately with {@code StoreBackedBootstrapStateService.reset()} on
 * {@code JCustosStorageProvider.framework().bootstrapStateStore()}, which is
 * audited as {@code BootstrapStateReset}.
 */
public final class BootstrapWiring {

  public static final BootstrapMode DEFAULT_MODE = BootstrapMode.PERSISTENT_FILE;
  public static final Path DEFAULT_TOKEN_FILE = Path.of("./data/jcustos-vaadin-persistence/bootstrap.token");

  /**
   * Minimum password length when no layer registers a {@link PasswordPolicy}: the floor of
   * every account, {@link BootstrapBuilder#MIN_PASSWORD_LENGTH} (12 since 00.87.00, SL066; 8
   * before), so the first administrator and the accounts the role administration creates
   * follow the same length rule.
   */
  public static final int DEFAULT_MIN_PASSWORD_LENGTH = BootstrapBuilder.MIN_PASSWORD_LENGTH;

  private static volatile BootstrapWiring current;

  private final BootstrapStateService stateService;
  private final InitialAdminBootstrapService bootstrapService;

  private BootstrapWiring(BootstrapStateService stateService,
                          InitialAdminBootstrapService bootstrapService) {
    this.stateService = stateService;
    this.bootstrapService = bootstrapService;
  }

  public BootstrapStateService stateService() {
    return stateService;
  }

  public InitialAdminBootstrapService bootstrapService() {
    return bootstrapService;
  }

  public static BootstrapWiring instance() {
    BootstrapWiring local = current;
    if (local != null) return local;
    synchronized (BootstrapWiring.class) {
      if (current == null) current = build();
      return current;
    }
  }

  private static BootstrapWiring build() {
    BootstrapConfiguration config = new BootstrapConfigurationLoader().load(
        DEFAULT_MODE, DEFAULT_TOKEN_FILE, BootstrapConfiguration.DEFAULT_VALIDITY);
    AdministratorAccountStoreImpl adminStore =
        new AdministratorAccountStoreImpl(UserDirectoryProvider.directory());
    // ER38: the completion record lives in the framework storage, so losing the
    // last administrator does not re-open the set-up at the next start.
    BootstrapStateService state = new BootstrapStateService(
        adminStore, config.mode(), JCustosStorageProvider.framework().bootstrapStateStore(),
        TenantId.DEFAULT, Clock.systemUTC());
    BootstrapTokenStore tokenStore = new FileBootstrapTokenStore(config.tokenFilePath());
    BootstrapTokenOutput output = new FileBootstrapTokenOutput();
    BootstrapStartup.initializeIfRequired(
        state, tokenStore, new BootstrapTokenGenerator(), output, config);
    InitialAdminBootstrapService service = new InitialAdminBootstrapService(
        state, tokenStore, adminStore,
        ConfiguredHashingService.INSTANCE,
        passwordPolicy(),
        // SL005: the lifetime comes from the same configuration as the start-up's
        config, Clock.systemUTC());
    return new BootstrapWiring(state, service);
  }

  /**
   * The policy the first administrator's password must pass: the one a
   * layer registers, otherwise a minimum length.
   */
  public static PasswordPolicy passwordPolicy() {
    return ServiceLoader.load(PasswordPolicy.class).findFirst()
        .orElseGet(() -> new MinimumLengthPasswordPolicy(DEFAULT_MIN_PASSWORD_LENGTH));
  }
}
