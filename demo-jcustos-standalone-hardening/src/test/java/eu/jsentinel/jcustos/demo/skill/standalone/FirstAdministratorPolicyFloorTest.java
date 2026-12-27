package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.CreateInitialAdminCommand;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InitialAdminCreationResult;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy.PasswordPolicyResult;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.standalone.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL061 (JS-SEC-134): a password policy given to the user directory goes on top of the account
 * policy and never replaces it. The first administrator keeps the twelve-code-point floor and the
 * {@link PasswordPreflight} - its block list and breach check - whatever rule the application
 * passes to the directory's constructor, and whatever policy a directory answers. Before the fix
 * the first-administrator bootstrap took {@code directory.passwordPolicy()} as it was, so a
 * directory built with an own rule dropped the preflight for the most privileged account. Real
 * bootstrap chain, real directory, real Eclipse-Store framework storage in a temporary directory.
 */
@DisplayName("SL061 — an application rule cannot remove the floor or the preflight of the first administrator")
class FirstAdministratorPolicyFloorTest {

  private static final PasswordHashingService HASHING = PasswordHashingServices.defaults();
  private static final String ADMIN = "floor-admin";
  private static final String LISTED = "administrator";
  private static final String SHORT = "Short-1";
  private static final String STRONG = "Floor-admin-pass-2026";
  /** An application rule that takes every password. */
  private static final PasswordPolicy TAKES_ANYTHING = password -> PasswordPolicyResult.ok();

  private JCustosStoragePair storage;

  /** No HaveIBeenPwned calls from tests; the local block list stays active. */
  @BeforeAll
  static void offlinePreflight() {
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
  }

  @AfterAll
  static void restorePreflight() {
    PasswordPreflight.useOnlineChecker(null);
  }

  @AfterEach
  void tearDown() {
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    if (storage != null) {
      storage.close();
    }
  }

  @Test
  @DisplayName("a directory built with a rule that takes anything still refuses 'administrator' as first administrator")
  void constructorRuleKeepsThePreflight(@TempDir Path storageDir) {
    PersistentUserDirectory directory =
        new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(), HASHING, TAKES_ANYTHING);
    Bootstrap bootstrap = bootstrap(storageDir, directory);

    assertRefused(bootstrap.create(LISTED), PasswordPreflight.REJECTION_REASON);
    assertRefused(bootstrap.create(SHORT), null);
    assertFalse(directory.hasAnyAdministrator(), "no administrator was created");
    assertTrue(directory.addUser("listed-user", LISTED,
        new User(5L, "Listed", EnumSet.of(AuthorizationRole.USER))).isFailure(),
        "addUser refuses the listed password as well");

    assertInstanceOf(InitialAdminCreationResult.Created.class, bootstrap.create(STRONG));
    assertTrue(directory.hasAnyAdministrator());
  }

  @Test
  @DisplayName("a stricter rule given to the directory applies to the first administrator on top of the preflight")
  void stricterRuleIsAdded(@TempDir Path storageDir) {
    PersistentUserDirectory directory = new PersistentUserDirectory(
        new InMemoryUserDirectoryPersistence(), HASHING, new MinimumLengthPasswordPolicy(24));
    Bootstrap bootstrap = bootstrap(storageDir, directory);

    assertRefused(bootstrap.create(STRONG), null);
    assertRefused(bootstrap.create(LISTED), null);
    assertEquals(24, directory.passwordPolicy().minLength().orElseThrow());
    assertInstanceOf(InitialAdminCreationResult.Created.class,
        bootstrap.create(STRONG + "-longer"));
  }

  @Test
  @DisplayName("a directory that answers a policy taking anything cannot lower the bar for the first administrator")
  void weakDirectoryPolicyIsFloored(@TempDir Path storageDir) {
    PersistentUserDirectory real = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(), HASHING);
    UserDirectory weak = answeringPolicy(real, TAKES_ANYTHING);
    Bootstrap bootstrap = bootstrap(storageDir, weak);

    assertRefused(bootstrap.create(LISTED), PasswordPreflight.REJECTION_REASON);
    assertRefused(bootstrap.create(SHORT), null);
    assertFalse(real.hasAnyAdministrator());
    assertInstanceOf(InitialAdminCreationResult.Created.class, bootstrap.create(STRONG));
  }

  private Bootstrap bootstrap(Path storageDir, UserDirectory directory) {
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    UserDirectoryProvider.setDirectory(directory);
    AtomicReference<String> token = new AtomicReference<>();
    BootstrapWiring wiring = BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (bootstrapToken, configuration) -> token.set(bootstrapToken.value()));
    BootstrapWiring.setInstance(wiring);
    return password -> wiring.bootstrapService().createInitialAdmin(new CreateInitialAdminCommand(
        token.get(), ADMIN, password.toCharArray(), "Floor Admin", null, null));
  }

  private static void assertRefused(InitialAdminCreationResult result, String expectedReason) {
    InitialAdminCreationResult.PasswordPolicyViolation violation =
        assertInstanceOf(InitialAdminCreationResult.PasswordPolicyViolation.class, result);
    if (expectedReason != null) {
      assertEquals(expectedReason, violation.reason());
    }
  }

  /** {@code delegate} in everything but {@link UserDirectory#passwordPolicy()} - a JDK dynamic proxy. */
  private static UserDirectory answeringPolicy(UserDirectory delegate, PasswordPolicy policy) {
    return (UserDirectory) Proxy.newProxyInstance(UserDirectory.class.getClassLoader(),
        new Class<?>[] {UserDirectory.class}, (proxy, method, args) -> {
          if (method.getName().equals("passwordPolicy") && method.getParameterCount() == 0) {
            return policy;
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }

  /** The bootstrap of one test: creates the first administrator with a password. */
  @FunctionalInterface
  private interface Bootstrap {
    InitialAdminCreationResult create(String password);
  }
}
