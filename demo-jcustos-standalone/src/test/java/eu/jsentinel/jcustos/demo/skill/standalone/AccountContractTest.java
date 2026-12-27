package eu.jsentinel.jcustos.demo.skill.standalone;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy.PasswordPolicyResult;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.PasswordRejected;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.EnumSet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL061 / SL062: {@link UserDirectory#addUser} of the layer-1 directory applies the password
 * policy and creates accounts only. Up to 00.86.00 it took any password ("a", "admin") and
 * replaced an existing account - password and roles - while auditing a {@code UserCreated}.
 * Real {@link InMemoryUserDirectory}, real hashing, the real audit service of the installed stack.
 */
class AccountContractTest {

  private static final String STRONG = "Correct-horse-2026";

  @BeforeAll
  static void install() {
    UserDirectoryProvider.setDirectory(new InMemoryUserDirectory());
    Main.installSecurity();
  }

  @AfterAll
  static void reset() {
    UserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("SL061: a password below the minimum length is refused; nothing is stored or audited")
  void shortPasswordIsRefused() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    long createdBefore = userCreated("sl061-short");

    Result<User, PasswordRejected> result = directory.addUser("sl061-short", "admin",
        new User(10L, "Short", EnumSet.of(AuthorizationRole.ADMIN)));

    assertTrue(result.isFailure(), "a five-character password is refused");
    assertFalse(result.toOptional().isPresent());
    assertTrue(directory.findById(10L).isEmpty());
    assertTrue(directory.storedPasswordHash("sl061-short").isEmpty());
    assertEquals(0L, directory.highestIssuedId(), "a refused account issues no id");
    assertEquals(createdBefore, userCreated("sl061-short"), "no UserCreated for a refused account");
  }

  @Test
  @DisplayName("SL061: the default policy is BootstrapBuilder.accountPasswordPolicy() with twelve code points")
  void defaultPolicyIsTheAccountPolicy() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH, directory.passwordPolicy().minLength().orElseThrow());
    assertTrue(directory.addUser("sl061-eleven", "elevenchars",
        new User(11L, "Eleven", EnumSet.of(AuthorizationRole.USER))).isFailure());
    assertTrue(directory.addUser("sl061-twelve", "twelve-chars",
        new User(12L, "Twelve", EnumSet.of(AuthorizationRole.USER))).isSuccess());
  }

  @Test
  @DisplayName("SL061: a long password is accepted, hashed, verifies and is audited once")
  void strongPasswordIsAccepted() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    long createdBefore = userCreated("sl061-strong");
    User user = new User(20L, "Strong", EnumSet.of(AuthorizationRole.USER));

    Result<User, PasswordRejected> result = directory.addUser("sl061-strong", STRONG, user);

    assertTrue(result.isSuccess());
    assertEquals(user, result.getOrThrow());
    assertTrue(directory.storedPasswordHash("sl061-strong").orElseThrow().startsWith("$pwh$"));
    assertTrue(directory.findByCredentials(new Credentials("sl061-strong", STRONG.toCharArray())).isPresent());
    assertEquals(createdBefore + 1, userCreated("sl061-strong"));
  }

  @Test
  @DisplayName("SL061: the policy given to the constructor is applied and its reason returned")
  void constructorPolicyIsApplied() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory(new MinimumLengthPasswordPolicy(20));
    Result<User, PasswordRejected> refused = directory.addUser("sl061-custom", STRONG,
        new User(30L, "Custom", EnumSet.of(AuthorizationRole.USER)));
    assertTrue(refused.isFailure(), "18 characters are below a minimum of 20");
    String reason = refused.fold(user -> "", PasswordRejected::reason);
    assertFalse(reason.isBlank());
    assertFalse(reason.contains(STRONG), "the reason never names the password: " + reason);
  }

  @Test
  @DisplayName("SL061: a weaker policy given to the constructor does not remove the twelve-code-point floor")
  void constructorPolicyCannotLoosenTheFloor() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory(password -> PasswordPolicyResult.ok());
    assertTrue(directory.addUser("sl061-loose", "elevenchars",
        new User(50L, "Loose", EnumSet.of(AuthorizationRole.USER))).isFailure(),
        "eleven code points are refused although the application's rule takes anything");
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH, directory.passwordPolicy().minLength().orElseThrow());
    assertTrue(directory.addUser("sl061-loose", STRONG,
        new User(51L, "Loose", EnumSet.of(AuthorizationRole.USER))).isSuccess());
    InMemoryUserDirectory stricter = new InMemoryUserDirectory(new MinimumLengthPasswordPolicy(20));
    assertEquals(20, stricter.passwordPolicy().minLength().orElseThrow(), "a stricter rule raises the hint");
  }

  @Test
  @DisplayName("SL061: the char[] overload overwrites the password, accepted or refused")
  void passwordArrayIsZeroed() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    char[] accepted = STRONG.toCharArray();
    char[] refused = "short".toCharArray();
    assertTrue(directory.addUser("sl061-zero-a", accepted,
        new User(40L, "A", EnumSet.of(AuthorizationRole.USER))).isSuccess());
    assertTrue(directory.addUser("sl061-zero-b", refused,
        new User(41L, "B", EnumSet.of(AuthorizationRole.USER))).isFailure());
    char[] zeroA = new char[accepted.length];
    char[] zeroB = new char[refused.length];
    Arrays.fill(zeroA, '\0');
    Arrays.fill(zeroB, '\0');
    assertArrayEquals(zeroA, accepted);
    assertArrayEquals(zeroB, refused);
  }

  @Test
  @DisplayName("SL062: an existing user name is refused; password and roles stay, no UserCreated")
  void existingNameIsRefused() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    User original = new User(50L, "Original", EnumSet.of(AuthorizationRole.USER));
    directory.addUser("sl062-name", STRONG, original);
    long createdBefore = userCreated("sl062-name");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> directory.addUser("sl062-name", "Attacker-pass-2026",
            new User(51L, "Takeover", EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER))));

    assertTrue(refused.getMessage().contains("already exists"), refused.getMessage());
    assertTrue(directory.findByCredentials(new Credentials("sl062-name", STRONG.toCharArray())).isPresent(),
        "the original password still works");
    assertTrue(directory.findByCredentials(new Credentials("sl062-name", "Attacker-pass-2026".toCharArray())).isEmpty());
    assertEquals(original, directory.findById(50L).orElseThrow());
    assertTrue(directory.findById(51L).isEmpty());
    assertFalse(directory.hasAnyAdministrator(), "no ADMIN role came in through the replacement");
    assertEquals(createdBefore, userCreated("sl062-name"));
  }

  @Test
  @DisplayName("SL062: an id in use, below the mark or of a deleted account is refused")
  void usedIdIsRefused() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    directory.addUser("sl062-first", STRONG, new User(60L, "First", EnumSet.of(AuthorizationRole.USER)));
    directory.addUser("sl062-second", STRONG, new User(70L, "Second", EnumSet.of(AuthorizationRole.USER)));
    assertEquals(70L, directory.highestIssuedId());

    assertThrows(IllegalStateException.class, () -> directory.addUser("sl062-same-id", STRONG,
        new User(60L, "Same id", EnumSet.of(AuthorizationRole.ADMIN))));
    assertThrows(IllegalStateException.class, () -> directory.addUser("sl062-lower-id", STRONG,
        new User(65L, "Lower id", EnumSet.of(AuthorizationRole.ADMIN))));
    directory.deleteUser(70L);
    assertThrows(IllegalStateException.class, () -> directory.addUser("sl062-reused-id", STRONG,
        new User(70L, "Reused id", EnumSet.of(AuthorizationRole.ADMIN))),
        "the id of a deleted account does not come back");
    assertEquals(new User(60L, "First", EnumSet.of(AuthorizationRole.USER)),
        directory.findById(60L).orElseThrow());
    assertTrue(directory.addUser("sl062-next", STRONG,
        new User(71L, "Next", EnumSet.of(AuthorizationRole.USER))).isSuccess());
  }

  @Test
  @DisplayName("SL062: registerWithHashedPassword refuses an existing name and a used id as well")
  void registerWithHashedPasswordRefusesTheSame() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    directory.addUser("sl062-hashed", STRONG, new User(80L, "Hashed", EnumSet.of(AuthorizationRole.USER)));
    String hash = directory.hashingService().hash("Other-pass-2026".toCharArray()).encodedHash();
    assertThrows(IllegalStateException.class, () -> directory.registerWithHashedPassword("sl062-hashed",
        hash, new User(81L, "Again", EnumSet.of(AuthorizationRole.ADMIN))));
    assertThrows(IllegalStateException.class, () -> directory.registerWithHashedPassword("sl062-other",
        hash, new User(80L, "Same id", EnumSet.of(AuthorizationRole.ADMIN))));
    assertTrue(directory.findByCredentials(new Credentials("sl062-hashed", STRONG.toCharArray())).isPresent());
  }

  @Test
  @DisplayName("JS-SEC-137: the development seed still stores its fixed-password accounts")
  void seedStillWorks() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    directory.seedInsecureDemoAccounts();
    assertTrue(directory.findByCredentials(new Credentials("admin", "admin".toCharArray())).isPresent());
    assertTrue(directory.findByCredentials(new Credentials("user", "user".toCharArray())).isPresent());
  }

  private static long userCreated(String username) {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.ofType(UserCreated.class))
        .stream().filter(event -> username.equals(((UserCreated) event).username())).count();
  }
}
