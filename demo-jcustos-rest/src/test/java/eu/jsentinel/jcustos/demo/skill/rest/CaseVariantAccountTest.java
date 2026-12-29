package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;

import static com.svenruppert.dependencies.core.net.HttpStatus.CONFLICT;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC113 (JS-SEC-123, CWE-178): the reference directory and the default login throttle agree
 * on which spellings of a user name are one account. Until 00.86.00 the directory compared
 * names exactly while the throttle counted per canonical name: a second account {@code Alice}
 * next to {@code alice} shared the failure counter of {@code alice}, and every sign-in of its
 * owner reset that counter, so a guesser never reached the lockout. Checked against the real
 * {@link InMemoryUserDirectory} and end to end over the real JDK {@code HttpServer} on
 * loopback.
 */
@DisplayName("SC113 - one account per canonical name")
class CaseVariantAccountTest {

  private static final String ADMIN = "admin";
  private static final String ADMIN_PASSWORD = "admin";
  private static final String ALICE_PASSWORD = "Alice-pass-2026";
  private static final String FULL_WIDTH_ALICE = "ａｌｉｃｅ";

  private RestServer server;
  private DemoHttp http;
  private LoginAttemptPolicy previousPolicy;

  @BeforeEach
  void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    previousPolicy = JCustosServiceResolver.loginAttemptPolicy();
    // the default throttle: SubjectKeyCanonicalizer.defaults(), five failures per account
    JCustosServiceResolver.setLoginAttemptPolicy(new InMemoryLoginAttemptPolicy());
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(directory);
    server = RestServer.start(0);
    directory.seedInsecureDemoAccounts();
    http = new DemoHttp(server.port());
  }

  @AfterEach
  void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    AuthHandler.useLoginRateLimit(null);
    JCustosServiceResolver.setLoginAttemptPolicy(previousPolicy);
  }

  @Test
  @DisplayName("every spelling with the same canonical form is refused as USERNAME_TAKEN")
  void caseWidthAndSpaceVariantsAreTaken() {
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    User alice = dir.createUser("alice", ALICE_PASSWORD, "Alice",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();

    for (String variant : List.of("Alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertEquals(UserDirectoryError.USERNAME_TAKEN, errorOf(dir.createUser(variant,
          "Other-pass-2026", "Other", EnumSet.of(AuthorizationRole.ADMIN))), variant);
      assertEquals(UserDirectoryError.USERNAME_TAKEN, errorOf(dir.addUser(variant,
          "Other-pass-2026", new User(4711L, "Other", EnumSet.of(AuthorizationRole.ADMIN)))),
          variant);
    }
    assertThrows(IllegalStateException.class, () -> dir.registerWithHashedPassword("ALICE",
        "irrelevant", new User(4712L, "Other", EnumSet.of(AuthorizationRole.ADMIN))));
    assertEquals(List.of(alice), dir.all().toList(), "no second account was created");
  }

  @Test
  @DisplayName("every spelling with the same canonical form signs in to the one account")
  void everySpellingFindsTheAccount() {
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    User alice = dir.createUser("Alice", ALICE_PASSWORD, "Alice",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();

    for (String variant : List.of("Alice", "alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertEquals(alice, dir.findByCredentials(new Credentials(variant, ALICE_PASSWORD))
          .orElseThrow(), variant);
      assertTrue(dir.storedPasswordHash(variant).isPresent(), variant);
    }
    assertTrue(dir.findByCredentials(new Credentials("alice", "Wrong-pass-2026")).isEmpty());
  }

  @Test
  @DisplayName("the directory's canonical keys are the throttle's keys")
  void directoryKeysMatchTheThrottle() {
    SubjectKeyCanonicalizer throttle = SubjectKeyCanonicalizer.defaults();
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults(),
        throttle);
    dir.createUser("bob", "Bob-pass-2026", "Bob", EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    dir.createUser("carol", "Carol-pass-2026", "Carol", EnumSet.of(AuthorizationRole.USER))
        .getOrThrow();
    for (String variant : List.of("BOB", "Bob ", "ｂｏｂ")) {
      assertEquals(throttle.canonicalize("bob"), throttle.canonicalize(variant));
      assertTrue(dir.addUser(variant, "Other-pass-2026",
          new User(99L, "Other", EnumSet.of(AuthorizationRole.USER))).isFailure(), variant);
    }
    assertEquals(2, dir.all().count());
  }

  @Test
  @DisplayName("POST /api/users with Alice next to alice answers 409; ALICE signs in to alice")
  void caseVariantIsRefusedOverHttp() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long alice = http.createUser(admin, "alice", ALICE_PASSWORD, "USER");

    DemoHttp.Response twin = http.post("/api/users",
        "{\"username\":\"Alice\",\"password\":\"Twin-pass-2026\",\"role\":\"USER\"}", admin);
    assertEquals(CONFLICT.code(), twin.status(), twin.body());
    assertEquals("{\"error\":\"user already exists\"}", twin.body());

    String token = http.login("ALICE", ALICE_PASSWORD);
    assertTrue(http.get("/api/whoami", token).body().contains("\"id\":\"" + alice + "\""),
        "ALICE is the account alice");
    assertEquals(UNAUTHORIZED.code(), loginStatus("Alice", "Twin-pass-2026"),
        "the refused twin's password was not stored");
  }

  @Test
  @DisplayName("failures under any spelling lock the account; a correct password does not lift it")
  void failuresOfAllSpellingsCountTogether() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    http.createUser(admin, "alice", ALICE_PASSWORD, "USER");

    for (String variant : List.of("alice", "Alice", "ALICE", "aLiCe", "alicE")) {
      assertEquals(UNAUTHORIZED.code(), loginStatus(variant, "Wrong-pass-2026"), variant);
    }
    assertEquals(TOO_MANY_REQUESTS.code(), loginStatus("Alice", ALICE_PASSWORD),
        "five failures lock the account in every spelling");
    assertEquals(TOO_MANY_REQUESTS.code(), loginStatus("alice", ALICE_PASSWORD));
    assertEquals(OK.code(), loginStatus(ADMIN, ADMIN_PASSWORD), "other accounts stay open");
  }

  private int loginStatus(String username, String password) throws Exception {
    return http.post("/api/auth/login",
        "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}", null).status();
  }

  private static UserDirectoryError errorOf(Result<User, UserDirectoryError> result) {
    return result.fold(user -> null, error -> error);
  }
}
