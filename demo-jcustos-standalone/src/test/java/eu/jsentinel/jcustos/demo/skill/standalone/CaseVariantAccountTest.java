package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC113 (JS-SEC-123, CWE-178): the reference directory and the default login throttle agree
 * on which spellings of a user name are one account ({@code SubjectKeyCanonicalizer.defaults()}:
 * NFKC, lower case, trimmed). Until 00.86.00 the directory compared names exactly, so
 * {@code Alice} could be created next to {@code alice}, shared its failure counter and reset it
 * with every sign-in of its own. Real directory, real hashing pipeline.
 */
@DisplayName("SC113 - one account per canonical name")
class CaseVariantAccountTest {

  private static final String ALICE_PASSWORD = "Alice-pass-2026";
  private static final String FULL_WIDTH_ALICE = "\uFF41\uFF4C\uFF49\uFF43\uFF45";

  @Test
  @DisplayName("a name whose canonical form is in use is refused")
  void caseVariantIsRefused() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    User alice = create(directory, "alice", ALICE_PASSWORD);

    for (String variant : List.of("Alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertTrue(refused(directory, variant, "Twin-pass-2026"), variant);
      assertThrows(IllegalStateException.class, () -> directory.registerWithHashedPassword(
          variant, "irrelevant", new User(4711L, "Twin", EnumSet.of(AuthorizationRole.ADMIN))),
          variant);
      assertTrue(signIn(directory, variant, "Twin-pass-2026").isEmpty(), variant);
    }
    assertEquals(List.of(alice), directory.all().toList(), "no second account was created");
  }

  @Test
  @DisplayName("every spelling with the same canonical form signs in to the one account")
  void everySpellingSignsIn() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    User alice = create(directory, "Alice", ALICE_PASSWORD);

    for (String variant : List.of("Alice", "alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertEquals(Optional.of(alice), signIn(directory, variant, ALICE_PASSWORD), variant);
    }
    assertTrue(signIn(directory, "alice", "Wrong-pass-2026").isEmpty());
  }

  private static User create(InMemoryUserDirectory directory, String name, String password) {
    User user = new User(directory.highestIssuedId() + 1, name, EnumSet.of(AuthorizationRole.USER));
    return directory.addUser(name, password.toCharArray(), user, null).getOrThrow();
  }

  /** A taken name is refused with an exception before the password is looked at (SL062). */
  private static boolean refused(InMemoryUserDirectory directory, String name, String password) {
    User twin = new User(directory.highestIssuedId() + 1, "Twin",
        EnumSet.of(AuthorizationRole.ADMIN));
    try {
      return directory.addUser(name, password.toCharArray(), twin, null).isFailure();
    } catch (IllegalStateException taken) {
      return true;
    }
  }

  private static Optional<User> signIn(InMemoryUserDirectory directory, String name,
                                       String password) {
    return directory.findByCredentials(new Credentials(name, password.toCharArray()));
  }
}
