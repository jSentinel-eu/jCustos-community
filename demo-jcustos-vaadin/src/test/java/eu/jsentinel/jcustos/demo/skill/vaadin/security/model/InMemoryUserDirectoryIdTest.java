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
package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF10 (CWE-694): the directory issues user ids and never issues one twice. The authorisation
 * service resolves a session's roles through the id the session holds, so an id that came back
 * for a new account would hand that account's roles to a session the deletion of the old account
 * missed. Real directory, real hashing pipeline; no mocks.
 */
@DisplayName("RF10 — InMemoryUserDirectory never issues a user id twice")
class InMemoryUserDirectoryIdTest {

  private static final String PASSWORD = "Glacier-Lantern-Orbit-42";
  private static final Set<AuthorizationRole> USER = Set.of(AuthorizationRole.USER);
  private static final Set<AuthorizationRole> ADMIN =
      Set.of(AuthorizationRole.ADMIN, AuthorizationRole.USER);

  private InMemoryUserDirectory directory;

  @BeforeEach
  void setUp() {
    directory = new InMemoryUserDirectory(ConfiguredHashingService.INSTANCE, false);
  }

  @Test
  @DisplayName("deleting the account with the highest id does not release the id")
  void deletedHighestIdIsNotReissued() {
    User admin = create("admin", ADMIN);
    User bob = create("bob", USER);
    User carol = create("carol", USER);
    assertEquals(List.of(1L, 2L, 3L), List.of(admin.id(), bob.id(), carol.id()));

    directory.deleteUser(carol.id());
    User dave = create("dave", ADMIN);

    assertEquals(4L, dave.id(), "the next id lies above Carol's, although she is deleted");
    assertEquals(Optional.empty(), directory.findById(carol.id()),
        "Carol's id resolves to no account - a session left over from her has no role");

    directory.deleteUser(dave.id());
    directory.deleteUser(bob.id());
    assertTrue(create("erin", USER).id() > dave.id(), "every id ever issued stays used");
    assertEquals(5L, directory.highestIssuedId());
  }

  @Test
  @DisplayName("a caller-chosen id that is in use or was issued before is refused, nothing is written")
  void reusedCallerChosenIdIsRefused() {
    create("admin", ADMIN);
    User carol = create("carol", USER);
    directory.deleteUser(carol.id());

    User impostor = new User(carol.id(), "Mallory", EnumSet.copyOf(ADMIN));
    assertThrows(IllegalStateException.class,
        () -> directory.addUser("mallory", PASSWORD, impostor), "the deleted account's id");
    assertThrows(IllegalStateException.class,
        () -> directory.registerWithHashedPassword("mallory", "irrelevant", impostor),
        "the deleted account's id, also without hashing");
    assertThrows(IllegalStateException.class,
        () -> directory.addUser("mallory", PASSWORD, new User(1L, "Mallory", EnumSet.copyOf(ADMIN))),
        "an id in use");

    assertEquals(Optional.empty(), directory.findById(carol.id()), "nothing was written");
    assertEquals(1L, directory.all().count());
    assertEquals(carol.id(), directory.highestIssuedId());
  }

  @Test
  @DisplayName("a caller-chosen id above the mark is taken and raises it")
  void callerChosenIdRaisesTheMark() {
    directory.addUser("admin", PASSWORD, new User(41L, "Admin", EnumSet.copyOf(ADMIN)));

    assertEquals(42L, create("bob", USER).id());
  }

  @Test
  @DisplayName("a taken user name is refused and the existing account stays as it is")
  void takenUsernameIsRefused() {
    User admin = create("admin", ADMIN);

    Result<User, UserDirectoryError> again =
        directory.createUser("admin", "another-pass-5678", "Impostor", USER);

    assertEquals(Optional.of(UserDirectoryError.USERNAME_TAKEN),
        again.fold(user -> Optional.empty(), Optional::of));
    assertEquals(Optional.of(admin), directory.findById(admin.id()));
    assertEquals(Optional.of(admin),
        directory.findByCredentials(new Credentials("admin", PASSWORD)), "the password stays");
    assertEquals(admin.id(), directory.highestIssuedId(), "a refused account issues no id");
    assertThrows(IllegalStateException.class,
        () -> directory.addUser("admin", PASSWORD, new User(9L, "Impostor", EnumSet.copyOf(USER))));
  }

  private User create(String username, Set<AuthorizationRole> roles) {
    return directory.createUser(username, PASSWORD, username, roles).getOrThrow();
  }
}
