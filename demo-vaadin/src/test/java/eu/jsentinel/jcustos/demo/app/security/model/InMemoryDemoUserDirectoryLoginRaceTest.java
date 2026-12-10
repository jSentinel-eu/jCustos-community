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
package eu.jsentinel.jcustos.demo.app.security.model;

import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.demo.app.InterleavingHashingService;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * SB40 (CWE-367, CWE-362): a login verifies the password against the entry it read before the
 * key derivation, but returns and rehashes the account as the directory holds it after the
 * derivation. An administrator deletes the account or revokes a role while the derivation runs
 * ({@link InterleavingHashingService}, real hashing pipeline). Before the fix the login returned
 * the copy read before the derivation and, for an outdated hash, wrote that copy back, without
 * holding the lock of the mutators: the deleted account and the revoked role came back.
 *
 * <p>The stored hash is not visible from outside; the hash a later login verifies against is.
 */
@DisplayName("SB40 — InMemoryDemoUserDirectory: a concurrent deletion or revocation wins over the running login")
class InMemoryDemoUserDirectoryLoginRaceTest {

  private static final long MALLORY_ID = 7L;
  private static final String MALLORY = "mallory";
  private static final String PASSWORD = "mallory-pass-1234";
  private static final MyUser MALLORY_ADMIN = new MyUser(MALLORY_ID, "Mallory",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final Set<AuthorizationRole> USER_ONLY = Set.of(AuthorizationRole.USER);
  /**
   * A second administrator: the directory refuses to delete its last administrator or to revoke
   * that role from it (SB38-B), so Mallory must not be the only one.
   */
  private static final MyUser ROOT_ADMIN = new MyUser(1L, "Root",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));

  /** PBKDF2 at the minimum iterations under policy version 1: what an older release stored. */
  private static final PasswordHashingService LEGACY =
      PasswordHashingServices.defaults(pbkdf2Policy(1, Pbkdf2Defaults.MIN_ITERATIONS));
  /** The policy the directory runs with now: version 2, the default iterations. */
  private static final PasswordHashingService CURRENT =
      PasswordHashingServices.defaults(pbkdf2Policy(2, Pbkdf2Defaults.DEFAULT_ITERATIONS));

  private InterleavingHashingService hashing;
  private InMemoryDemoUserDirectory directory;

  @BeforeEach
  void setUp() {
    hashing = new InterleavingHashingService(CURRENT);
    directory = new InMemoryDemoUserDirectory(hashing, false);
    directory.registerWithHashedPassword("root",
        CURRENT.hash("root-pass-1234".toCharArray()).encodedHash(), ROOT_ADMIN);
  }

  @Test
  @DisplayName("without interference: one derivation, the user, and the outdated hash upgraded")
  void baseline() {
    String legacy = registerWithOutdatedHash();

    Optional<MyUser> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

    assertEquals(Optional.of(MALLORY_ADMIN), login);
    assertEquals(1, hashing.verifications(), "one key derivation per findByCredentials");
    assertUpgraded(legacy);
  }

  @Test
  @DisplayName("deleted during the derivation, outdated hash: the login fails and the account stays deleted")
  void deleteDuringTheDerivation() {
    registerWithOutdatedHash();
    hashing.duringNextVerification(() -> directory.deleteUser(MALLORY_ID));

    Optional<MyUser> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

    assertEquals(Optional.empty(), login, "a deleted account must not log in");
    assertEquals(List.of(ROOT_ADMIN), directory.all().toList(), "the account must not come back");
    assertEquals(Optional.empty(), directory.findById(MALLORY_ID));
    assertEquals(Optional.empty(), directory.findByCredentials(new Credentials(MALLORY, PASSWORD)),
        "nor log in later");
  }

  @Test
  @DisplayName("ADMIN revoked during the derivation, outdated hash: the login gets USER only, the hash is upgraded on the current record")
  void revokeDuringTheDerivationWithOutdatedHash() {
    String legacy = registerWithOutdatedHash();
    hashing.duringNextVerification(
        () -> directory.revokeRole(MALLORY_ID, AuthorizationRole.ADMIN));

    Optional<MyUser> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

    assertEquals(Optional.of(USER_ONLY), login.map(MyUser::roles).map(Set::copyOf),
        "the login must get the roles the directory holds after the revocation");
    assertEquals(List.of(USER_ONLY), directory.all().filter(u -> u.id() == MALLORY_ID)
            .map(u -> Set.copyOf(u.roles())).toList(),
        "the user-name index must keep the revocation");
    assertEquals(Optional.of(USER_ONLY),
        directory.findById(MALLORY_ID).map(u -> Set.copyOf(u.roles())));
    assertEquals(List.of(ROOT_ADMIN), directory.all()
            .filter(u -> u.roles().contains(AuthorizationRole.ADMIN)).toList(),
        "only the second administrator is left");
    assertUpgraded(legacy);
  }

  @Test
  @DisplayName("ADMIN revoked during the derivation, current hash: the login gets USER only and writes nothing")
  void revokeDuringTheDerivationWithCurrentHash() {
    directory.addUser(MALLORY, PASSWORD, MALLORY_ADMIN);
    directory.findByCredentials(new Credentials(MALLORY, PASSWORD));
    String hashBefore = hashing.lastVerifiedHash();
    int hashesBefore = hashing.hashes();
    hashing.duringNextVerification(
        () -> directory.revokeRole(MALLORY_ID, AuthorizationRole.ADMIN));

    Optional<MyUser> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

    assertEquals(Optional.of(USER_ONLY), login.map(MyUser::roles).map(Set::copyOf));
    assertEquals(hashesBefore, hashing.hashes(), "no new hash computed");
    directory.findByCredentials(new Credentials(MALLORY, PASSWORD));
    assertEquals(hashBefore, hashing.lastVerifiedHash(), "the stored hash is unchanged");
  }

  @Test
  @DisplayName("deleted and created again under the same name during the derivation: the login fails, the new account stays as it is")
  void recreatedDuringTheDerivation() {
    registerWithOutdatedHash();
    MyUser successor = new MyUser(8L, "Mallory II", EnumSet.of(AuthorizationRole.USER));
    hashing.duringNextVerification(() -> {
      directory.deleteUser(MALLORY_ID);
      directory.addUser(MALLORY, "another-pass-5678", successor);
    });

    Optional<MyUser> login = directory.findByCredentials(new Credentials(MALLORY, PASSWORD));

    assertEquals(Optional.empty(), login,
        "the password was checked against the old account, not against its successor");
    assertEquals(Optional.empty(), directory.findById(MALLORY_ID));
    assertEquals(Optional.of(successor), directory.findById(8L));
    assertEquals(Optional.of(successor),
        directory.findByCredentials(new Credentials(MALLORY, "another-pass-5678")),
        "the successor's password is untouched");
    assertEquals(Optional.empty(),
        directory.findByCredentials(new Credentials(MALLORY, PASSWORD)));
  }

  /** Mallory, an administrator, with a hash the current policy calls outdated. */
  private String registerWithOutdatedHash() {
    String legacy = LEGACY.hash(PASSWORD.toCharArray()).encodedHash();
    assertInstanceOf(RehashDecision.Required.class, CURRENT.needsRehash(legacy),
        "precondition: the stored hash is outdated");
    directory.registerWithHashedPassword(MALLORY, legacy, MALLORY_ADMIN);
    return legacy;
  }

  /** The next login verifies against an upgraded hash. */
  private void assertUpgraded(String legacy) {
    assertEquals(directory.findById(MALLORY_ID),
        directory.findByCredentials(new Credentials(MALLORY, PASSWORD)), "the account still logs in");
    String stored = hashing.lastVerifiedHash();
    assertNotEquals(legacy, stored, "the outdated hash must have been replaced");
    assertFalse(CURRENT.needsRehash(stored) instanceof RehashDecision.Required,
        "the new hash follows the current policy: " + stored);
  }

  /** A PBKDF2 policy with the given version and iteration count. */
  private static PasswordHashPolicy pbkdf2Policy(int version, int iterations) {
    Map<String, String> defaults = new LinkedHashMap<>(Pbkdf2Defaults.defaultParameters());
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(version)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.minimumParameters())
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters())
        .build();
  }
}
