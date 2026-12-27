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

import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.app.TestDirectories;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.EnumSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL064 (CWE-521): {@link InMemoryDemoUserDirectory#createUser} runs the setup's password chain
 * ({@link DemoPasswordPreflight}) - a weak password, a known-bad one, one that contains the user
 * name or display name, and one under the minimum length create no account, write no event and
 * answer {@link UserDirectoryError#PASSWORD_REJECTED}; a strong password creates an account that
 * signs in. The username check comes first, so a taken name stays {@code USERNAME_TAKEN}. Real
 * directory, real hashing. No mocks.
 */
@DisplayName("SL064 - createUser applies the setup's password chain")
class InMemoryDemoUserDirectoryPasswordPolicyTest {

  private static final SubjectId ADMIN = SubjectId.of("1");
  private static final String STRONG_PASSWORD = "Quill-Harbour-7392";

  private RecordingAuditSink audit;
  private InMemoryDemoUserDirectory directory;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    directory = TestDirectories.withDemoAccounts(PasswordHashingServices.defaults());
    audit.clear();
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  @ParameterizedTest(name = "\"{0}\" is rejected")
  @ValueSource(strings = {"x", "seven77", "password123", "second", "abcdefgh",
      "carol-Quill-Harbour", "Margarethe-Quill-7392"})
  @DisplayName("a weak password creates nothing and answers PASSWORD_REJECTED")
  void weakPasswordCreatesNothing(String password) {
    var result = directory.createUser("carol", password, "Margarethe",
        EnumSet.of(AuthorizationRole.USER, AuthorizationRole.ADMIN), ADMIN);

    assertTrue(result.isFailure());
    assertEquals(UserDirectoryError.PASSWORD_REJECTED, result.fold(ok -> null, error -> error));
    assertTrue(directory.findByCredentials(new Credentials("carol", password)).isEmpty());
    assertTrue(audit.events().isEmpty(), audit.events().toString());
  }

  @Test
  @DisplayName("a strong password creates the account, and it signs in")
  void strongPasswordCreatesAccount() {
    var result = directory.createUser("carol", STRONG_PASSWORD, "Carol",
        EnumSet.of(AuthorizationRole.USER), ADMIN);

    assertTrue(result.isSuccess());
    assertTrue(directory.findByCredentials(new Credentials("carol", STRONG_PASSWORD)).isPresent());
    assertEquals(1, audit.events().stream().filter(UserCreated.class::isInstance).count());
  }

  @Test
  @DisplayName("a taken username stays USERNAME_TAKEN, whatever the password")
  void takenUsernameIsCheckedFirst() {
    assertEquals(UserDirectoryError.USERNAME_TAKEN, directory.createUser("user", "x", "Someone",
        EnumSet.of(AuthorizationRole.USER), ADMIN).fold(ok -> null, error -> error));
  }

  @Test
  @DisplayName("the preflight never quotes the password and never names the block list")
  void refusalNeverQuotesThePassword() {
    for (String password : new String[] {"password123", "administrator", "x"}) {
      String message = DemoPasswordPreflight.check("carol", null, null, password)
          .fold(ok -> null, error -> error).message();
      assertFalse(message.contains(password), message);
      assertTrue(message.startsWith("Password rejected"), message);
    }
    assertEquals(DemoPasswordPreflight.COMPROMISED_MESSAGE,
        DemoPasswordPreflight.check("carol", null, null, "administrator")
            .fold(ok -> null, error -> error).message());
  }
}
