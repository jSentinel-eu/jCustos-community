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
package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import com.vaadin.browserless.BrowserlessTest;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL065 (JS-SEC-137, CWE-798, CWE-1188): the development switch
 * {@value InMemoryUserDirectory#INSECURE_DEMO_ACCOUNTS_PROPERTY} creates {@code admin/admin} and
 * {@code user/user} only when the bootstrap runs in {@code DEVELOPMENT}; an application rendered
 * with {@code productionDefaults} or {@code strictDefaults} refuses to start while the switch is
 * set, and no account with a publicly known password exists. The demo's real listener, directory
 * and provider; the switch is set per test and cleared afterwards.
 */
@DisplayName("SL065 - the demo accounts of the Vaadin skill exist only in DEVELOPMENT")
class InsecureDemoAccountsModeBrowserlessTest extends BrowserlessTest {

  private static final String SWITCH = InMemoryUserDirectory.INSECURE_DEMO_ACCOUNTS_PROPERTY;

  @BeforeEach
  void setUp() {
    System.clearProperty(SWITCH);
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void tearDown() {
    System.clearProperty(SWITCH);
    JCustosServiceResolver.resetAll();
    UserDirectoryProvider.reset();
  }

  private static Optional<User> login(String username, String password) {
    return UserDirectoryProvider.directory().findByCredentials(new Credentials(username, password));
  }

  private static void assertNoDemoAccount() {
    assertTrue(login("admin", "admin").isEmpty(), "admin/admin must not exist");
    assertTrue(login("user", "user").isEmpty(), "user/user must not exist");
  }

  @Test
  @DisplayName("switch set, productionDefaults: the start is refused and no demo account exists")
  void productionRefusesTheSwitch() {
    System.setProperty(SWITCH, "true");
    UserDirectoryProvider.reset();

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosBootstrapInitListener.install(VaadinJCustosStarter.productionDefaults()));

    assertTrue(refused.getMessage().contains(SWITCH), refused.getMessage());
    assertTrue(refused.getMessage().contains("PRODUCTION"), refused.getMessage());
    assertNoDemoAccount();
  }

  @Test
  @DisplayName("switch set, strictDefaults: the start is refused and no demo account exists")
  void strictRefusesTheSwitch() {
    System.setProperty(SWITCH, "true");
    UserDirectoryProvider.reset();

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosBootstrapInitListener.install(VaadinJCustosStarter.strictDefaults()));

    assertTrue(refused.getMessage().contains("STRICT"), refused.getMessage());
    assertNoDemoAccount();
  }

  @Test
  @DisplayName("the directory the provider creates is empty even with the switch set")
  void providerDirectoryStartsEmpty() {
    System.setProperty(SWITCH, "true");
    UserDirectoryProvider.reset();

    assertEquals(0L, UserDirectoryProvider.directory().all().count(),
        "the accounts are seeded by the listener after the mode check, never on construction");
  }

  @Test
  @DisplayName("switch set, developmentDefaults: admin/admin and user/user can sign in")
  void developmentSeedsTheAccounts() {
    System.setProperty(SWITCH, "true");
    UserDirectoryProvider.reset();

    JCustosBootstrapInitListener.install(VaadinJCustosStarter.developmentDefaults());

    User admin = login("admin", "admin").orElseThrow();
    assertEquals(Set.of(AuthorizationRole.ADMIN, AuthorizationRole.USER), admin.roles());
    assertTrue(login("user", "user").isPresent());
    UserDirectory directory = UserDirectoryProvider.directory();
    ((InMemoryUserDirectory) directory).seedInsecureDemoAccounts();
    assertEquals(2L, directory.all().count(), "seeding twice creates no second account");
  }

  @Test
  @DisplayName("switch not set: development and production start, and the directory holds no account")
  void withoutTheSwitchTheProfilesStart() {
    // strictDefaults is left out: layer 1 alone has configuration findings that STRICT turns
    // into a JCustosBootstrapException, with or without the switch
    for (VaadinJCustosStarter profile : new VaadinJCustosStarter[] {
        VaadinJCustosStarter.developmentDefaults(), VaadinJCustosStarter.productionDefaults()}) {
      JCustosServiceResolver.resetAll();
      UserDirectoryProvider.reset();

      JCustosBootstrapInitListener.install(profile);

      assertEquals(0L, UserDirectoryProvider.directory().all().count(), profile.toString());
    }
  }
}
