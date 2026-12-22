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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.AdministratorAccountStore;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.BootstrapStartup;
import eu.jsentinel.jcustos.bootstrap.BootstrapStateService;
import eu.jsentinel.jcustos.bootstrap.BootstrapTokenGenerator;
import eu.jsentinel.jcustos.bootstrap.ConsoleBootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.CreateInitialAdminCommand;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InitialAdminBootstrapService;
import eu.jsentinel.jcustos.bootstrap.InitialAdminCreationResult;
import eu.jsentinel.jcustos.bootstrap.MinimumLengthPasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.NewAdministrator;
import eu.jsentinel.jcustos.bootstrap.StoreBackedBootstrapStateService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER38 end to end on Eclipse Store: the completion that
 * {@link InitialAdminBootstrapService} records survives a close/reopen of the
 * storage, and the reopened installation does not offer the set-up again even
 * when its administrator store is empty.
 */
@DisplayName("EclipseStoreBootstrapStateStore — completion survives restart (ER38)")
class EclipseStoreBootstrapStateRestartTest {

  private static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");
  private static final Clock CLOCK = Clock.fixed(T0, ZoneOffset.UTC);

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("a recorded completion closes the set-up after a restart without administrators")
  void completionSurvivesRestart() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      AdminStore admins = new AdminStore();
      BootstrapStateService state = new BootstrapStateService(
          admins, BootstrapMode.TRANSIENT_CONSOLE, storage.bootstrapStateStore(),
          TenantId.DEFAULT, CLOCK);
      InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
      startUp(state, tokens);
      InitialAdminBootstrapService service = new InitialAdminBootstrapService(
          state, tokens, admins, PasswordHashingServices.defaults(),
          new MinimumLengthPasswordPolicy(8));

      InitialAdminCreationResult result = service.createInitialAdmin(new CreateInitialAdminCommand(
          tokens.load().orElseThrow().value(), "root",
          "correct horse battery staple".toCharArray(), "Root", null));
      assertInstanceOf(InitialAdminCreationResult.Created.class, result);
    }

    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      StoreBackedBootstrapStateService recorded = new StoreBackedBootstrapStateService(
          reopened.bootstrapStateStore(), TenantId.DEFAULT, BootstrapMode.TRANSIENT_CONSOLE, CLOCK);
      assertTrue(recorded.state().adminCreated());
      assertEquals(Optional.of(T0), recorded.state().adminCreatedAt());

      BootstrapStateService afterRestart = new BootstrapStateService(
          new AdminStore(), BootstrapMode.TRANSIENT_CONSOLE, reopened.bootstrapStateStore(),
          TenantId.DEFAULT, CLOCK);
      assertFalse(afterRestart.bootstrapRequired());
      InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
      startUp(afterRestart, tokens);
      assertTrue(tokens.load().isEmpty(), "no bootstrap token after a recorded completion");
    }
  }

  private static void startUp(BootstrapStateService state, InMemoryBootstrapTokenStore tokens) {
    BootstrapStartup.initializeIfRequired(
        state, tokens, new BootstrapTokenGenerator(),
        new ConsoleBootstrapTokenOutput(new PrintStream(new ByteArrayOutputStream()), ""),
        BootstrapConfiguration.transientConsole());
  }

  private static final class AdminStore implements AdministratorAccountStore {
    private final List<NewAdministrator> admins = new ArrayList<>();

    @Override public synchronized boolean hasAnyAdministrator() {
      return !admins.isEmpty();
    }

    @Override public synchronized void createAdministrator(NewAdministrator newAdministrator) {
      admins.add(newAdministrator);
    }
  }
}
