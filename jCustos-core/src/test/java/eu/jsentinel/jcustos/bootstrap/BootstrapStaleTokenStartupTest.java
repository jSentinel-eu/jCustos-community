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
package eu.jsentinel.jcustos.bootstrap;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BootstrapTokenDiscarded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SL002 (CWE-613, CWE-459): a bootstrap token that outlived the set-up is removed at the next
 * start, so it cannot become valid again once no administrator is left.
 */
@DisplayName("SL002 — the start removes a bootstrap token that outlived the set-up")
class BootstrapStaleTokenStartupTest {

  private static final String OK_PASSWORD = "correct horse battery staple";

  @TempDir
  Path dir;

  private final List<AuditEvent> events = new ArrayList<>();

  @BeforeEach
  void wireAudit() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override public void publish(AuditEvent event) {
        events.add(event);
      }

      @Override public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    });
  }

  @AfterEach
  void clearAudit() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a start with an administrator deletes the token file; the old token is dead afterwards")
  void staleTokenFileIsRemoved() {
    Path file = dir.resolve("bootstrap-token");
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(admins, BootstrapMode.PERSISTENT_FILE);
    FileBootstrapTokenStore tokens = new FileBootstrapTokenStore(file);
    BootstrapConfiguration config = BootstrapConfiguration.persistent(file);

    String oldToken = startUp(state, tokens, config).orElseThrow().value();
    assertTrue(Files.exists(file));
    // the administrator appears by another route (seed, import) - the token file stays behind
    admins.createAdministrator(new NewAdministrator("seeded", "Seeded", null, "hash"));

    assertTrue(startUp(state, tokens, config).isEmpty(), "no banner once the set-up is closed");

    assertFalse(Files.exists(file), "the stale token file is removed");
    assertEquals(1, events.size(), "the removal is audited: " + events);
    BootstrapTokenDiscarded discarded = assertInstanceOf(BootstrapTokenDiscarded.class, events.getFirst());
    assertEquals(BootstrapTokenDiscarded.REASON_STALE_AFTER_SETUP, discarded.reason());
    assertFalse(discarded.toString().contains(oldToken), "never the token value");

    // later the last administrator is lost: the old token must not open the set-up again
    admins.clear();
    events.clear();
    InitialAdminBootstrapService service = new InitialAdminBootstrapService(state, tokens, admins,
        PasswordHashingServices.defaults(), new MinimumLengthPasswordPolicy(8), config);
    InitialAdminCreationResult result = service.createInitialAdmin(new CreateInitialAdminCommand(
        oldToken, "intruder", OK_PASSWORD.toCharArray(), "Intruder", null));

    assertInstanceOf(InitialAdminCreationResult.InvalidBootstrapToken.class, result);
    assertFalse(admins.hasAnyAdministrator());
  }

  @Test
  @DisplayName("a stale token in memory is removed as well (TRANSIENT_CONSOLE)")
  void staleTokenInMemoryIsRemoved() {
    AdminStore admins = new AdminStore();
    admins.createAdministrator(new NewAdministrator("root", "Root", null, "hash"));
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    tokens.save(new BootstrapTokenGenerator().generate());

    startUp(new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE), tokens,
        BootstrapConfiguration.transientConsole());

    assertTrue(tokens.load().isEmpty());
    assertInstanceOf(BootstrapTokenDiscarded.class, events.getFirst());
  }

  @Test
  @DisplayName("without a stored token the start writes nothing and audits nothing")
  void nothingToRemove() {
    AdminStore admins = new AdminStore();
    admins.createAdministrator(new NewAdministrator("root", "Root", null, "hash"));
    Path file = dir.resolve("bootstrap-token");

    startUp(new BootstrapStateService(admins, BootstrapMode.PERSISTENT_FILE),
        new FileBootstrapTokenStore(file), BootstrapConfiguration.persistent(file));

    assertFalse(Files.exists(file));
    assertTrue(events.isEmpty(), "no event without a stale token: " + events);
  }

  @Test
  @DisplayName("PERSISTENT_FILE: a stale token that cannot be deleted aborts the start")
  void undeletableStaleTokenAbortsTheStart() throws IOException {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "needs POSIX permissions to make the directory read-only");
    Path tokenDir = Files.createDirectory(dir.resolve("tokens"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    Path file = tokenDir.resolve("bootstrap-token");
    FileBootstrapTokenStore tokens = new FileBootstrapTokenStore(file);
    tokens.save(new BootstrapTokenGenerator().generate());
    AdminStore admins = new AdminStore();
    admins.createAdministrator(new NewAdministrator("root", "Root", null, "hash"));
    Files.setPosixFilePermissions(tokenDir, PosixFilePermissions.fromString("r-x------"));
    try {
      assumeTrue(!Files.isWritable(tokenDir), "the process may write a read-only directory (root)");

      IllegalStateException failure = assertThrows(IllegalStateException.class,
          () -> startUp(new BootstrapStateService(admins, BootstrapMode.PERSISTENT_FILE), tokens,
              BootstrapConfiguration.persistent(file)));

      assertTrue(failure.getMessage().contains("could not be removed"), failure.getMessage());
      assertTrue(Files.exists(file));
      assertTrue(events.isEmpty(), "nothing is reported as discarded: " + events);
    } finally {
      Files.setPosixFilePermissions(tokenDir, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  @DisplayName("TRANSIENT_CONSOLE: a stale token that cannot be removed is logged, the start goes on")
  void undeletableTokenInOtherModesOnlyWarns() {
    AdminStore admins = new AdminStore();
    admins.createAdministrator(new NewAdministrator("root", "Root", null, "hash"));
    BootstrapTokenStore sticky = new BootstrapTokenStore() {
      private final BootstrapToken token = new BootstrapTokenGenerator().generate();

      @Override public Optional<BootstrapToken> load() {
        return Optional.of(token);
      }

      @Override public void save(BootstrapToken ignored) {
      }

      @Override public void invalidate() {
        throw new IllegalStateException("cannot invalidate");
      }
    };

    startUp(new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE), sticky,
        BootstrapConfiguration.transientConsole());

    assertTrue(events.isEmpty(), "not reported as discarded: " + events);
  }

  // ── fixtures ─────────────────────────────────────────────────────────────

  /** Runs the start-up and returns the token it announced, if any. */
  private static Optional<BootstrapToken> startUp(BootstrapStateTracker state,
                                                  BootstrapTokenStore tokens,
                                                  BootstrapConfiguration config) {
    AtomicReference<BootstrapToken> announced = new AtomicReference<>();
    BootstrapStartup.initializeIfRequired(state, tokens, new BootstrapTokenGenerator(),
        (token, configuration) -> announced.set(token), config);
    return Optional.ofNullable(announced.get());
  }

  /** A real, list-backed administrator store. */
  private static final class AdminStore implements AdministratorAccountStore {
    private final List<NewAdministrator> admins = new ArrayList<>();

    @Override public synchronized boolean hasAnyAdministrator() {
      return !admins.isEmpty();
    }

    @Override public synchronized void createAdministrator(NewAdministrator newAdministrator) {
      admins.add(newAdministrator);
    }

    synchronized void clear() {
      admins.clear();
    }
  }
}
