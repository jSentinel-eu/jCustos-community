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
import eu.jsentinel.jcustos.audit.BootstrapTokenRejected;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL005 (CWE-613, CWE-1188): the service built from the {@link BootstrapConfiguration} judges a
 * token on the configured lifetime, and start-up and service decide alike on the same clock.
 */
@DisplayName("SL005 — the bootstrap service honours the configured token lifetime")
class BootstrapTokenLifetimeTest {

  private static final Instant NOW = Instant.parse("2026-12-26T10:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final String OK_PASSWORD = "correct horse battery staple";
  private static final String TOKEN = "ABCD-EFGH-JKLM-NPQR-STUV";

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
  @DisplayName("PT15M: a token one hour old is rejected as expired")
  void shorterLifetimeIsEnforced() {
    BootstrapConfiguration config = BootstrapConfiguration.transientConsole(Duration.ofMinutes(15));
    Fixture fixture = new Fixture(NOW.minus(Duration.ofHours(1)));

    InitialAdminCreationResult result = fixture.service(config).createInitialAdmin(command());

    assertInstanceOf(InitialAdminCreationResult.InvalidBootstrapToken.class, result);
    assertFalse(fixture.admins.hasAnyAdministrator());
    assertEquals("Expired", assertInstanceOf(BootstrapTokenRejected.class, events.getFirst()).reason());
  }

  @Test
  @DisplayName("PT48H: a token 30 hours old is kept by the start-up and accepted by the service")
  void longerLifetimeIsEnforced() {
    BootstrapConfiguration config = BootstrapConfiguration.transientConsole(Duration.ofHours(48));
    Fixture fixture = new Fixture(NOW.minus(Duration.ofHours(30)));

    assertTrue(fixture.startUpKeepsToken(config));
    InitialAdminCreationResult result = fixture.service(config).createInitialAdmin(command());

    assertInstanceOf(InitialAdminCreationResult.Created.class, result);
  }

  @Test
  @DisplayName("start-up and service agree just below and just above the lifetime")
  void startUpAndServiceAgree() {
    for (Duration lifetime : List.of(Duration.ofMinutes(1), Duration.ofMinutes(15),
        Duration.ofHours(24), Duration.ofHours(48))) {
      for (Duration age : List.of(lifetime.minusSeconds(1), lifetime.plusSeconds(1))) {
        BootstrapConfiguration config = BootstrapConfiguration.transientConsole(lifetime);
        Fixture fixture = new Fixture(NOW.minus(age));

        boolean kept = fixture.startUpKeepsToken(config);
        boolean accepted = fixture.service(config).createInitialAdmin(command())
            instanceof InitialAdminCreationResult.Created;

        assertEquals(kept, accepted, "lifetime " + lifetime + ", age " + age);
        assertEquals(age.compareTo(lifetime) < 0, accepted, "lifetime " + lifetime + ", age " + age);
      }
    }
  }

  @Test
  @DisplayName("no shipped main source or skill template uses the deprecated five-argument constructor")
  void noProductionCodeUsesTheFiveArgumentConstructor() throws IOException {
    Path repository = Path.of("..").toAbsolutePath().normalize();
    List<String> offenders = new ArrayList<>();
    try (Stream<Path> files = Files.walk(repository)) {
      files.filter(BootstrapTokenLifetimeTest::isShippedSource).forEach(file -> {
        String source = read(file);
        int at = source.indexOf(CONSTRUCTOR_CALL);
        while (at >= 0) {
          if (argumentCount(source, at + CONSTRUCTOR_CALL.length()) == 5) {
            offenders.add(repository.relativize(file).toString());
          }
          at = source.indexOf(CONSTRUCTOR_CALL, at + 1);
        }
      });
    }
    assertTrue(offenders.isEmpty(),
        "build InitialAdminBootstrapService from the BootstrapConfiguration: " + offenders);
  }

  // ── fixtures ─────────────────────────────────────────────────────────────

  private static final String CONSTRUCTOR_CALL = "new InitialAdminBootstrapService(";

  private static CreateInitialAdminCommand command() {
    return new CreateInitialAdminCommand(TOKEN, "root", OK_PASSWORD.toCharArray(), "Root", null);
  }

  /** Counts the top-level arguments of the call whose argument list starts at {@code from}. */
  private static int argumentCount(String source, int from) {
    int depth = 0;
    int commas = 0;
    boolean any = false;
    for (int i = from; i < source.length(); i++) {
      char c = source.charAt(i);
      if (c == '(') {
        depth++;
      } else if (c == ')') {
        if (depth == 0) {
          return any ? commas + 1 : 0;
        }
        depth--;
      } else if (c == ',' && depth == 0) {
        commas++;
      } else if (!Character.isWhitespace(c)) {
        any = true;
      }
    }
    return -1;
  }

  private static boolean isShippedSource(Path file) {
    String path = file.toString().replace('\\', '/');
    if (path.contains("/target/") || path.contains("/.git/")) {
      return false;
    }
    boolean mainJava = path.endsWith(".java") && path.contains("/src/main/java/");
    boolean template = path.endsWith(".java.tmpl") && path.contains("/docs/skills/");
    return mainJava || template;
  }

  private static String read(Path file) {
    try {
      return Files.readString(file, StandardCharsets.UTF_8);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  /** One stored token of the given creation instant, a real token and administrator store. */
  private static final class Fixture {
    final InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    final AdminStore admins = new AdminStore();
    final BootstrapStateService state =
        new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE);
    private final Instant createdAt;

    Fixture(Instant createdAt) {
      this.createdAt = createdAt;
      tokens.save(new BootstrapToken(TOKEN, createdAt));
    }

    InitialAdminBootstrapService service(BootstrapConfiguration config) {
      return new InitialAdminBootstrapService(state, tokens, admins,
          PasswordHashingServices.defaults(), new MinimumLengthPasswordPolicy(8), config, CLOCK);
    }

    /** Runs the start-up on {@link #CLOCK}; {@code true} if it announced the stored token. */
    boolean startUpKeepsToken(BootstrapConfiguration config) {
      AtomicReference<BootstrapToken> announced = new AtomicReference<>();
      BootstrapStartup.initializeIfRequired(state, tokens, new BootstrapTokenGenerator(),
          (token, configuration) -> announced.set(token), config, CLOCK);
      boolean kept = announced.get().value().equals(TOKEN);
      if (!kept) {
        // the start-up replaced it; put the token under test back for the service
        tokens.save(new BootstrapToken(TOKEN, createdAt));
      }
      return kept;
    }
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
  }
}
