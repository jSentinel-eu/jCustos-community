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
import eu.jsentinel.jcustos.audit.BootstrapStateReset;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER38: both bootstrap-state services share {@link BootstrapStateTracker}, and
 * {@link InitialAdminBootstrapService} records the completion of the set-up.
 */
@DisplayName("ER38 — bootstrap completion record")
class BootstrapCompletionRecordTest {

  private static final String OK_PASSWORD = "correct horse battery staple";
  private static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");
  private static final Clock CLOCK = Clock.fixed(T0, ZoneOffset.UTC);

  private RecordingAudit audit;

  @BeforeEach
  void wireAudit() {
    JCustosServiceResolver.resetAll();
    audit = new RecordingAudit();
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void clearAudit() {
    JCustosServiceResolver.resetAll();
  }

  // ── Helpers ────────────────────────────────────────────────────

  private static void startUp(BootstrapStateTracker state, BootstrapTokenStore tokens) {
    BootstrapStartup.initializeIfRequired(
        state, tokens, new BootstrapTokenGenerator(),
        new ConsoleBootstrapTokenOutput(new PrintStream(new ByteArrayOutputStream()), ""),
        BootstrapConfiguration.transientConsole());
  }

  private static InitialAdminBootstrapService service(BootstrapStateTracker state,
                                                      BootstrapTokenStore tokens,
                                                      AdministratorAccountStore admins) {
    return new InitialAdminBootstrapService(
        state, tokens, admins, PasswordHashingServices.defaults(),
        new MinimumLengthPasswordPolicy(8),
        // tokens are stamped with the real time; only the state services run on CLOCK
        BootstrapConfiguration.DEFAULT_VALIDITY, Clock.systemUTC());
  }

  private static InitialAdminCreationResult create(InitialAdminBootstrapService service,
                                                   String token, String username) {
    return service.createInitialAdmin(new CreateInitialAdminCommand(
        token, username, OK_PASSWORD.toCharArray(), "Root", null));
  }

  private static String tokenIn(BootstrapTokenStore tokens) {
    return tokens.load().orElseThrow().value();
  }

  // ── Store-backed service ───────────────────────────────────────

  @Test
  @DisplayName("acceptance: store-backed service + in-memory store → adminCreated after Created")
  void storeBackedServiceRecordsCompletion() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    StoreBackedBootstrapStateService state = new StoreBackedBootstrapStateService(
        store, TenantId.DEFAULT, BootstrapMode.TRANSIENT_CONSOLE, CLOCK);
    AdminStore admins = new AdminStore();
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    startUp(state, tokens);

    InitialAdminCreationResult result = create(service(state, tokens, admins), tokenIn(tokens), "root");

    assertInstanceOf(InitialAdminCreationResult.Created.class, result);
    assertTrue(state.state().adminCreated(), "the completion must be recorded");
    assertEquals(Optional.of(T0), state.state().adminCreatedAt());
    assertFalse(state.bootstrapRequired());
  }

  @Test
  @DisplayName("store-backed service: a recorded completion generates no token at the next start")
  void storeBackedServiceSkipsTokenAfterCompletion() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    StoreBackedBootstrapStateService state = new StoreBackedBootstrapStateService(
        store, TenantId.DEFAULT, BootstrapMode.TRANSIENT_CONSOLE, CLOCK);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    startUp(state, tokens);
    assertInstanceOf(InitialAdminCreationResult.Created.class,
        create(service(state, tokens, new AdminStore()), tokenIn(tokens), "root"));

    InMemoryBootstrapTokenStore afterRestart = new InMemoryBootstrapTokenStore();
    startUp(new StoreBackedBootstrapStateService(
        store, TenantId.DEFAULT, BootstrapMode.TRANSIENT_CONSOLE, CLOCK), afterRestart);
    assertTrue(afterRestart.load().isEmpty());
  }

  // ── Administrator store + durable record ───────────────────────

  @Test
  @DisplayName("combined service writes the record when the administrator is created")
  void combinedServiceWritesRecord() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT, CLOCK);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    startUp(state, tokens);
    assertTrue(state.bootstrapRequired());
    assertFalse(state.completionRecorded());

    assertInstanceOf(InitialAdminCreationResult.Created.class,
        create(service(state, tokens, admins), tokenIn(tokens), "root"));

    assertEquals(Optional.of(BootstrapState.completed(TenantId.DEFAULT, T0)),
        store.find(TenantId.DEFAULT));
    assertTrue(state.completionRecorded());
  }

  @Test
  @DisplayName("combined service: losing the last administrator does not re-open the set-up (ER38-D2)")
  void lostAdministratorDoesNotReArmBootstrap() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT, CLOCK);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    startUp(state, tokens);
    assertInstanceOf(InitialAdminCreationResult.Created.class,
        create(service(state, tokens, admins), tokenIn(tokens), "root"));

    admins.clear();
    BootstrapStateService afterRestart = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT, CLOCK);
    assertFalse(afterRestart.hasAdministrator());
    assertFalse(afterRestart.bootstrapRequired());

    InMemoryBootstrapTokenStore freshTokens = new InMemoryBootstrapTokenStore();
    startUp(afterRestart, freshTokens);
    assertTrue(freshTokens.load().isEmpty(), "no token may be generated after a recorded completion");

    // Even a token planted in the store does not open the set-up again.
    freshTokens.save(new BootstrapTokenGenerator().generate());
    InitialAdminCreationResult second = create(
        service(afterRestart, freshTokens, admins), tokenIn(freshTokens), "intruder");
    assertInstanceOf(InitialAdminCreationResult.AlreadyInitialized.class, second);
    assertFalse(admins.hasAnyAdministrator());
  }

  @Test
  @DisplayName("combined service: an audited reset re-opens the set-up on purpose")
  void resetReopensSetUp() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT, CLOCK);
    state.recordCompletion();
    assertFalse(state.bootstrapRequired());

    assertTrue(new StoreBackedBootstrapStateService(
        store, TenantId.DEFAULT, BootstrapMode.TRANSIENT_CONSOLE, CLOCK).reset());

    assertTrue(state.bootstrapRequired());
    assertEquals(List.of(new BootstrapStateReset(T0, TenantId.DEFAULT.value(), true)), audit.events);
  }

  @Test
  @DisplayName("recordCompletion keeps the instant of the first completion")
  void recordCompletionIsIdempotent() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT, CLOCK)
        .recordCompletion();
    new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT,
        Clock.fixed(T0.plusSeconds(3600), ZoneOffset.UTC)).recordCompletion();

    assertEquals(Optional.of(T0), store.find(TenantId.DEFAULT).orElseThrow().adminCreatedAt());
  }

  @Test
  @DisplayName("combined service rejects a null store, mode, administrator store or clock")
  void combinedServiceRejectsNulls() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    BootstrapMode mode = BootstrapMode.TRANSIENT_CONSOLE;
    assertThrows(NullPointerException.class,
        () -> new BootstrapStateService(null, mode, store, TenantId.DEFAULT, CLOCK));
    assertThrows(NullPointerException.class,
        () -> new BootstrapStateService(admins, null, store, TenantId.DEFAULT, CLOCK));
    assertThrows(NullPointerException.class,
        () -> new BootstrapStateService(admins, mode, null, TenantId.DEFAULT, CLOCK));
    assertThrows(NullPointerException.class,
        () -> new BootstrapStateService(admins, mode, store, TenantId.DEFAULT, null));
    BootstrapStateService defaulted = new BootstrapStateService(admins, mode, store, null, CLOCK);
    defaulted.recordCompletion();
    assertTrue(store.find(TenantId.DEFAULT).isPresent(), "a null tenant becomes DEFAULT");
  }

  @Test
  @DisplayName("without a store the administrator store alone decides, as before")
  void legacyServiceIsUnchanged() {
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE);
    admins.createAdministrator(new NewAdministrator("root", "Root", null, "pbkdf2$1$AA$BB"));
    state.recordCompletion();
    assertFalse(state.bootstrapRequired());
    assertFalse(state.completionRecorded());

    admins.clear();
    assertTrue(state.bootstrapRequired());
  }

  @Test
  @DisplayName("startup records the completion of an installation that already has an administrator")
  void startupRecordsExistingAdministrator() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    admins.createAdministrator(new NewAdministrator("root", "Root", null, "pbkdf2$1$AA$BB"));
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.PERSISTENT_FILE, store, TenantId.DEFAULT, CLOCK);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();

    startUp(state, tokens);

    assertTrue(tokens.load().isEmpty());
    assertEquals(Optional.of(BootstrapState.completed(TenantId.DEFAULT, T0)),
        store.find(TenantId.DEFAULT));
    admins.clear();
    assertFalse(state.bootstrapRequired(), "the upgraded installation stays closed");
  }

  @Test
  @DisplayName("startup with an administrator survives an unwritable state store")
  void startupSurvivesUnwritableStore() {
    AdminStore admins = new AdminStore();
    admins.createAdministrator(new NewAdministrator("root", "Root", null, "pbkdf2$1$AA$BB"));
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, new UnwritableStateStore(), TenantId.DEFAULT, CLOCK);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();

    startUp(state, tokens);

    assertTrue(tokens.load().isEmpty());
  }

  // ── Orchestrator ───────────────────────────────────────────────

  @Test
  @DisplayName("after Created the same instance stays closed, even if the administrator store is emptied")
  void sameInstanceStaysClosed() {
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    startUp(state, tokens);
    InitialAdminBootstrapService service = service(state, tokens, admins);
    assertInstanceOf(InitialAdminCreationResult.Created.class, create(service, tokenIn(tokens), "root"));

    admins.clear();
    tokens.save(new BootstrapTokenGenerator().generate());
    assertInstanceOf(InitialAdminCreationResult.AlreadyInitialized.class,
        create(service, tokenIn(tokens), "intruder"));
    assertFalse(admins.hasAnyAdministrator());
  }

  @Test
  @DisplayName("a failing record keeps the administrator, invalidates the token and closes the set-up")
  void failingRecordFailsClosed() {
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, new UnwritableStateStore(), TenantId.DEFAULT, CLOCK);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    startUp(state, tokens);
    InitialAdminBootstrapService service = service(state, tokens, admins);

    assertInstanceOf(InitialAdminCreationResult.Created.class, create(service, tokenIn(tokens), "root"));
    assertTrue(admins.hasAnyAdministrator());
    assertTrue(tokens.load().isEmpty(), "the token must still be invalidated");

    admins.clear();
    tokens.save(new BootstrapTokenGenerator().generate());
    assertInstanceOf(InitialAdminCreationResult.AlreadyInitialized.class,
        create(service, tokenIn(tokens), "intruder"));
  }

  @Test
  @DisplayName("the completion is recorded even when invalidating the token fails")
  void recordSurvivesFailingInvalidation() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT, CLOCK);
    StickyTokenStore tokens = new StickyTokenStore();
    startUp(state, tokens);

    assertInstanceOf(InitialAdminCreationResult.Created.class,
        create(service(state, tokens, admins), tokenIn(tokens), "root"));
    assertTrue(state.completionRecorded());
  }

  @Test
  @DisplayName("a failed creation records nothing")
  void failedCreationRecordsNothing() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    AdminStore admins = new AdminStore();
    BootstrapStateService state = new BootstrapStateService(
        admins, BootstrapMode.TRANSIENT_CONSOLE, store, TenantId.DEFAULT, CLOCK);
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    startUp(state, tokens);

    assertInstanceOf(InitialAdminCreationResult.InvalidBootstrapToken.class,
        create(service(state, tokens, admins), "WRONG-TOKEN-1234", "root"));
    assertTrue(store.find(TenantId.DEFAULT).isEmpty());
    assertTrue(state.bootstrapRequired());
  }

  // ── reset() audit (ER38-D3) ────────────────────────────────────

  @Test
  @DisplayName("reset publishes BootstrapStateReset, also when no record existed")
  void resetIsAudited() {
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    TenantId tenant = new TenantId("acme");
    StoreBackedBootstrapStateService state = new StoreBackedBootstrapStateService(
        store, tenant, BootstrapMode.TRANSIENT_CONSOLE, CLOCK);

    assertFalse(state.reset());
    state.markCompleted();
    assertTrue(state.reset());

    assertEquals(List.of(
        new BootstrapStateReset(T0, "acme", false),
        new BootstrapStateReset(T0, "acme", true)), audit.events);
  }

  @Test
  @DisplayName("a failing audit sink does not stop the reset")
  void resetSurvivesFailingAudit() {
    JCustosServiceResolver.setJCustosAuditService(new FailingAudit());
    InMemoryBootstrapStateStore store = new InMemoryBootstrapStateStore();
    StoreBackedBootstrapStateService state = new StoreBackedBootstrapStateService(
        store, TenantId.DEFAULT, BootstrapMode.TRANSIENT_CONSOLE, CLOCK);
    state.markCompleted();

    assertTrue(state.reset());
    assertTrue(store.find(TenantId.DEFAULT).isEmpty());
  }

  // ── Fixtures ──────────────────────────────────────────────────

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

  /** A state store whose disk is gone: reads find nothing, writes fail. */
  private static final class UnwritableStateStore implements BootstrapStateStore {
    @Override public Optional<BootstrapState> find(TenantId tenant) {
      return Optional.empty();
    }

    @Override public void save(BootstrapState state) {
      throw new IllegalStateException("bootstrap-state store is read-only");
    }

    @Override public boolean delete(TenantId tenant) {
      return false;
    }
  }

  /** A token store whose invalidation fails, as with a file that cannot be removed. */
  private static final class StickyTokenStore implements BootstrapTokenStore {
    private final InMemoryBootstrapTokenStore delegate = new InMemoryBootstrapTokenStore();

    @Override public Optional<BootstrapToken> load() {
      return delegate.load();
    }

    @Override public void save(BootstrapToken token) {
      delegate.save(token);
    }

    @Override public void invalidate() {
      throw new IllegalStateException("token file cannot be removed");
    }
  }

  private static final class RecordingAudit implements JCustosAuditService {
    final List<AuditEvent> events = new ArrayList<>();

    @Override public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }

  private static final class FailingAudit implements JCustosAuditService {
    @Override public void publish(AuditEvent event) {
      throw new IllegalStateException("audit sink unavailable");
    }

    @Override public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }
}
