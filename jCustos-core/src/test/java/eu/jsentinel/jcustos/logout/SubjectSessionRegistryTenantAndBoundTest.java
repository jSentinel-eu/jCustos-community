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
package eu.jsentinel.jcustos.logout;

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL053, SL055 and SL056: the session registries are bounded, keep tenants apart and do not
 * invite credentials as keys. Real registries, stores and services, no mocks.
 */
@DisplayName("SL053/SL055/SL056: tenant-aware, bounded session registries")
class SubjectSessionRegistryTenantAndBoundTest {

  private static final TenantId ACME = TenantId.of("acme");
  private static final TenantId BETA = TenantId.of("beta");
  private static final SubjectId ADMIN = SubjectId.of("admin");
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-01T10:00:00Z"),
      ZoneOffset.UTC);

  @Nested
  @DisplayName("SL053: InMemorySubjectSessionRegistry bounds")
  class Bounds {

    @Test
    @DisplayName("maxSessionsPerSubject = 1: every registration replaces the previous one, nothing is lost or detached")
    void oneSessionPerSubject() {
      InMemorySubjectSessionRegistry registry =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 1, 2);
      for (int i = 1; i <= 5; i++) {
        registry.register(ALICE, "s" + i);
        assertEquals(List.of("s" + i), List.copyOf(registry.sessionsOf(ALICE)),
            "registration s" + i + " was lost");
        assertEquals(1, registry.size());
      }
      assertEquals(4, registry.evictionCount());
      assertEquals(List.of("s5"), List.copyOf(registry.clearAll(ALICE)));
      assertTrue(registry.sessionsOf(ALICE).isEmpty());
      assertEquals(0, registry.size());
    }

    @Test
    @DisplayName("maxSessionsPerSubject = 1, maxEntries = 2: repeated registrations past the total bound refuse the third subject, never drift and never forget the others (RF07)")
    void repeatedRegistrationsPastTheTotalBound() {
      InMemorySubjectSessionRegistry registry =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 1, 2);
      SubjectId bob = SubjectId.of("bob");
      List<SubjectId> subjects = List.of(ALICE, ADMIN, bob);
      int refused = 0;
      for (int round = 0; round < 50; round++) {
        SubjectId subject = subjects.get(round % subjects.size());
        String sessionId = "r" + round;
        if (subject.equals(bob)) {
          assertThrows(IllegalStateException.class, () -> registry.register(subject, sessionId));
          refused++;
          assertTrue(registry.sessionsOf(bob).isEmpty());
        } else {
          registry.register(subject, sessionId);
          assertEquals(List.of(sessionId), List.copyOf(registry.sessionsOf(subject)));
        }
        assertTrue(registry.size() <= 2, "total bound exceeded: " + registry.size());
      }
      int held = 0;
      for (SubjectId subject : subjects) {
        held += registry.clearAll(subject).size();
      }
      assertEquals(2, held, "the newest registration of alice and of admin are held");
      assertEquals(0, registry.size());
      assertEquals(refused, registry.refusalCount());
      assertEquals(50 - refused - 2, registry.evictionCount(),
          "alice and admin displaced only their own registrations");
    }

    @Test
    @DisplayName("200 000 ids for one subject stay within the bound per subject, the newest are kept")
    void perSubjectBound() {
      InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
      for (int i = 0; i < 200_000; i++) {
        registry.register(ALICE, "sid-" + i);
      }
      Collection<String> held = registry.sessionsOf(ALICE);
      assertEquals(InMemorySubjectSessionRegistry.DEFAULT_MAX_SESSIONS_PER_SUBJECT, held.size());
      assertTrue(held.contains("sid-199999"));
      assertFalse(held.contains("sid-0"));
      assertEquals(200_000 - InMemorySubjectSessionRegistry.DEFAULT_MAX_SESSIONS_PER_SUBJECT,
          registry.evictionCount());
    }

    @Test
    @DisplayName("the total bound refuses a new registration and keeps every held one (RF07)")
    void totalBound() {
      InMemorySubjectSessionRegistry registry =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 10, 3);
      registry.register(ALICE, "a1");
      registry.register(ADMIN, "b1");
      registry.register(ALICE, "a2");
      assertThrows(IllegalStateException.class, () -> registry.register(ADMIN, "b2"));
      assertEquals(List.of("a1", "a2"), List.copyOf(registry.sessionsOf(ALICE)));
      assertEquals(List.of("b1"), List.copyOf(registry.sessionsOf(ADMIN)));
      registry.register(ALICE, "a2");
      assertEquals(1, registry.refusalCount(), "a repeated registration is no refusal");
      assertEquals(0, registry.evictionCount());
    }

    @Test
    @DisplayName("bounds must be positive")
    void boundsPositive() {
      assertThrows(IllegalArgumentException.class,
          () -> new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 0, 2));
      assertThrows(IllegalArgumentException.class,
          () -> new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 1, 0));
    }
  }

  @Nested
  @DisplayName("SL055: InMemorySubjectSessionRegistry tenants")
  class InMemoryTenants {

    @Test
    @DisplayName("the tenant-scoped clearAll of beta ends only beta's session of admin")
    void tenantScopedClearAll() {
      InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
      registry.register(ACME, ADMIN, "acme-1");
      registry.register(BETA, ADMIN, "beta-1");

      assertEquals(List.of("beta-1"), List.copyOf(registry.clearAll(BETA, ADMIN)));
      assertEquals(List.of("acme-1"), List.copyOf(registry.sessionsOf(ACME, ADMIN)));
      assertTrue(registry.sessionsOf(ADMIN).isEmpty(), "nothing under the bound tenant");
      registry.unregister(BETA, ADMIN, "acme-1");
      assertEquals(List.of("acme-1"), List.copyOf(registry.sessionsOf(ACME, ADMIN)),
          "an unregister for another tenant does not touch acme's registration");
    }

    @Test
    @DisplayName("a registry bound to acme serves acme through the methods without a tenant")
    void boundTenant() {
      InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry(ACME);
      registry.register(ADMIN, "s1");
      assertEquals(ACME, registry.tenant());
      assertEquals(List.of("s1"), List.copyOf(registry.sessionsOf(ACME, ADMIN)));
      assertTrue(registry.sessionsOf(TenantId.DEFAULT, ADMIN).isEmpty());
    }

    @Test
    @DisplayName("registrations under the bound tenant next to a tenant-scoped query are reported, found or not, and never ended")
    void boundTenantRegistrationsAreReported() {
      InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
      registry.register(ADMIN, "registered-without-tenant");

      assertTrue(registry.clearAll(ACME, ADMIN).isEmpty());
      assertEquals(1, registry.boundTenantWarnings(), "a miss is reported");

      registry.register(ACME, ADMIN, "acme-1");
      String log = capturingStdErr(() ->
          assertEquals(List.of("acme-1"), List.copyOf(registry.clearAll(ACME, ADMIN))));
      assertEquals(2, registry.boundTenantWarnings(),
          "registrations next to tenant-scoped ones are reported as well");
      assertFalse(log.contains("admin"), "no subject id in the warning: " + log);
      assertEquals(List.of("registered-without-tenant"), List.copyOf(registry.sessionsOf(ADMIN)),
          "nothing is ended across the tenant boundary");

      registry.clearAll(TenantId.DEFAULT, ADMIN);
      assertEquals(2, registry.boundTenantWarnings(), "the bound tenant itself is no case");
    }
  }

  @Nested
  @DisplayName("SL055: StoreBackedSubjectSessionRegistry tenants")
  class StoreBackedTenants {

    private final InMemorySessionStore store = new InMemorySessionStore();
    private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    private final StoreBackedSubjectSessionRegistry acme =
        new StoreBackedSubjectSessionRegistry(store, ACME, CLOCK, versions);
    private final StoreBackedSubjectSessionRegistry beta =
        new StoreBackedSubjectSessionRegistry(store, BETA, CLOCK, versions);

    private SessionRecord stored() {
      return store.findById(SessionId.of("sid-1")).orElseThrow();
    }

    @Test
    @DisplayName("a session id taken over by beta gets beta's record and snapshot; acme can no longer end it")
    void takeOverByAnotherTenant() {
      acme.register(ADMIN, "sid-1");
      versions.increment(new JCustosVersionKey(BETA, ADMIN));
      versions.increment(new JCustosVersionKey(BETA, ADMIN));

      beta.register(ADMIN, "sid-1");

      assertEquals(BETA, stored().tenant());
      assertEquals(new JCustosVersion(2), stored().securityVersionAtLogin());
      assertEquals(List.of("sid-1"), List.copyOf(beta.sessionsOf(ADMIN)));
      assertTrue(acme.sessionsOf(ADMIN).isEmpty());

      acme.unregister(ADMIN, "sid-1");
      assertEquals(SessionStatus.ACTIVE, stored().status(), "acme revoked beta's session");
      assertTrue(acme.clearAll(ADMIN).isEmpty());
      assertEquals(SessionStatus.ACTIVE, stored().status());

      assertEquals(List.of("sid-1"), List.copyOf(beta.clearAll(ADMIN)));
      assertEquals(SessionStatus.REVOKED, stored().status());
    }

    @Test
    @DisplayName("the tenant overloads address the given tenant; the REVOKED lock stays tenant-blind")
    void tenantOverloads() {
      acme.register(BETA, ADMIN, "sid-1");
      assertEquals(BETA, stored().tenant());
      assertEquals(List.of("sid-1"), List.copyOf(acme.clearAll(BETA, ADMIN)));
      assertEquals(SessionStatus.REVOKED, stored().status());

      beta.register(ADMIN, "sid-1");
      acme.register(ADMIN, "sid-1");
      assertEquals(SessionStatus.REVOKED, stored().status(),
          "JS-SEC-131: a revoked id stays revoked, in every tenant");
      assertEquals(BETA, stored().tenant());
    }

    @Test
    @DisplayName("active records under the bound tenant next to a tenant-scoped clearAll are reported, not revoked")
    void boundTenantReported() {
      StoreBackedSubjectSessionRegistry shared =
          new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, CLOCK, versions);
      shared.register(ADMIN, SessionRef.of("default-1"));
      shared.register(ACME, ADMIN, SessionRef.of("acme-1"));

      assertEquals(List.of(SessionRef.of("acme-1")), List.copyOf(shared.clearAll(ACME, ADMIN)));
      assertEquals(1, shared.boundTenantWarnings());
      assertEquals(List.of(SessionRef.of("default-1")), List.copyOf(shared.sessionsOf(ADMIN)));
    }
  }

  @Nested
  @DisplayName("SL055: tenant-aware logout")
  class Logout {

    @Test
    @DisplayName("SubjectClearingLogoutService.logout(beta, admin, AllSessionsOfSubject) ends only beta's session")
    void logoutOneTenant() {
      InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
      registry.register(ACME, ADMIN, "acme-1");
      registry.register(BETA, ADMIN, "beta-1");
      SubjectClearingLogoutService<Object> service = new SubjectClearingLogoutService<>(
          new SubjectClearingLogoutServiceTest.RecordingSubjectStore(), Object.class, registry,
          new SubjectClearingLogoutServiceTest.RecordingAudit());
      List<String> ended = new ArrayList<>();
      service.addListener((subject, session, scope) -> ended.add(session));

      service.logout(BETA, ADMIN, LogoutScope.AllSessionsOfSubject);

      assertEquals(List.of("beta-1"), ended);
      assertEquals(List.of("acme-1"), List.copyOf(registry.sessionsOf(ACME, ADMIN)));
    }

    @Test
    @DisplayName("the defaults refuse a foreign tenant instead of ending the sessions of the wrong one")
    void defaultsRefuseForeignTenant() {
      List<String> cleared = new ArrayList<>();
      SubjectSessionRegistry tenantless = new SubjectSessionRegistry() {
        @Override public void register(SubjectId subjectId, String sessionId) { }
        @Override public void unregister(SubjectId subjectId, String sessionId) { }
        @Override public Collection<String> sessionsOf(SubjectId subjectId) { return List.of(); }
        @Override public Collection<String> clearAll(SubjectId subjectId) {
          cleared.add(subjectId.value());
          return List.of();
        }
      };
      assertThrows(UnsupportedOperationException.class, () -> tenantless.clearAll(ACME, ADMIN));
      assertThrows(UnsupportedOperationException.class, () -> tenantless.sessionsOf(ACME, ADMIN));
      assertThrows(UnsupportedOperationException.class,
          () -> tenantless.register(ACME, ADMIN, "s"));
      assertTrue(cleared.isEmpty());
      tenantless.clearAll(TenantId.DEFAULT, ADMIN);
      assertEquals(List.of("admin"), cleared);

      LogoutService plain = new LogoutService() {
        @Override public void logout(SubjectId subjectId, LogoutScope scope) {
          cleared.add(scope.name());
        }
        @Override public void addListener(LogoutListener listener) { }
        @Override public void removeListener(LogoutListener listener) { }
      };
      assertThrows(UnsupportedOperationException.class,
          () -> plain.logout(ACME, ADMIN, LogoutScope.AllSessionsOfSubject));
      plain.logout(ACME, ADMIN, LogoutScope.CurrentSession);
      plain.logout(TenantId.DEFAULT, ADMIN, LogoutScope.AllSessionsOfSubject);
      assertEquals(List.of("admin", "CurrentSession", "AllSessionsOfSubject"), cleared);
    }
  }

  @Nested
  @DisplayName("SL056: session references, never credentials")
  class References {

    @Test
    @DisplayName("a raw value is warned about once per registry, with its reference only; a reference is not")
    void rawValueWarnsOnce() {
      StoreBackedSubjectSessionRegistry registry =
          new StoreBackedSubjectSessionRegistry(new InMemorySessionStore());
      String log = capturingStdErr(() -> {
        registry.register(ALICE, "raw-bearer-token");
        registry.register(ALICE, "raw-bearer-token-2");
      });
      assertEquals(1, occurrences(log, StoreBackedSubjectSessionRegistry.RAW_SESSION_ID), log);
      assertTrue(log.contains(SessionRef.of("raw-bearer-token")), log);
      assertFalse(log.contains("raw-bearer-token "), "the raw value is not logged: " + log);
      assertFalse(log.contains("raw-bearer-token)"), "the raw value is not logged: " + log);

      StoreBackedSubjectSessionRegistry other =
          new StoreBackedSubjectSessionRegistry(new InMemorySessionStore());
      String quiet = capturingStdErr(() -> other.register(ALICE, SessionRef.of("container-id")));
      assertFalse(quiet.contains(StoreBackedSubjectSessionRegistry.RAW_SESSION_ID), quiet);
    }

    @Test
    @DisplayName("the revocation of JS-SEC-131 stays final for a raw value")
    void revocationStaysFinal() {
      InMemorySessionStore store = new InMemorySessionStore();
      StoreBackedSubjectSessionRegistry registry = new StoreBackedSubjectSessionRegistry(store);
      registry.register(ALICE, "raw-bearer-token");
      registry.unregister(ALICE, "raw-bearer-token");
      registry.register(ALICE, "raw-bearer-token");
      assertEquals(SessionStatus.REVOKED,
          store.findById(SessionId.of("raw-bearer-token")).orElseThrow().status());
    }

    @Test
    @DisplayName("SessionId and SessionRecord print the reference, never the value")
    void textForms() {
      SessionId id = new SessionId("raw-bearer-token");
      assertFalse(id.toString().contains("raw-bearer-token"), id.toString());
      assertTrue(id.toString().contains(SessionRef.of("raw-bearer-token")), id.toString());
      assertEquals("raw-bearer-token", id.value());
      SessionRecord record = new SessionRecord(id, ALICE, TenantId.DEFAULT, CLOCK.instant(),
          CLOCK.instant(), JCustosVersion.INITIAL, SessionStatus.ACTIVE);
      assertFalse(record.toString().contains("raw-bearer-token"), record.toString());
    }

    @Test
    @DisplayName("the Javadoc of SubjectSessionRegistry and SessionId no longer recommends credentials as ids")
    void javadocNoLongerRecommendsCredentials() throws IOException {
      String registry = Files.readString(Path.of(
          "src/main/java/eu/jsentinel/jcustos/logout/SubjectSessionRegistry.java"));
      String sessionId = Files.readString(Path.of(
          "src/main/java/eu/jsentinel/jcustos/session/SessionId.java"));
      for (String text : List.of(registry, sessionId)) {
        assertFalse(text.contains("(a token, a Vaadin session id"), "a token as id");
        assertFalse(text.contains("a Servlet session id)"), "a Servlet session id as id");
        assertFalse(text.contains("an opaque token"), "an opaque token as id");
        assertFalse(text.contains("(token, session id"), "a token as id");
      }
      assertTrue(registry.contains("never the session cookie value or the"
          + " bearer token itself") || registry.contains("never the session cookie"),
          "the registry names what not to register");
    }
  }

  private static int occurrences(String text, String needle) {
    int count = 0;
    for (int at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
      count++;
    }
    return count;
  }

  private static String capturingStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }
}
