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

import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemorySubjectSessionRegistryTest {

  private final InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
  private final SubjectId alice = SubjectId.of("alice");
  private final SubjectId bob = SubjectId.of("bob");

  @Test
  @DisplayName("register + sessionsOf round-trip preserves insertion order")
  void registerRoundTrip() {
    registry.register(alice, "A");
    registry.register(alice, "B");
    registry.register(alice, "C");

    Collection<String> snapshot = registry.sessionsOf(alice);

    assertEquals(java.util.List.of("A", "B", "C"), java.util.List.copyOf(snapshot));
  }

  @Test
  @DisplayName("register is idempotent for the same (subject, session) pair")
  void registerIsIdempotent() {
    registry.register(alice, "A");
    registry.register(alice, "A");
    registry.register(alice, "A");

    assertEquals(1, registry.sessionsOf(alice).size());
  }

  @Test
  @DisplayName("sessions of different subjects don't bleed into each other")
  void subjectIsolation() {
    registry.register(alice, "A");
    registry.register(bob, "B");

    assertEquals(java.util.List.of("A"), java.util.List.copyOf(registry.sessionsOf(alice)));
    assertEquals(java.util.List.of("B"), java.util.List.copyOf(registry.sessionsOf(bob)));
  }

  @Test
  @DisplayName("unregister removes one specific (subject, session) pair")
  void unregisterRemovesPair() {
    registry.register(alice, "A");
    registry.register(alice, "B");

    registry.unregister(alice, "A");

    assertEquals(java.util.List.of("B"), java.util.List.copyOf(registry.sessionsOf(alice)));
  }

  @Test
  @DisplayName("unregister of an unknown pair is a no-op")
  void unregisterUnknownNoop() {
    registry.register(alice, "A");

    registry.unregister(alice, "B");
    registry.unregister(bob, "A");

    assertEquals(1, registry.sessionsOf(alice).size());
  }

  @Test
  @DisplayName("clearAll removes every session for the subject and returns the snapshot")
  void clearAllReturnsSnapshot() {
    registry.register(alice, "A");
    registry.register(alice, "B");
    registry.register(bob, "C");

    Collection<String> removed = registry.clearAll(alice);

    assertEquals(2, removed.size());
    assertTrue(removed.contains("A"));
    assertTrue(removed.contains("B"));
    assertTrue(registry.sessionsOf(alice).isEmpty());
    assertEquals(1, registry.sessionsOf(bob).size(),
        "clearAll must not touch other subjects");
  }

  @Test
  @DisplayName("clearAll on an unknown subject returns an empty snapshot")
  void clearAllUnknownReturnsEmpty() {
    Collection<String> removed = registry.clearAll(alice);
    assertTrue(removed.isEmpty());
  }

  @Test
  @DisplayName("sessionsOf returns an empty snapshot for unknown subjects")
  void sessionsOfUnknown() {
    assertTrue(registry.sessionsOf(alice).isEmpty());
  }

  @Test
  @DisplayName("register rejects null arguments")
  void registerRejectsNulls() {
    assertThrows(NullPointerException.class, () -> registry.register(null, "A"));
    assertThrows(NullPointerException.class, () -> registry.register(alice, null));
  }

  @Test
  @DisplayName("unregister of a null subject or session is a safe no-op")
  void unregisterNullSafe() {
    registry.unregister(null, "A");
    registry.unregister(alice, null);
    registry.unregister(null, null);
    // no throw, no state change
  }

  @Test
  @DisplayName("snapshot is independent of later registrations")
  void snapshotIsIndependent() {
    registry.register(alice, "A");
    Collection<String> snapshot = registry.sessionsOf(alice);

    registry.register(alice, "B");

    assertEquals(1, snapshot.size(),
        "earlier snapshot must not see later registrations");
  }

  /**
   * RF07 (SC074 rule for SL053): the total bound refuses a new registration instead of
   * forgetting the registration of another principal; the bound per principal displaces only
   * registrations of that principal.
   */
  @Nested
  @DisplayName("RF07: the total bound never forgets another principal's registration")
  class TotalBoundRefuses {

    private final SubjectId victim = SubjectId.of("victim");
    private final SubjectId attacker = SubjectId.of("attacker");

    @Test
    @DisplayName("bounds (1000, 5): victim/s1, then attacker registrations - the sixth is refused, clearAll(victim) still returns [s1]")
    void floodOfAnotherAccountIsRefused() {
      InMemorySubjectSessionRegistry bounded =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 1_000, 5);
      bounded.register(victim, "s1");
      for (int i = 1; i <= 4; i++) {
        bounded.register(attacker, "a" + i);
      }

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> bounded.register(attacker, "a5"));
      assertTrue(refused.getMessage().startsWith(
              InMemorySubjectSessionRegistry.CAPACITY_EXCEEDED_CODE),
          refused.getMessage());
      assertFalse(refused.getMessage().contains("attacker"), refused.getMessage());
      assertFalse(refused.getMessage().contains("a5"), refused.getMessage());
      assertEquals("session-registry-capacity-exceeded",
          InMemorySubjectSessionRegistry.CAPACITY_EXCEEDED_CODE);
      assertEquals(1, bounded.refusalCount());
      assertEquals(0, bounded.evictionCount());
      assertEquals(5, bounded.size());
      assertEquals(List.of("a1", "a2", "a3", "a4"),
          List.copyOf(bounded.sessionsOf(attacker)), "the refused registration is not held");

      assertEquals(List.of("s1"), List.copyOf(bounded.clearAll(victim)),
          "the victim's registration must survive the flood");
    }

    @Test
    @DisplayName("a logout of all sessions of the victim after the flood notifies the listener and audits LogoutPerformed for s1")
    void logoutOfAllSessionsStillReachesTheVictim() {
      InMemorySubjectSessionRegistry bounded =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 1_000, 5);
      bounded.register(victim, "s1");
      for (int i = 1; i <= 10; i++) {
        String sessionId = "a" + i;
        try {
          bounded.register(attacker, sessionId);
        } catch (IllegalStateException expected) {
          // refused at the total bound
        }
      }
      SubjectClearingLogoutServiceTest.RecordingAudit audit =
          new SubjectClearingLogoutServiceTest.RecordingAudit();
      SubjectClearingLogoutServiceTest.RecordingListener listener =
          new SubjectClearingLogoutServiceTest.RecordingListener();
      SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
          new SubjectClearingLogoutServiceTest.RecordingSubjectStore(), String.class, bounded,
          audit);
      service.addListener(listener);

      LogoutOutcome outcome = service.logoutWithOutcome(victim, LogoutScope.AllSessionsOfSubject);

      assertEquals(List.of("s1"), outcome.endedSessions());
      assertEquals(List.of(new SubjectClearingLogoutServiceTest.RecordingListener.Invocation(
          victim, "s1", LogoutScope.AllSessionsOfSubject)), listener.invocations);
      assertTrue(audit.events.stream()
          .filter(LogoutPerformed.class::isInstance)
          .map(LogoutPerformed.class::cast)
          .anyMatch(event -> SessionRef.of("s1").equals(event.sessionId())),
          "no LogoutPerformed for s1: " + audit.events);
      assertEquals(6, bounded.refusalCount());
    }

    @Test
    @DisplayName("at its own bound a principal displaces only its own oldest registration, also when the registry is full")
    void perPrincipalBoundDisplacesOnlyOwn() {
      InMemorySubjectSessionRegistry bounded =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 2, 3);
      bounded.register(victim, "s1");
      bounded.register(attacker, "a1");
      bounded.register(attacker, "a2");

      for (int i = 3; i <= 50; i++) {
        bounded.register(attacker, "a" + i);
      }

      assertEquals(List.of("a49", "a50"), List.copyOf(bounded.sessionsOf(attacker)));
      assertEquals(48, bounded.evictionCount());
      assertEquals(0, bounded.refusalCount());
      assertEquals(3, bounded.size());
      assertEquals(List.of("s1"), List.copyOf(bounded.sessionsOf(victim)),
          "only the attacker's own registrations are displaced");
      assertThrows(IllegalStateException.class, () -> bounded.register(victim, "s2"),
          "the victim is below its own bound and the registry is full");
      assertEquals(List.of("s1"), List.copyOf(bounded.clearAll(victim)));
    }

    @Test
    @DisplayName("an unregister makes room again; a repeated registration at the total bound is no refusal")
    void unregisterMakesRoom() {
      InMemorySubjectSessionRegistry bounded =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 10, 2);
      bounded.register(victim, "s1");
      bounded.register(attacker, "a1");
      bounded.register(attacker, "a1");
      assertEquals(0, bounded.refusalCount(), "a repeated registration changes nothing");
      assertThrows(IllegalStateException.class, () -> bounded.register(attacker, "a2"));

      bounded.unregister(attacker, "a1");
      bounded.register(attacker, "a2");
      assertEquals(List.of("a2"), List.copyOf(bounded.sessionsOf(attacker)));
      assertEquals(List.of("s1"), List.copyOf(bounded.sessionsOf(victim)));
    }

    @Test
    @DisplayName("the tenant-scoped register is refused at the total bound as well")
    void tenantScopedRegisterRefused() {
      TenantId acme = TenantId.of("acme");
      InMemorySubjectSessionRegistry bounded =
          new InMemorySubjectSessionRegistry(TenantId.DEFAULT, 10, 1);
      bounded.register(victim, "s1");
      assertThrows(IllegalStateException.class, () -> bounded.register(acme, victim, "s2"));
      assertTrue(bounded.sessionsOf(acme, victim).isEmpty());
      assertEquals(List.of("s1"), List.copyOf(bounded.sessionsOf(victim)));
    }
  }
}
