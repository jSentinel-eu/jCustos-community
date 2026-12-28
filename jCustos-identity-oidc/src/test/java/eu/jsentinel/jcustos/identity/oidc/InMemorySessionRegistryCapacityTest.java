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
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 * 
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 * 
 * https://joinup.ec.europa.eu/software/page/eupl
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.oidc.api.SessionRegistration;
import eu.jsentinel.jcustos.oidc.api.SessionRegistryRefusal;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC074 (CWE-613, CWE-770): a registry entry is revocation state. Until 00.87.00 the bounded
 * registry forgot the session registered first, whatever its subject, so one account's logins
 * made another account's session unreachable for every IdP-initiated logout. Real registry, a
 * hand-written SLF4J logger and a settable clock; no mocks.
 */
@DisplayName("SC074 - InMemorySessionRegistry never silently forgets another subject's session")
class InMemorySessionRegistryCapacityTest {

  private static final String ISSUER = "https://idp.example";

  @Test
  @DisplayName("a flood of one subject displaces only its own oldest sessions, reported by tryRegister")
  void foreignSubjectIsNotDisplaced() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry(4, 2);
    registry.register(ISSUER, "victim-sub", Optional.of("v"), "victim-rp-session");

    for (int i = 0; i < 10; i++) {
      Result<SessionRegistration, SessionRegistryRefusal> outcome =
          registry.tryRegister(ISSUER, "attacker-sub", Optional.of("a" + i), "attacker-rp-" + i);
      SessionRegistration registration = outcome.getOrThrow();
      if (i < 2) {
        assertEquals(Optional.empty(), registration.displacedSessionId(), "registration " + i);
      } else {
        assertEquals(Optional.of("attacker-rp-" + (i - 2)), registration.displacedSessionId(),
            "registration " + i + " displaces the subject's own oldest session");
      }
      assertTrue(registry.trackedSessionCount() <= 4);
    }

    assertEquals(Set.of("victim-rp-session"),
        registry.terminate(ISSUER, Optional.empty(), Optional.of("v")),
        "the victim's session is still reachable for a logout by sid");
    assertEquals(Set.of("attacker-rp-8", "attacker-rp-9"),
        registry.terminate(ISSUER, Optional.of("attacker-sub"), Optional.empty()));
  }

  @Test
  @DisplayName("at the global bound a new registration is refused, every registered session stays reachable")
  void globalBoundRefuses() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry(4, 4);
    for (int i = 0; i < 4; i++) {
      assertTrue(registry.tryRegister(ISSUER, "user-" + i, Optional.of("sid-" + i), "rp-" + i)
          .isSuccess());
    }

    Result<SessionRegistration, SessionRegistryRefusal> refused =
        registry.tryRegister(ISSUER, "user-4", Optional.of("sid-4"), "rp-4");

    assertTrue(refused.isFailure());
    assertEquals(SessionRegistryRefusal.CAPACITY_EXCEEDED, refused.fold(ok -> null, e -> e).errorCode());
    assertEquals("oidc/session-registry-capacity-exceeded", SessionRegistryRefusal.CAPACITY_EXCEEDED);
    IllegalStateException thrown = assertThrows(IllegalStateException.class,
        () -> registry.register(ISSUER, "user-4", Optional.of("sid-4"), "rp-4"),
        "the void register fails closed as well");
    assertTrue(thrown.getMessage().startsWith(SessionRegistryRefusal.CAPACITY_EXCEEDED),
        thrown.getMessage());
    assertEquals(4, registry.trackedSessionCount());
    assertEquals(Set.of("rp-0"), registry.terminate(ISSUER, Optional.empty(), Optional.of("sid-0")));
    assertEquals(Set.of("rp-1"), registry.terminate(ISSUER, Optional.of("user-1"), Optional.empty()));
    assertEquals(Set.of("rp-2"), registry.terminate(ISSUER, Optional.empty(), Optional.of("sid-2")));
    assertEquals(Set.of("rp-3"), registry.terminate(ISSUER, Optional.of("user-3"), Optional.empty()));
    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.of("user-4"), Optional.empty()),
        "the refused session was never registered");
  }

  @Test
  @DisplayName("re-registering a known session id at the bound is neither refused nor displacing")
  void reRegistrationAtTheBound() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry(2, 2);
    registry.register(ISSUER, "alice", Optional.of("a1"), "rp-a1");
    registry.register(ISSUER, "bob", Optional.of("b1"), "rp-b1");

    SessionRegistration again =
        registry.tryRegister(ISSUER, "alice", Optional.of("a1-rotated"), "rp-a1").getOrThrow();

    assertEquals(Optional.empty(), again.displacedSessionId());
    assertEquals(2, registry.trackedSessionCount());
    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.empty(), Optional.of("a1")));
    assertEquals(Set.of("rp-a1"), registry.terminate(ISSUER, Optional.empty(), Optional.of("a1-rotated")));
  }

  @Test
  @DisplayName("a known session id moved to a subject at its bound displaces that subject's oldest, is never refused")
  void reRegistrationToAnotherSubjectAtItsBound() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry(3, 2);
    registry.register(ISSUER, "alice", Optional.empty(), "rp-a1");
    registry.register(ISSUER, "alice", Optional.empty(), "rp-a2");
    registry.register(ISSUER, "bob", Optional.empty(), "rp-b1");

    SessionRegistration moved =
        registry.tryRegister(ISSUER, "alice", Optional.empty(), "rp-b1").getOrThrow();

    assertEquals(Optional.of("rp-a1"), moved.displacedSessionId(),
        "the per-subject bound holds for a moved id as well");
    assertEquals(2, registry.trackedSessionCount());
    assertEquals(Set.of("rp-a2", "rp-b1"),
        registry.terminate(ISSUER, Optional.of("alice"), Optional.empty()));
    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.of("bob"), Optional.empty()));
  }

  @Test
  @DisplayName("terminate leaves other subjects untouched and does not resurrect terminated ids")
  void terminateLeavesOthersUntouched() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry();
    registry.register(ISSUER, "alice", Optional.of("a1"), "rp-a1");
    registry.register(ISSUER, "alice", Optional.of("a2"), "rp-a2");
    registry.register(ISSUER, "bob", Optional.of("b1"), "rp-b1");

    assertEquals(Set.of("rp-a1", "rp-a2"),
        registry.terminate(ISSUER, Optional.of("alice"), Optional.empty()));

    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.empty(), Optional.of("a1")));
    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.empty(), Optional.of("a2")));
    assertEquals(1, registry.trackedSessionCount());
    assertEquals(Set.of("rp-b1"), registry.terminate(ISSUER, Optional.empty(), Optional.of("b1")));
    assertEquals(0, registry.trackedSessionCount());
    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.of("bob"), Optional.empty()),
        "a session terminated by sid is gone from the subject index too");
  }

  @Test
  @DisplayName("1000 refusals give one WARN line with the code and no session id; a minute later the next line counts them")
  void refusalWarningIsThrottled() {
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    AtomicLong now = new AtomicLong(1L);
    InMemorySessionRegistry registry = new InMemorySessionRegistry(2, 2, log, now::get);
    registry.register(ISSUER, "user-a", Optional.empty(), "rp-session-a");
    registry.register(ISSUER, "user-b", Optional.empty(), "rp-session-b");

    for (int i = 0; i < 1_000; i++) {
      assertTrue(registry.tryRegister(ISSUER, "user-x" + i, Optional.of("sid-x" + i),
          "rp-secret-" + i).isFailure());
    }

    assertEquals(1, log.messages.size(), "one line per minute, not one per refusal: " + log.messages);
    assertEquals(Level.WARN, log.levels.getFirst());
    String line = log.messages.getFirst();
    assertTrue(line.startsWith(SessionRegistryRefusal.CAPACITY_EXCEEDED), line);
    assertFalse(line.contains("rp-secret") || line.contains("user-x") || line.contains("sid-x"),
        "the line names neither a session id nor a subject: " + line);

    now.addAndGet(InMemorySessionRegistry.WARN_INTERVAL.toNanos());
    registry.tryRegister(ISSUER, "user-y", Optional.empty(), "rp-secret-y");
    assertEquals(2, log.messages.size());
    assertTrue(log.messages.get(1).contains("(999 further refusal(s)"), log.messages.get(1));
  }

  @Test
  @DisplayName("a displaced session of the same subject is logged with its own code, throttled")
  void displacementWarningIsThrottled() {
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    InMemorySessionRegistry registry = new InMemorySessionRegistry(100, 1, log, () -> 5L);

    for (int i = 0; i < 50; i++) {
      registry.tryRegister(ISSUER, "alice", Optional.empty(), "rp-secret-" + i);
    }

    assertEquals(1, log.messages.size(), log.messages.toString());
    String line = log.messages.getFirst();
    assertTrue(line.startsWith(InMemorySessionRegistry.SUBJECT_CAPACITY_EXCEEDED_CODE), line);
    assertEquals("oidc/session-registry-subject-capacity-exceeded",
        InMemorySessionRegistry.SUBJECT_CAPACITY_EXCEEDED_CODE);
    assertFalse(line.contains("rp-secret") || line.contains("alice"), line);
    assertEquals(1, registry.trackedSessionCount());
  }

  @Test
  @DisplayName("the per-subject bound must be positive")
  void perSubjectBoundValidated() {
    assertThrows(IllegalArgumentException.class, () -> new InMemorySessionRegistry(4, 0));
    assertThrows(IllegalArgumentException.class, () -> new InMemorySessionRegistry(0, 4));
  }
}
