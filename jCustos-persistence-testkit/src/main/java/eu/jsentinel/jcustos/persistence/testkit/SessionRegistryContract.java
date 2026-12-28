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
package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.oidc.api.SessionRegistration;
import eu.jsentinel.jcustos.oidc.api.SessionRegistry;
import eu.jsentinel.jcustos.oidc.api.SessionRegistryRefusal;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every OIDC {@link SessionRegistry} implementation must satisfy (SC074, continuing
 * SB89).
 *
 * <p>An entry of a session registry is revocation state: a Back-Channel or Front-Channel Logout
 * ends only the sessions the registry still knows. A bounded registry therefore never silently
 * forgets the live session of another subject to make room. The tests whose name starts with
 * {@code sc074} build a small registry through {@link #newBoundedRegistry(int, int)}: a flood of
 * one subject displaces at most that subject's own oldest sessions, each displacement is reported
 * by {@link SessionRegistry#tryRegister}, and a full registry refuses a new session with a code
 * ending in {@link CapacityBound#CAPACITY_EXCEEDED_SUFFIX}. A registry that evicts its oldest
 * entry whatever its subject fails them. Every binding declares its bound; an unbounded registry
 * returns {@code Optional.empty()}.
 *
 * @since 00.87.00
 */
@DisplayName("SessionRegistry — contract")
public interface SessionRegistryContract {

  /** The issuer every test registers under. */
  String ISSUER = "https://idp.contract.example";

  /**
   * @return a fresh, empty registry of the kind under test
   */
  SessionRegistry newRegistry();

  /**
   * A fresh, empty registry of the kind under test that holds at most {@code maxSessions}
   * sessions in all and at most {@code maxSessionsPerSubject} of one subject, for the capacity
   * tests. A registry without a bound returns {@code Optional.empty()}, which skips them. The
   * default fails the capacity tests with a message that asks the binding to override this
   * method.
   *
   * @param maxSessions           the global bound; the contract asks for a small one
   * @param maxSessionsPerSubject the bound per ({@code issuer}, {@code subject})
   * @return the registry; empty for a registry without a bound
   */
  default Optional<SessionRegistry> newBoundedRegistry(int maxSessions, int maxSessionsPerSubject) {
    return StoreBound.undeclaredRegistry();
  }

  @Test
  @DisplayName("terminate by sid ends one session, by subject every session of the subject")
  default void terminateBySidAndBySubject() {
    SessionRegistry registry = newRegistry();
    registry.register(ISSUER, "alice", Optional.of("a1"), "rp-a1");
    registry.register(ISSUER, "alice", Optional.of("a2"), "rp-a2");
    registry.register(ISSUER, "bob", Optional.of("b1"), "rp-b1");

    assertEquals(Set.of("rp-a1"), registry.terminate(ISSUER, Optional.empty(), Optional.of("a1")));
    assertEquals(Set.of("rp-a2"), registry.terminate(ISSUER, Optional.of("alice"), Optional.empty()));
    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.empty(), Optional.of("a1")),
        "a terminated session is not ended twice");
    assertEquals(Set.of("rp-b1"), registry.terminate(ISSUER, Optional.of("bob"), Optional.empty()));
  }

  @Test
  @DisplayName("unregister forgets one session")
  default void unregisterForgets() {
    SessionRegistry registry = newRegistry();
    registry.register(ISSUER, "alice", Optional.of("a1"), "rp-a1");
    registry.unregister("rp-a1");
    registry.unregister("unknown");
    assertEquals(Set.of(), registry.terminate(ISSUER, Optional.of("alice"), Optional.empty()));
  }

  @Test
  @DisplayName("SC074: a flood of one subject never makes another subject's session unreachable")
  default void sc074ForeignSessionSurvivesAFlood() {
    SessionRegistry registry = StoreBound.requireBounded(newBoundedRegistry(4, 2));
    registry.register(ISSUER, "victim", Optional.of("v"), "victim-rp");

    for (int i = 0; i < 10; i++) {
      Result<SessionRegistration, SessionRegistryRefusal> outcome =
          registry.tryRegister(ISSUER, "flooder", Optional.of("f" + i), "flooder-rp-" + i);
      Optional<String> displaced = outcome.fold(SessionRegistration::displacedSessionId,
          refusal -> Optional.empty());
      displaced.ifPresent(id -> assertTrue(id.startsWith("flooder-rp-"),
          "only the flooding subject's own session may be displaced, not " + id));
    }

    assertEquals(Set.of("victim-rp"), registry.terminate(ISSUER, Optional.empty(), Optional.of("v")),
        "the victim's session is still reachable for a logout");
  }

  @Test
  @DisplayName("SC074: a full registry refuses a new session and keeps every registered one")
  default void sc074FullRegistryRefuses() {
    SessionRegistry registry = StoreBound.requireBounded(newBoundedRegistry(3, 3));
    for (int i = 0; i < 3; i++) {
      registry.register(ISSUER, "user-" + i, Optional.of("sid-" + i), "rp-" + i);
    }

    Result<SessionRegistration, SessionRegistryRefusal> refused =
        registry.tryRegister(ISSUER, "user-3", Optional.of("sid-3"), "rp-3");

    assertTrue(refused.isFailure(), "a full registry must refuse, not forget another session");
    String code = refused.fold(ok -> "", SessionRegistryRefusal::errorCode);
    assertTrue(code.endsWith(CapacityBound.CAPACITY_EXCEEDED_SUFFIX), code);
    assertThrows(IllegalStateException.class,
        () -> registry.register(ISSUER, "user-3", Optional.of("sid-3"), "rp-3"),
        "register fails closed as well");
    for (int i = 0; i < 3; i++) {
      assertEquals(Set.of("rp-" + i),
          registry.terminate(ISSUER, Optional.empty(), Optional.of("sid-" + i)));
    }
  }
}
