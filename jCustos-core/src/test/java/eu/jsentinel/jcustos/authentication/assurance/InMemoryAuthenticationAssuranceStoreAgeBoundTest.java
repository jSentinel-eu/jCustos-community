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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF02 (exit review of 00.86.00, CWE-770): a full in-memory assurance store drops the
 * assurances older than its maximum session lifetime before it refuses a new session. Until
 * then a store that had seen its bound of sign-ins refused every further session for good.
 * Real store, explicit instants - no mocks.
 */
@DisplayName("RF02 - the in-memory assurance store ages out what no live session can hold")
class InMemoryAuthenticationAssuranceStoreAgeBoundTest {

  private static final Instant T0 = Instant.parse("2026-12-14T08:00:00Z");
  private static final Duration LIFETIME = Duration.ofHours(1);
  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");

  private static SessionId session(int number) {
    return SessionId.of("rf02-session-" + number);
  }

  private static Result<AuthenticationAssurance, AssuranceStoreRefusal> record(
      AuthenticationAssuranceStore store, int session, Instant at) {
    return store.recordProof(session(session), TENANT, ALICE, AuthenticationProof.password(at), at);
  }

  @Test
  @DisplayName("maxEntries=3 with three sessions older than the lifetime accepts a fourth")
  void staleSessionsMakeRoom() {
    InMemoryAuthenticationAssuranceStore store =
        new InMemoryAuthenticationAssuranceStore(3, LIFETIME);
    for (int i = 1; i <= 3; i++) {
      record(store, i, T0).getOrThrow();
    }

    Instant later = T0.plus(LIFETIME).plusSeconds(1);
    AuthenticationAssurance fourth = record(store, 4, later).getOrThrow();

    assertEquals(later, fourth.updatedAt());
    assertEquals(1, store.size(), "the three aged-out sessions were dropped");
    assertEquals(Optional.empty(), store.find(session(1)));
    assertTrue(store.find(session(4)).isPresent());
  }

  @Test
  @DisplayName("a store full of sessions within the lifetime still refuses and keeps them all")
  void liveSessionsAreNeverDisplaced() {
    InMemoryAuthenticationAssuranceStore store =
        new InMemoryAuthenticationAssuranceStore(2, LIFETIME);
    record(store, 1, T0).getOrThrow();
    record(store, 2, T0.plusSeconds(60)).getOrThrow();

    Instant withinLifetime = T0.plus(LIFETIME);
    assertInstanceOf(AssuranceStoreRefusal.CapacityExceeded.class,
        record(store, 3, withinLifetime).fold(ok -> null, refusal -> refusal));
    assertEquals(2, store.size());
    assertTrue(store.find(session(1)).isPresent(), "an assurance exactly at the cutoff is kept");

    // a second refused attempt at the same instant does not change that either
    assertInstanceOf(AssuranceStoreRefusal.CapacityExceeded.class,
        record(store, 3, withinLifetime).fold(ok -> null, refusal -> refusal));
    assertEquals(2, store.size());
  }

  @Test
  @DisplayName("only the aged-out sessions go; a refreshed one stays")
  void onlyAgedOutSessionsGo() {
    InMemoryAuthenticationAssuranceStore store =
        new InMemoryAuthenticationAssuranceStore(3, LIFETIME);
    record(store, 1, T0).getOrThrow();
    record(store, 2, T0).getOrThrow();
    record(store, 3, T0).getOrThrow();
    // session 1 proves again later: its updatedAt moves on
    store.recordProof(session(1), TENANT, ALICE,
        AuthenticationProof.totp(T0.plus(Duration.ofMinutes(50))),
        T0.plus(Duration.ofMinutes(50))).getOrThrow();

    record(store, 4, T0.plus(LIFETIME).plusSeconds(1)).getOrThrow();

    assertTrue(store.find(session(1)).isPresent(), "the refreshed session is kept");
    assertEquals(Optional.empty(), store.find(session(2)));
    assertEquals(Optional.empty(), store.find(session(3)));
    assertEquals(2, store.size());
  }

  @Test
  @DisplayName("a refused scan does not keep a later one from making room")
  void aRefusedScanDoesNotBlockTheNext() {
    InMemoryAuthenticationAssuranceStore store =
        new InMemoryAuthenticationAssuranceStore(2, LIFETIME);
    record(store, 1, T0).getOrThrow();
    record(store, 2, T0.plus(Duration.ofMinutes(30))).getOrThrow();
    // full and nothing aged out yet: refused, and the scan notes when session 1 ages out
    assertInstanceOf(AssuranceStoreRefusal.CapacityExceeded.class,
        record(store, 3, T0.plus(Duration.ofMinutes(40))).fold(ok -> null, refusal -> refusal));

    record(store, 3, T0.plus(LIFETIME).plusSeconds(1)).getOrThrow();

    assertEquals(Optional.empty(), store.find(session(1)));
    assertTrue(store.find(session(2)).isPresent());
    assertTrue(store.find(session(3)).isPresent());
  }

  @Test
  @DisplayName("the default store bounds by the 12 hours of the secure default session policy")
  void defaultLifetime() {
    assertEquals(Duration.ofHours(12), AuthenticationAssuranceStore.DEFAULT_MAX_SESSION_LIFETIME);
    InMemoryAuthenticationAssuranceStore bounded = new InMemoryAuthenticationAssuranceStore(1);
    assertEquals(AuthenticationAssuranceStore.DEFAULT_MAX_SESSION_LIFETIME,
        bounded.maxSessionLifetime());
    record(bounded, 1, T0).getOrThrow();
    assertInstanceOf(AssuranceStoreRefusal.CapacityExceeded.class,
        record(bounded, 2, T0.plus(Duration.ofHours(12))).fold(ok -> null, refusal -> refusal));
    record(bounded, 2, T0.plus(Duration.ofHours(12)).plusSeconds(1)).getOrThrow();
    assertEquals(Optional.empty(), bounded.find(session(1)));
  }

  @Test
  @DisplayName("the lifetime must be positive")
  void lifetimeValidated() {
    assertThrows(NullPointerException.class,
        () -> new InMemoryAuthenticationAssuranceStore(1, null));
    assertThrows(IllegalArgumentException.class,
        () -> new InMemoryAuthenticationAssuranceStore(1, Duration.ZERO));
    assertThrows(IllegalArgumentException.class,
        () -> new InMemoryAuthenticationAssuranceStore(1, Duration.ofSeconds(-1)));
    // a lifetime beyond the range of Instant keeps everything instead of failing
    InMemoryAuthenticationAssuranceStore huge =
        new InMemoryAuthenticationAssuranceStore(1, Duration.ofSeconds(Long.MAX_VALUE));
    record(huge, 1, T0).getOrThrow();
    assertInstanceOf(AssuranceStoreRefusal.CapacityExceeded.class,
        record(huge, 2, T0.plusSeconds(1)).fold(ok -> null, refusal -> refusal));
  }
}
