package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.UpstreamAuthentication;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Contract every {@link AuthenticationAssuranceStore} must satisfy (00.86.00, S2b; Architecture
 * 3.5, 4.3; CWE-362, CWE-384, CWE-770): proofs accumulate one per method with the newest
 * winning, also under concurrent writes; a session never holds proofs of two subjects or of two
 * federated issuers, also when its first proofs race; withheld roles are replaced as a whole;
 * rotation moves and never merges; removal per session, per subject and by age; a bound that
 * refuses new sessions and changes nothing - after it dropped, since the exit review of 00.86.00
 * (RF02), the assurances older than the store's session lifetime.
 *
 * <p>The assurance is session data (open point 14): the default store lives as long as its
 * process, a persistent store (since S7, the Eclipse Store one) keeps it across a restart
 * together with the sessions. A binding implements {@link #newStore()}, declares its bound
 * ({@link #newBoundedStore(int)}, SB89) and its restart ({@link #reopen} for a durable store,
 * {@link #processScoped()} for one that lives as long as its process, SB90).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("AuthenticationAssuranceStore contract (S2b)")
public interface AuthenticationAssuranceStoreContract {

  /** Number of threads of the race tests. */
  int RACE_THREADS = 32;
  /** Session of most tests. */
  SessionId SESSION = SessionId.of("contract-session-1");
  /** A second session. */
  SessionId OTHER_SESSION = SessionId.of("contract-session-2");
  /** A second tenant. */
  TenantId OTHER_TENANT = new TenantId("contract-other-tenant");
  /** Subject of most tests. */
  SubjectId ALICE = SubjectId.of("alice");
  /** Another subject. */
  SubjectId BOB = SubjectId.of("bob");
  /** Time of the first proof. */
  Instant T0 = Instant.parse("2026-12-13T10:00:00Z");

  /** @return a fresh, empty store without a bound the tests could reach */
  AuthenticationAssuranceStore newStore();

  /**
   * A fresh store holding at most {@code maxEntries} sessions, or empty for a store without a
   * bound. The default fails the capacity test (SB89).
   *
   * @param maxEntries the bound
   * @return the store, or empty
   */
  default Optional<AuthenticationAssuranceStore> newBoundedStore(int maxEntries) {
    return StoreBound.undeclared();
  }

  /**
   * A fresh store holding at most {@code maxEntries} sessions that drops, when full, the
   * assurances older than {@code maxSessionLifetime} (RF02), or empty for a store without such
   * an age bound - the age-bound tests are then skipped. Added in 00.86.00 (RF02); the default
   * keeps bindings written before compiling.
   *
   * @param maxEntries         the bound
   * @param maxSessionLifetime the maximum session lifetime
   * @return the store, or empty
   */
  default Optional<AuthenticationAssuranceStore> newBoundedStore(int maxEntries,
                                                                 Duration maxSessionLifetime) {
    return Optional.empty();
  }

  /**
   * The store after a restart; see {@link StoreRestart}. Added in 00.86.00 (S7) for the
   * persistent stores.
   *
   * @param store the store the test wrote to
   * @return the restarted store
   */
  default AuthenticationAssuranceStore reopen(AuthenticationAssuranceStore store) {
    return store;
  }

  /** @return {@code true} for a store that lives as long as its process */
  default boolean processScoped() {
    return false;
  }

  // ---------------------------------------------------------------- helpers

  /**
   * A proof of {@code method} at {@code at}.
   *
   * @param method the method; not {@link ProofMethod#FEDERATED}
   * @param at     the time
   * @return the proof
   */
  default AuthenticationProof proof(ProofMethod method, Instant at) {
    return switch (method) {
      case PASSWORD -> AuthenticationProof.password(at);
      case TOTP -> AuthenticationProof.totp(at);
      case RECOVERY_CODE -> AuthenticationProof.recoveryCode(at);
      case ENROLMENT_LINK -> AuthenticationProof.enrolmentLink(at);
      case SECURITY_KEY -> AuthenticationProof.deviceBoundKey(at, true);
      case FEDERATED -> federated("https://idp.example.org", at);
    };
  }

  /**
   * A federated proof.
   *
   * @param issuer the issuer
   * @param at     the time
   * @return the proof
   */
  default AuthenticationProof federated(String issuer, Instant at) {
    return AuthenticationProof.federated(at, new UpstreamAuthentication(issuer, Optional.empty(),
        Set.of("pwd"), AssuranceLevel.SINGLE_FACTOR));
  }

  /**
   * Records a proof of {@link #ALICE} and fails the test if the store refuses.
   *
   * @param store   the store
   * @param session the session
   * @param proof   the proof
   * @return the assurance after the change
   */
  default AuthenticationAssurance recorded(AuthenticationAssuranceStore store, SessionId session,
                                           AuthenticationProof proof) {
    Result<AuthenticationAssurance, AssuranceStoreRefusal> result =
        store.recordProof(session, TenantId.DEFAULT, ALICE, proof, proof.at());
    assertTrue(result.isSuccess(), () -> "recordProof must succeed: " + result);
    return result.getOrThrow();
  }

  /**
   * The refusal of a failed result, or a failed test.
   *
   * @param result the result
   * @param type   the expected refusal type
   * @param <T>    the refusal type
   * @return the refusal
   */
  default <T extends AssuranceStoreRefusal> T refusal(
      Result<AuthenticationAssurance, AssuranceStoreRefusal> result, Class<T> type) {
    if (result instanceof Result.Failure<AuthenticationAssurance, AssuranceStoreRefusal> f) {
      return assertInstanceOf(type, f.error());
    }
    return fail("expected a refusal " + type.getSimpleName() + ", got " + result);
  }

  // ---------------------------------------------------------------- proofs

  /** The first proof creates the assurance; later proofs accumulate one per method. */
  @Test
  @DisplayName("proofs accumulate one per method, the newest of a method wins")
  default void proofsAccumulateOnePerMethod() {
    AuthenticationAssuranceStore store = newStore();
    AuthenticationAssurance first = recorded(store, SESSION,
        proof(ProofMethod.PASSWORD, T0));
    assertEquals(List.of(proof(ProofMethod.PASSWORD, T0)), first.proofs());
    assertEquals(Set.of(), first.withheldRoles());
    recorded(store, SESSION, proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(10)));
    recorded(store, SESSION, proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(300)));
    AuthenticationAssurance afterOld = recorded(store, SESSION,
        proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(20)));
    assertEquals(List.of(proof(ProofMethod.PASSWORD, T0),
        proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(300))), afterOld.proofs(),
        "an older proof of a method never replaces a newer one");
    assertEquals(Optional.of(afterOld), store.find(SESSION));
    assertEquals(Optional.empty(), store.find(OTHER_SESSION));
  }

  /** A session never takes a proof of another tenant or subject. */
  @Test
  @DisplayName("a proof of another subject or tenant is refused")
  default void foreignProofIsRefused() {
    AuthenticationAssuranceStore store = newStore();
    AuthenticationAssurance alice = recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    refusal(store.recordProof(SESSION, TenantId.DEFAULT, BOB,
        proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(1)), T0.plusSeconds(1)),
        AssuranceStoreRefusal.SubjectMismatch.class);
    refusal(store.recordProof(SESSION, OTHER_TENANT, ALICE,
        proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(1)), T0.plusSeconds(1)),
        AssuranceStoreRefusal.SubjectMismatch.class);
    assertEquals(Optional.of(alice), store.find(SESSION));
  }

  /** A federated proof of another issuer is refused. */
  @Test
  @DisplayName("a federated proof of another issuer is refused")
  default void otherIssuerIsRefused() {
    AuthenticationAssuranceStore store = newStore();
    recorded(store, SESSION, federated("https://idp.example.org", T0));
    AuthenticationAssurance same = recorded(store, SESSION,
        federated("https://idp.example.org", T0.plusSeconds(5)));
    refusal(store.recordProof(SESSION, TenantId.DEFAULT, ALICE,
        federated("https://evil.example.org", T0.plusSeconds(9)), T0.plusSeconds(9)),
        AssuranceStoreRefusal.SubjectMismatch.class);
    assertEquals(Optional.of(same), store.find(SESSION));
  }

  /** Concurrent proofs of one session are all kept, the newest of each method winning. */
  @Test
  @DisplayName("concurrent proofs: none lost, the newest of each method wins")
  default void concurrentProofsAreAllKept() throws Exception {
    AuthenticationAssuranceStore store = newStore();
    List<ProofMethod> methods = List.of(ProofMethod.PASSWORD, ProofMethod.SECURITY_KEY,
        ProofMethod.TOTP, ProofMethod.RECOVERY_CODE);
    ContractRace.run(RACE_THREADS, i -> () -> store.recordProof(SESSION, TenantId.DEFAULT,
        ALICE, proof(methods.get(i % methods.size()), T0.plusSeconds(i)), T0.plusSeconds(i))
        .getOrThrow());
    Map<ProofMethod, Instant> newest = new EnumMap<>(ProofMethod.class);
    for (int i = 0; i < RACE_THREADS; i++) {
      newest.merge(methods.get(i % methods.size()), T0.plusSeconds(i),
          (a, b) -> a.isAfter(b) ? a : b);
    }
    AuthenticationAssurance stored = store.find(SESSION).orElseThrow();
    assertEquals(methods.size(), stored.proofs().size(), "one proof per method, none lost");
    newest.forEach((method, at) ->
        assertEquals(Optional.of(at), stored.proof(method).map(AuthenticationProof::at),
            "the newest proof of " + method + " wins"));
  }

  /** Two subjects racing for a new session: the session belongs to exactly one. */
  @Test
  @DisplayName("concurrent first proofs of two subjects: the session belongs to one")
  default void racingSubjectsGetOneOwner() throws Exception {
    AuthenticationAssuranceStore store = newStore();
    List<Result<AuthenticationAssurance, AssuranceStoreRefusal>> results =
        ContractRace.run(RACE_THREADS, i -> () -> store.recordProof(SESSION, TenantId.DEFAULT,
            i % 2 == 0 ? ALICE : BOB, proof(ProofMethod.PASSWORD, T0.plusSeconds(i)),
            T0.plusSeconds(i)));
    SubjectId owner = store.find(SESSION).orElseThrow().subject();
    for (Result<AuthenticationAssurance, AssuranceStoreRefusal> result : results) {
      if (result.isSuccess()) {
        assertEquals(owner, result.getOrThrow().subject(),
            "every accepted proof belongs to the session's subject");
      } else {
        refusal(result, AssuranceStoreRefusal.SubjectMismatch.class);
      }
    }
    assertEquals(RACE_THREADS / 2, results.stream().filter(Result::isSuccess).count(),
        "exactly the proofs of the owner are accepted");
  }

  // ---------------------------------------------------------------- withheld roles

  /** Withheld roles are replaced as a whole and keep the proofs. */
  @Test
  @DisplayName("withholdRoles replaces the set and keeps the proofs")
  default void withholdRolesReplacesTheSet() {
    AuthenticationAssuranceStore store = newStore();
    AuthenticationAssurance first = recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    AuthenticationAssurance withheld = store.withholdRoles(SESSION,
        Set.of(new RoleName("admin"), new RoleName("office")), T0.plusSeconds(1)).getOrThrow();
    assertEquals(Set.of(new RoleName("admin"), new RoleName("office")),
        withheld.withheldRoles());
    assertEquals(first.proofs(), withheld.proofs());
    AuthenticationAssurance released = store.withholdRoles(SESSION, Set.of(), T0.plusSeconds(2))
        .getOrThrow();
    assertEquals(Set.of(), released.withheldRoles());
    assertEquals(Optional.of(released), store.find(SESSION));
    refusal(store.withholdRoles(OTHER_SESSION, Set.of(new RoleName("admin")), T0),
        AssuranceStoreRefusal.NotFound.class);
    assertEquals(Optional.empty(), store.find(OTHER_SESSION));
  }

  // ---------------------------------------------------------------- rotation

  /** Rekey moves the assurance and never merges. */
  @Test
  @DisplayName("rekey moves the assurance to the new id and never merges")
  default void rekeyMovesAndNeverMerges() {
    AuthenticationAssuranceStore store = newStore();
    AuthenticationAssurance before = recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    store.withholdRoles(SESSION, Set.of(new RoleName("admin")), T0).getOrThrow();
    AuthenticationAssurance moved = store.rekey(SESSION, OTHER_SESSION).getOrThrow();
    assertEquals(OTHER_SESSION, moved.sessionId());
    assertEquals(before.proofs(), moved.proofs());
    assertEquals(Set.of(new RoleName("admin")), moved.withheldRoles());
    assertEquals(Optional.empty(), store.find(SESSION));
    assertEquals(Optional.of(moved), store.find(OTHER_SESSION));
    refusal(store.rekey(SESSION, OTHER_SESSION), AssuranceStoreRefusal.NotFound.class);
    assertEquals(moved, store.rekey(OTHER_SESSION, OTHER_SESSION).getOrThrow());

    AuthenticationAssurance bob = store.recordProof(SESSION, TenantId.DEFAULT, BOB,
        proof(ProofMethod.PASSWORD, T0), T0).getOrThrow();
    refusal(store.rekey(SESSION, OTHER_SESSION), AssuranceStoreRefusal.TargetOccupied.class);
    assertEquals(Optional.of(bob), store.find(SESSION));
    assertEquals(Optional.of(moved), store.find(OTHER_SESSION));
  }

  // ---------------------------------------------------------------- removal

  /** Removal per session, per subject and by age. */
  @Test
  @DisplayName("remove, removeAllFor and purgeUpdatedBefore are scoped")
  default void removalIsScoped() {
    AuthenticationAssuranceStore store = newStore();
    recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    recorded(store, OTHER_SESSION, proof(ProofMethod.PASSWORD, T0.plusSeconds(100)));
    SessionId bobs = SessionId.of("contract-session-bob");
    store.recordProof(bobs, TenantId.DEFAULT, BOB, proof(ProofMethod.PASSWORD, T0), T0)
        .getOrThrow();
    SessionId foreign = SessionId.of("contract-session-foreign");
    store.recordProof(foreign, OTHER_TENANT, ALICE, proof(ProofMethod.PASSWORD, T0), T0)
        .getOrThrow();

    assertEquals(3, store.purgeUpdatedBefore(T0.plusSeconds(50)),
        "the three sessions last changed at T0 are purged");
    assertEquals(Optional.empty(), store.find(SESSION));
    assertTrue(store.find(OTHER_SESSION).isPresent());

    store.recordProof(bobs, TenantId.DEFAULT, BOB, proof(ProofMethod.PASSWORD, T0), T0)
        .getOrThrow();
    store.recordProof(foreign, OTHER_TENANT, ALICE, proof(ProofMethod.PASSWORD, T0), T0)
        .getOrThrow();
    assertEquals(1, store.removeAllFor(TenantId.DEFAULT, ALICE));
    assertEquals(Optional.empty(), store.find(OTHER_SESSION));
    assertTrue(store.find(foreign).isPresent(), "the same name in another tenant stays");
    assertTrue(store.remove(bobs));
    assertFalse(store.remove(bobs));
    assertEquals(Optional.empty(), store.find(bobs));
  }

  // ---------------------------------------------------------------- bounds

  /** A full store refuses a new session; existing sessions keep working. */
  @Test
  @DisplayName("a full store refuses a new session and displaces nothing")
  default void fullStoreRefusesNewSessions() {
    AuthenticationAssuranceStore store = StoreBound.requireBounded(newBoundedStore(1));
    recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    AssuranceStoreRefusal.CapacityExceeded full = refusal(store.recordProof(OTHER_SESSION,
        TenantId.DEFAULT, ALICE, proof(ProofMethod.PASSWORD, T0), T0),
        AssuranceStoreRefusal.CapacityExceeded.class);
    assertTrue(full.code().endsWith(CapacityBound.CAPACITY_EXCEEDED_SUFFIX), full.code());
    assertEquals(Optional.empty(), store.find(OTHER_SESSION));
    AuthenticationAssurance second = recorded(store, SESSION,
        proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(1)));
    assertEquals(2, second.proofs().size(), "the stored session still takes proofs");
  }

  /**
   * RF02 (CWE-770): a full store drops the assurances older than its session lifetime before it
   * refuses; one within the lifetime is never displaced.
   */
  @Test
  @DisplayName("a full store makes room by dropping the sessions older than its lifetime")
  default void fullStoreDropsAgedOutSessions() {
    Duration lifetime = Duration.ofHours(1);
    Optional<AuthenticationAssuranceStore> declared = newBoundedStore(2, lifetime);
    Assumptions.assumeTrue(declared.isPresent(), "the store declares no age bound");
    AuthenticationAssuranceStore store = declared.get();
    SessionId third = SessionId.of("contract-session-3");
    recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    store.recordProof(OTHER_SESSION, TenantId.DEFAULT, ALICE,
        proof(ProofMethod.PASSWORD, T0.plus(Duration.ofMinutes(30))),
        T0.plus(Duration.ofMinutes(30))).getOrThrow();

    refusal(store.recordProof(third, TenantId.DEFAULT, ALICE,
        proof(ProofMethod.PASSWORD, T0.plus(lifetime)), T0.plus(lifetime)),
        AssuranceStoreRefusal.CapacityExceeded.class);
    assertTrue(store.find(SESSION).isPresent(), "a session at the cutoff is kept");

    Instant later = T0.plus(lifetime).plusSeconds(1);
    store.recordProof(third, TenantId.DEFAULT, ALICE, proof(ProofMethod.PASSWORD, later), later)
        .getOrThrow();
    assertEquals(Optional.empty(), store.find(SESSION), "the aged-out session made room");
    assertTrue(store.find(OTHER_SESSION).isPresent(), "the session within the lifetime stays");
    assertTrue(store.find(third).isPresent());
  }

  /**
   * RF02: a durable store that was full of aged-out assurances when it was closed admits a new
   * session after the restart - the outage does not outlive it.
   */
  @Test
  @DisplayName("a store full of aged-out sessions admits a new one after a restart")
  default void fullStoreOfAgedOutSessionsAdmitsAfterRestart() {
    Duration lifetime = Duration.ofHours(1);
    Optional<AuthenticationAssuranceStore> declared = newBoundedStore(2, lifetime);
    Assumptions.assumeTrue(declared.isPresent(), "the store declares no age bound");
    Assumptions.assumeFalse(processScoped(), "a process-scoped store starts empty");
    AuthenticationAssuranceStore store = declared.get();
    recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    recorded(store, OTHER_SESSION, proof(ProofMethod.PASSWORD, T0));

    AuthenticationAssuranceStore restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());
    assertTrue(restarted.find(SESSION).isPresent(), "the full table survived the restart");
    SessionId third = SessionId.of("contract-session-3");
    Instant later = T0.plus(lifetime).plusSeconds(1);
    restarted.recordProof(third, TenantId.DEFAULT, ALICE, proof(ProofMethod.PASSWORD, later),
        later).getOrThrow();
    assertTrue(restarted.find(third).isPresent());
    assertEquals(Optional.empty(), restarted.find(SESSION));
    assertEquals(Optional.empty(), restarted.find(OTHER_SESSION));
  }

  // ---------------------------------------------------------------- restart

  /**
   * Proofs, withheld roles and the version survive a restart, and so do the rules: another
   * subject is still refused, a rotation still moves and never merges.
   */
  @Test
  @DisplayName("proofs, withheld roles and the version survive a restart")
  default void assurancesSurviveRestart() {
    AuthenticationAssuranceStore store = newStore();
    recorded(store, SESSION, proof(ProofMethod.PASSWORD, T0));
    recorded(store, SESSION, proof(ProofMethod.SECURITY_KEY, T0.plusSeconds(1)));
    AuthenticationAssurance before = store.withholdRoles(SESSION, Set.of(new RoleName("admin")),
        T0.plusSeconds(2)).getOrThrow();
    store.recordProof(OTHER_SESSION, OTHER_TENANT, BOB, federated("https://idp.example.org", T0),
        T0).getOrThrow();

    AuthenticationAssuranceStore restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());
    assertEquals(Optional.of(before), restarted.find(SESSION));
    AuthenticationAssurance federatedAfter = restarted.find(OTHER_SESSION).orElseThrow();
    assertEquals("https://idp.example.org", federatedAfter.proof(ProofMethod.FEDERATED)
        .flatMap(AuthenticationProof::upstream).orElseThrow().issuer());
    refusal(restarted.recordProof(SESSION, TenantId.DEFAULT, BOB,
        proof(ProofMethod.TOTP, T0.plusSeconds(3)), T0.plusSeconds(3)),
        AssuranceStoreRefusal.SubjectMismatch.class);
    refusal(restarted.recordProof(OTHER_SESSION, OTHER_TENANT, BOB,
        federated("https://other-idp.example.org", T0.plusSeconds(3)), T0.plusSeconds(3)),
        AssuranceStoreRefusal.SubjectMismatch.class);
    refusal(restarted.rekey(SESSION, OTHER_SESSION), AssuranceStoreRefusal.TargetOccupied.class);
    AuthenticationAssurance next = recorded(restarted, SESSION,
        proof(ProofMethod.TOTP, T0.plusSeconds(4)));
    assertEquals(before.version() + 1, next.version());
    assertEquals(Set.of(new RoleName("admin")), next.withheldRoles());
  }
}
