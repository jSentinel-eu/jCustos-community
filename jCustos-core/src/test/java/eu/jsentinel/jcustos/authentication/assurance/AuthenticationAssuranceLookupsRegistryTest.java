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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exit review RF03: {@link AuthenticationAssuranceLookups} holds several lookups - one per
 * adapter - instead of a single one that the adapter registered last replaced. Real lookups
 * (lambdas over real assurances); no mocks.
 */
@DisplayName("RF03 - AuthenticationAssuranceLookups: a registry of lookups")
class AuthenticationAssuranceLookupsRegistryTest {

  private static final Instant T0 = Instant.parse("2026-12-14T10:00:00Z");
  private static final AuthenticationAssurance ALICES = assurance("alice", "sref-alice");
  private static final AuthenticationAssurance BOBS = assurance("bob", "sref-bob");

  /** Answers only for alice - as the Vaadin lookup answers only for a Vaadin request. */
  private final AuthenticationAssuranceLookup aliceOnly =
      context -> isFor(context, "alice") ? Optional.of(ALICES) : Optional.empty();
  /** Answers only for bob - as the REST lookup answers only inside its request scope. */
  private final AuthenticationAssuranceLookup bobOnly =
      context -> isFor(context, "bob") ? Optional.of(BOBS) : Optional.empty();

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private static AuthenticationAssurance assurance(String subject, String sessionRef) {
    return AuthenticationAssurance.first(SessionId.of(sessionRef), TenantId.DEFAULT,
        SubjectId.of(subject), AuthenticationProof.password(T0), T0);
  }

  private static boolean isFor(AccessContext context, String subjectId) {
    return context.subject().map(JCustosSubject::subjectId).filter(subjectId::equals).isPresent();
  }

  private static AccessContext contextOf(String subjectId) {
    return new AccessContext(Optional.of(new JCustosSubject(subjectId, subjectId, Set.of(),
        Set.of())), "rest-endpoint", "/api/payments", "POST", Map.of());
  }

  @Test
  @DisplayName("two registered lookups each answer for their own requests, in either order")
  void twoLookups_answerSideBySide() {
    assertTrue(AuthenticationAssuranceLookups.add(aliceOnly));
    assertTrue(AuthenticationAssuranceLookups.add(bobOnly));
    assertEquals(Optional.of(ALICES), AuthenticationAssuranceLookups.find(contextOf("alice")));
    assertEquals(Optional.of(BOBS), AuthenticationAssuranceLookups.find(contextOf("bob")));
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(contextOf("carol")));

    AuthenticationAssuranceLookups.reset();
    AuthenticationAssuranceLookups.add(bobOnly);
    AuthenticationAssuranceLookups.add(aliceOnly);
    assertEquals(Optional.of(ALICES), AuthenticationAssuranceLookups.find(contextOf("alice")));
    assertEquals(Optional.of(BOBS), AuthenticationAssuranceLookups.find(contextOf("bob")));
  }

  @Test
  @DisplayName("add and remove work by identity; adding twice changes nothing")
  void addAndRemove_byIdentity() {
    assertTrue(AuthenticationAssuranceLookups.add(aliceOnly));
    assertFalse(AuthenticationAssuranceLookups.add(aliceOnly), "already registered");
    AuthenticationAssuranceLookups.add(bobOnly);
    assertEquals(List.of(aliceOnly, bobOnly), AuthenticationAssuranceLookups.registered());
    assertSame(bobOnly, AuthenticationAssuranceLookups.current().orElseThrow(),
        "current() answers the last lookup in asking order");

    assertTrue(AuthenticationAssuranceLookups.remove(aliceOnly));
    assertFalse(AuthenticationAssuranceLookups.remove(aliceOnly), "removed already");
    assertEquals(List.of(bobOnly), AuthenticationAssuranceLookups.registered());
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(contextOf("alice")),
        "the removed lookup is no longer asked");
    assertEquals(Optional.of(BOBS), AuthenticationAssuranceLookups.find(contextOf("bob")),
        "the other lookup stays");

    assertThrows(UnsupportedOperationException.class,
        () -> AuthenticationAssuranceLookups.registered().add(aliceOnly));
    assertThrows(NullPointerException.class, () -> AuthenticationAssuranceLookups.add(null));
    assertThrows(NullPointerException.class, () -> AuthenticationAssuranceLookups.remove(null));
  }

  @Test
  @DisplayName("the first non-empty answer counts; a later lookup is not asked")
  void firstNonEmptyAnswer_counts() {
    AtomicInteger laterAsked = new AtomicInteger();
    AuthenticationAssuranceLookups.add(context -> Optional.empty());
    AuthenticationAssuranceLookups.add(context -> Optional.of(ALICES));
    AuthenticationAssuranceLookups.add(context -> {
      laterAsked.incrementAndGet();
      return Optional.of(ALICES);
    });
    assertEquals(Optional.of(ALICES), AuthenticationAssuranceLookups.find(contextOf("alice")));
    assertEquals(0, laterAsked.get());
  }

  @Test
  @DisplayName("a failing or null-answering lookup reads as empty and the next one is asked")
  void failingLookup_isSkipped() {
    AuthenticationAssuranceLookups.add(context -> {
      throw new IllegalStateException("session sref-secret is gone");
    });
    AuthenticationAssuranceLookups.add(context -> null);
    AuthenticationAssuranceLookups.add(aliceOnly);
    assertEquals(Optional.of(ALICES), AuthenticationAssuranceLookups.find(contextOf("alice")));
  }

  @Test
  @DisplayName("CWE-384: a foreign first answer reads as empty and does not fall through")
  void foreignFirstAnswer_failsClosed() {
    AuthenticationAssuranceLookups.add(context -> Optional.of(BOBS));
    AuthenticationAssuranceLookups.add(aliceOnly);
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(contextOf("alice")),
        "bob's assurance never counts for alice, and the first answer is final");
    assertEquals(Optional.of(BOBS), AuthenticationAssuranceLookups.find(contextOf("bob")));
  }

  @Test
  @DisplayName("an assurance handed over in the attributes still comes before every lookup")
  void handedOverAssurance_comesFirst() {
    AuthenticationAssurance handedOver = assurance("alice", "sref-handed-over");
    AuthenticationAssuranceLookups.add(aliceOnly);
    AccessContext context = new AccessContext(Optional.of(new JCustosSubject("alice", "alice",
        Set.of(), Set.of())), "vaadin-view", "Admin", "navigate",
        Map.of(AuthenticationAssuranceLookups.ATTRIBUTE_KEY, handedOver));
    assertEquals(Optional.of(handedOver), AuthenticationAssuranceLookups.find(context));
  }

  @Test
  @DisplayName("use() replaces every registered lookup; reset() removes all")
  void use_replacesAll() {
    AuthenticationAssuranceLookups.add(aliceOnly);
    AuthenticationAssuranceLookups.add(bobOnly);
    AuthenticationAssuranceLookups.use(bobOnly);
    assertEquals(List.of(bobOnly), AuthenticationAssuranceLookups.registered());
    AuthenticationAssuranceLookups.use(bobOnly);
    assertEquals(List.of(bobOnly), AuthenticationAssuranceLookups.registered());

    AuthenticationAssuranceLookups.add(aliceOnly);
    AuthenticationAssuranceLookups.reset();
    assertTrue(AuthenticationAssuranceLookups.registered().isEmpty());
    assertTrue(AuthenticationAssuranceLookups.current().isEmpty());
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.find(contextOf("alice")));
  }

  @Test
  @DisplayName("addReplacing displaces only the matching lookups and keeps the others")
  void addReplacing_displacesOnlyItsKind() {
    AuthenticationAssuranceLookup earlierBob = context -> Optional.empty();
    AuthenticationAssuranceLookups.add(aliceOnly);
    AuthenticationAssuranceLookups.add(earlierBob);

    assertEquals(1, AuthenticationAssuranceLookups.addReplacing(
        lookup -> lookup == earlierBob || lookup == bobOnly, bobOnly));
    assertEquals(List.of(aliceOnly, bobOnly), AuthenticationAssuranceLookups.registered());
    assertEquals(0, AuthenticationAssuranceLookups.addReplacing(
        lookup -> lookup == bobOnly, bobOnly), "never displaces the lookup itself");
    assertEquals(List.of(aliceOnly, bobOnly), AuthenticationAssuranceLookups.registered());

    assertThrows(NullPointerException.class,
        () -> AuthenticationAssuranceLookups.addReplacing(null, bobOnly));
    assertThrows(NullPointerException.class,
        () -> AuthenticationAssuranceLookups.addReplacing(lookup -> true, null));
  }

  @Test
  @DisplayName("current() is the last lookup in asking order, also after re-adding an earlier one")
  void current_isTheLastInAskingOrder() {
    AuthenticationAssuranceLookups.add(aliceOnly);
    AuthenticationAssuranceLookups.add(bobOnly);

    assertFalse(AuthenticationAssuranceLookups.add(aliceOnly));
    assertSame(bobOnly, AuthenticationAssuranceLookups.current().orElseThrow(),
        "re-adding alice's lookup keeps its position, so it is not the last one");
    assertEquals(0, AuthenticationAssuranceLookups.addReplacing(lookup -> false, aliceOnly));
    assertEquals(List.of(aliceOnly, bobOnly), AuthenticationAssuranceLookups.registered());
    assertSame(bobOnly, AuthenticationAssuranceLookups.current().orElseThrow());
  }

  @Test
  @DisplayName("use() and addReplacing() swap in one step: a reader never sees an empty registry")
  void swaps_areAtomicForReaders() throws InterruptedException {
    AuthenticationAssuranceLookup otherAlice =
        context -> isFor(context, "alice") ? Optional.of(ALICES) : Optional.empty();
    AuthenticationAssuranceLookups.use(aliceOnly);
    AtomicBoolean writing = new AtomicBoolean(true);
    AtomicInteger missed = new AtomicInteger();
    CountDownLatch readerStarted = new CountDownLatch(1);
    Thread reader = Thread.ofPlatform().start(() -> {
      readerStarted.countDown();
      AccessContext alice = contextOf("alice");
      while (writing.get()) {
        if (AuthenticationAssuranceLookups.registered().isEmpty()
            || AuthenticationAssuranceLookups.find(alice).isEmpty()) {
          missed.incrementAndGet();
        }
      }
    });
    readerStarted.await();
    for (int round = 0; round < 20_000; round++) {
      AuthenticationAssuranceLookups.use(round % 2 == 0 ? otherAlice : aliceOnly);
      AuthenticationAssuranceLookups.addReplacing(lookup -> true,
          round % 2 == 0 ? aliceOnly : otherAlice);
    }
    writing.set(false);
    reader.join();

    assertEquals(0, missed.get(),
        "while one lookup was swapped for another, a request found no lookup to answer");
  }
}
