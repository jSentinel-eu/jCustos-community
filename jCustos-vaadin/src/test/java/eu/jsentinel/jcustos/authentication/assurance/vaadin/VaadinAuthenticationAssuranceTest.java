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
package eu.jsentinel.jcustos.authentication.assurance.vaadin;

import com.svenruppert.functional.result.Result;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookup;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.RotationOutcome;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The assurance of Vaadin sessions (00.86.00, S5a; Architecture 6.10, CWE-384): proofs recorded
 * under the reference of the session id, the lookup behind
 * {@code PolicyContext.authenticationAssurance()}, and the rotation after a login - moved for the
 * same subject, dropped for anybody else and for a login whose id did not rotate.
 *
 * <p>Browserless with real Vaadin sessions, the real in-memory store and the real
 * {@link LoginSessionRotation}; no mocks.
 */
@DisplayName("S5a — VaadinAuthenticationAssurance")
class VaadinAuthenticationAssuranceTest extends BrowserlessTest {

  private final InMemorySubjectStore subjects = new InMemorySubjectStore();
  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    SubjectStores.setSubjectStore(subjects);
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    AuthenticationAssuranceLookups.reset();
    JCustosServiceResolver.resetAll();
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  private static SessionId keyOf(String liveId) {
    return SessionId.of(SessionRef.of(liveId));
  }

  private void bind(String subject) {
    subjects.setCurrentSubject(subject, String.class);
  }

  @Test
  @DisplayName("without a store nothing is recorded and no proof is seen")
  void noStore() {
    bind("alice");
    assertEquals(Optional.of(VaadinAuthenticationAssurance.NO_STORE), VaadinAuthenticationAssurance
        .recordProof(AuthenticationProof.password(Instant.now())).fold(ok -> null, Optional::of));
    assertEquals(Optional.empty(), VaadinAuthenticationAssurance.current());
    assertEquals(RotationOutcome.NO_STORE,
        VaadinAuthenticationAssurance.afterRotation("a", "b", true));
    assertFalse(VaadinAuthenticationAssurance.forgetCurrent());
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.current());
  }

  @Test
  @DisplayName("a proof is stored under the reference of the session id, never the id itself")
  void recordUnderReference() {
    VaadinAuthenticationAssurance.useStore(store);
    bind("alice");
    AuthenticationProof password = AuthenticationProof.password(Instant.now());

    AuthenticationAssurance recorded =
        VaadinAuthenticationAssurance.recordProof(password).getOrThrow();

    assertEquals(keyOf(liveId()), recorded.sessionId());
    assertTrue(SessionRef.isReference(recorded.sessionId().value()));
    assertEquals(Optional.empty(), store.find(SessionId.of(liveId())));
    assertEquals(SubjectId.of("alice"), recorded.subject());
    assertEquals(TenantId.DEFAULT, recorded.tenant());
    assertEquals(Optional.of(recorded), VaadinAuthenticationAssurance.current());
    assertEquals(keyOf(liveId()).value(),
        VaadinSession.getCurrent().getAttribute(VaadinAuthenticationAssurance.SESSION_ATTRIBUTE));
  }

  @Test
  @DisplayName("without a bound subject nothing is recorded")
  void noSubject() {
    VaadinAuthenticationAssurance.useStore(store);
    assertEquals(Optional.of(VaadinAuthenticationAssurance.NO_SUBJECT),
        VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()))
            .fold(ok -> null, Optional::of));
    assertEquals(0, store.size());
  }

  @Test
  @DisplayName("current() answers only with an assurance of the subject bound now (CWE-384)")
  void currentOnlyForBoundSubject() {
    VaadinAuthenticationAssurance.useStore(store);
    bind("alice");
    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()));
    bind("mallory");
    assertEquals(Optional.empty(), VaadinAuthenticationAssurance.current());
    assertTrue(VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.password(Instant.now())).isFailure(),
        "the store refuses a proof of another subject for the session");
  }

  @Test
  @DisplayName("the tenant comes from the SubjectIdResolver")
  void tenantFromResolver() {
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override
      public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override
      public TenantId tenantFor(String subject) {
        return TenantId.of("acme");
      }
    });
    VaadinAuthenticationAssurance.useStore(store);
    bind("alice");
    assertEquals(Optional.of(new VaadinAuthenticationAssurance.BoundSubject(TenantId.of("acme"),
        SubjectId.of("alice"))), VaadinAuthenticationAssurance.boundSubject());
    assertEquals(TenantId.of("acme"), VaadinAuthenticationAssurance
        .recordProof(AuthenticationProof.password(Instant.now())).getOrThrow().tenant());
  }

  @Test
  @DisplayName("login: the assurance of the same subject moves with the rotated id")
  void loginMovesAssurance() {
    VaadinAuthenticationAssurance.useStore(store);
    bind("alice");
    String before = liveId();
    AuthenticationProof key = AuthenticationProof.deviceBoundKey(Instant.now(), true);
    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()));
    VaadinAuthenticationAssurance.recordProof(key);

    LoginSessionRotation.Outcome outcome = LoginSessionRotation.afterLogin();

    assertTrue(outcome.rotated(), outcome.toString());
    assertNotEquals(before, liveId());
    assertEquals(Optional.empty(), store.find(keyOf(before)), "nothing is left under the old id");
    AuthenticationAssurance moved = store.find(keyOf(liveId())).orElseThrow();
    assertEquals(Optional.of(key), moved.proof(key.method()));
    assertEquals(Optional.of(moved), VaadinAuthenticationAssurance.current());
    assertEquals(keyOf(liveId()).value(),
        VaadinSession.getCurrent().getAttribute(VaadinAuthenticationAssurance.SESSION_ATTRIBUTE));
  }

  @Test
  @DisplayName("login: the assurance of another subject is dropped, not handed over (CWE-384)")
  void loginDropsOtherSubject() {
    VaadinAuthenticationAssurance.useStore(store);
    bind("mallory");
    String before = liveId();
    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.deviceBoundKey(Instant.now(),
        true));
    bind("alice");

    LoginSessionRotation.afterLogin();

    assertEquals(Optional.empty(), store.find(keyOf(before)));
    assertEquals(Optional.empty(), store.find(keyOf(liveId())));
    assertEquals(0, store.size());
    assertEquals(Optional.empty(), VaadinAuthenticationAssurance.current());
  }

  @Test
  @DisplayName("rotation outcomes: moved, other subject, nothing stored, not rotated, target taken")
  void rotationOutcomes() {
    VaadinAuthenticationAssurance.useStore(store);
    bind("alice");
    Instant now = Instant.now();
    assertEquals(RotationOutcome.NOTHING_STORED,
        VaadinAuthenticationAssurance.afterRotation(null, "new", true));
    assertEquals(RotationOutcome.NOTHING_STORED,
        VaadinAuthenticationAssurance.afterRotation("old", "new", true));

    store.recordProof(keyOf("old"), TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.password(now), now);
    assertEquals(RotationOutcome.MOVED,
        VaadinAuthenticationAssurance.afterRotation("old", "new", true));
    assertTrue(store.find(keyOf("new")).isPresent());

    assertEquals(RotationOutcome.DISCARDED_NOT_ROTATED,
        VaadinAuthenticationAssurance.afterRotation("new", "new", false));
    assertEquals(0, store.size());

    store.recordProof(keyOf("a"), TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.password(now), now);
    assertEquals(RotationOutcome.DISCARDED_NOT_ROTATED,
        VaadinAuthenticationAssurance.afterRotation("a", null, true),
        "a rotation without a new id is no rotation");

    store.recordProof(keyOf("b"), TenantId.DEFAULT, SubjectId.of("bob"),
        AuthenticationProof.password(now), now);
    assertEquals(RotationOutcome.DISCARDED_OTHER_SUBJECT,
        VaadinAuthenticationAssurance.afterRotation("b", "c", true));
    assertEquals(0, store.size());

    store.recordProof(keyOf("d"), TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.password(now), now);
    store.recordProof(keyOf("e"), TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.totp(now), now);
    assertEquals(RotationOutcome.DISCARDED_TARGET_OCCUPIED,
        VaadinAuthenticationAssurance.afterRotation("d", "e", true));
    assertEquals(0, store.size(), "nothing merged, both dropped");

    subjects.deleteCurrentSubject(String.class);
    store.recordProof(keyOf("f"), TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.password(now), now);
    assertEquals(RotationOutcome.DISCARDED_OTHER_SUBJECT,
        VaadinAuthenticationAssurance.afterRotation("f", "g", true),
        "without a bound subject nothing is carried over");
  }

  @Test
  @DisplayName("a failing store drops what it can and reports FAILED")
  void failingStore() {
    InMemoryAuthenticationAssuranceStore inner = new InMemoryAuthenticationAssuranceStore();
    Instant now = Instant.now();
    inner.recordProof(keyOf("old"), TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.password(now), now);
    VaadinAuthenticationAssurance.useStore(failingOn("rekey", inner));
    bind("alice");
    assertEquals(RotationOutcome.FAILED,
        VaadinAuthenticationAssurance.afterRotation("old", "new", true));
    assertEquals(0, inner.size());

    VaadinAuthenticationAssurance.useStore(failingOn("find", inner));
    assertEquals(Optional.empty(), VaadinAuthenticationAssurance.current());
  }

  @Test
  @DisplayName("forgetCurrent removes the session's assurance, after a rotation by the kept key")
  void forget() {
    VaadinAuthenticationAssurance.useStore(store);
    bind("alice");
    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()));
    assertTrue(VaadinAuthenticationAssurance.forgetCurrent());
    assertFalse(VaadinAuthenticationAssurance.forgetCurrent());

    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()));
    LoginSessionRotation.afterLogin();
    assertEquals(1, store.size());
    assertTrue(VaadinAuthenticationAssurance.forgetCurrent());
    assertEquals(0, store.size());
  }

  @Test
  @DisplayName("install: the end of the session removes its assurance")
  void sessionDestroyRemovesAssurance() {
    VaadinAuthenticationAssurance.useStore(store);
    Instant now = Instant.now();
    VaadinService service = VaadinSession.getCurrent().getService();
    // a second, real session of the same service that ends while the test's session lives on
    VaadinSession ending = endingSession(service);
    SessionId endingKey = keyOf("ending-session");
    store.recordProof(endingKey, TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.password(now), now);
    store.recordProof(keyOf("other-session"), TenantId.DEFAULT, SubjectId.of("bob"),
        AuthenticationProof.password(now), now);
    ending.lock();
    try {
      ending.setAttribute(VaadinAuthenticationAssurance.SESSION_ATTRIBUTE, endingKey.value());
    } finally {
      ending.unlock();
    }

    service.fireSessionDestroy(ending);
    assertEquals(2, store.size(), "without the listener the assurance outlives its session");

    VaadinAuthenticationAssurance.install(service);
    VaadinSession endingToo = endingSession(service);
    endingToo.lock();
    try {
      endingToo.setAttribute(VaadinAuthenticationAssurance.SESSION_ATTRIBUTE, endingKey.value());
    } finally {
      endingToo.unlock();
    }
    service.fireSessionDestroy(endingToo);

    assertEquals(Optional.empty(), store.find(endingKey),
        "the assurance does not outlive its session");
    assertTrue(store.find(keyOf("other-session")).isPresent(), "other sessions keep theirs");
  }

  @Test
  @DisplayName("a refused move other than an occupied target removes the assurance: FAILED")
  void refusedRekey() {
    Instant now = Instant.now();
    bind("alice");
    for (AssuranceStoreRefusal refusal : List.of(
        new AssuranceStoreRefusal.CapacityExceeded("assurance/capacity"),
        new AssuranceStoreRefusal.NotFound(),
        new AssuranceStoreRefusal.SubjectMismatch())) {
      InMemoryAuthenticationAssuranceStore inner = new InMemoryAuthenticationAssuranceStore();
      inner.recordProof(keyOf("old"), TenantId.DEFAULT, SubjectId.of("alice"),
          AuthenticationProof.password(now), now);
      VaadinAuthenticationAssurance.useStore(refusingRekey(refusal, inner));

      assertEquals(RotationOutcome.FAILED,
          VaadinAuthenticationAssurance.afterRotation("old", "new", true), refusal.toString());
      assertEquals(0, inner.size(), "nothing lingers under the retired id: " + refusal);
    }
  }

  @Test
  @DisplayName("policy: requireFreshProof sees the session's proofs through the registered lookup")
  void policyThroughLookup() {
    VaadinAuthenticationAssurance.useStore(store);
    bind("alice");
    Instant now = Instant.now();
    Clock clock = Clock.fixed(now, ZoneOffset.UTC);
    Policy policy = JCustosPolicies.requireFreshProof("delete",
        StepUpRequirement.securityKey(Duration.ofMinutes(5)), clock,
        AssuranceVocabulary.standard());
    PolicyContext context = new PolicyContext(new AccessContext(Optional.of(new JCustosSubject(
        "alice", "Alice", Set.of(), Set.of())), "vaadin-view", "Delete", "navigate", Map.of()),
        "delete");

    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(now));
    PolicyDecision.StepUpRequired stepUp =
        assertInstanceOf(PolicyDecision.StepUpRequired.class, policy.evaluate(context));
    assertEquals("HARDWARE", stepUp.methodToken());

    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.deviceBoundKey(now, true));
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(context));

    VaadinAuthenticationAssurance.reset();
    assertEquals(Optional.empty(), AuthenticationAssuranceLookups.current());
    assertInstanceOf(PolicyDecision.StepUpRequired.class, policy.evaluate(context));
  }

  @Test
  @DisplayName("RF03: useStore adds the lookup next to another adapter's; reset removes only its own")
  void useStoreAndReset_leaveOtherLookupsInPlace() {
    AuthenticationAssurance bobs = AuthenticationAssurance.first(SessionId.of("sref-bob"),
        TenantId.DEFAULT, SubjectId.of("bob"), AuthenticationProof.password(Instant.now()),
        Instant.now());
    AuthenticationAssuranceLookup otherAdapter = context -> context.subject()
        .filter(subject -> subject.subjectId().equals("bob")).map(subject -> bobs);
    AuthenticationAssuranceLookups.add(otherAdapter);

    VaadinAuthenticationAssurance.useStore(store);
    VaadinAuthenticationAssurance.useStore(store);
    assertEquals(2, AuthenticationAssuranceLookups.registered().size(),
        "the Vaadin lookup is added once, next to the other adapter's");
    assertEquals(otherAdapter, AuthenticationAssuranceLookups.registered().getFirst());

    VaadinAuthenticationAssurance.reset();
    assertEquals(Optional.empty(), VaadinAuthenticationAssurance.store(),
        "reset forgets the store");
    assertEquals(List.of(otherAdapter), AuthenticationAssuranceLookups.registered(),
        "reset removes the Vaadin lookup only");
    assertEquals(Optional.of(bobs), AuthenticationAssuranceLookups.find(new AccessContext(
        Optional.of(new JCustosSubject("bob", "Bob", Set.of(), Set.of())), "rest-endpoint",
        "/api/payments", "POST", Map.of())));
  }

  /** A real session of {@code service} with its own lock, outside the test's request. */
  private static VaadinSession endingSession(VaadinService service) {
    java.util.concurrent.locks.ReentrantLock lock = new java.util.concurrent.locks.ReentrantLock();
    return new VaadinSession(service) {
      @Override
      public java.util.concurrent.locks.Lock getLockInstance() {
        return lock;
      }
    };
  }

  private static eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore
      refusingRekey(AssuranceStoreRefusal refusal, InMemoryAuthenticationAssuranceStore inner) {
    return (eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore)
        java.lang.reflect.Proxy.newProxyInstance(
            VaadinAuthenticationAssuranceTest.class.getClassLoader(),
            new Class<?>[] {
                eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore.class},
            (proxy, method, args) -> {
              if (method.getName().equals("rekey")) {
                return Result.failure(refusal);
              }
              try {
                return method.invoke(inner, args);
              } catch (java.lang.reflect.InvocationTargetException e) {
                throw e.getCause();
              }
            });
  }

  private static eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore
      failingOn(String methodName, InMemoryAuthenticationAssuranceStore inner) {
    return (eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore)
        java.lang.reflect.Proxy.newProxyInstance(
            VaadinAuthenticationAssuranceTest.class.getClassLoader(),
            new Class<?>[] {
                eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore.class},
            (proxy, method, args) -> {
              if (method.getName().equals(methodName)) {
                throw new IllegalStateException("store down");
              }
              try {
                return method.invoke(inner, args);
              } catch (java.lang.reflect.InvocationTargetException e) {
                throw e.getCause();
              }
            });
  }
}
