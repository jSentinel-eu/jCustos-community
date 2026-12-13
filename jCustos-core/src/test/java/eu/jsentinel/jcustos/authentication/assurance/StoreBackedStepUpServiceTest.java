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
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit.MutableClock;
import eu.jsentinel.jcustos.credential.CredentialTestKit.RecordingAudit;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The step-up service over the in-memory assurance store (00.86.00, S5a; Architecture 4.3,
 * 5.4): freshness and maximum age at the service's clock, methods offered, fail-closed reads,
 * {@code StepUpSatisfied}. Real store, real clock subclass, recording audit - no mocks.
 */
@DisplayName("S5a — StoreBackedStepUpService")
class StoreBackedStepUpServiceTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration FIVE_MINUTES = Duration.ofMinutes(5);
  private static final SessionId SESSION = SessionId.of(SessionRef.of("session-cookie-1"));
  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SubjectId MALLORY = SubjectId.of("mallory");

  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore();
  private final MutableClock clock = new MutableClock(T0);
  private final RecordingAudit audit = new RecordingAudit();

  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  private StoreBackedStepUpService service(AvailableProofMethods available) {
    return new StoreBackedStepUpService(store, available, AssuranceVocabulary.standard(), audit,
        clock);
  }

  private StoreBackedStepUpService service() {
    return service(AvailableProofMethods.accepted());
  }

  @Test
  @DisplayName("a session without an assurance is asked for the step-up (fail closed)")
  void noAssurance() {
    StepUpCheck check = service().check(SESSION, TENANT, ALICE,
        StepUpRequirement.securityKey(FIVE_MINUTES));
    StepUpCheck.Required required = assertInstanceOf(StepUpCheck.Required.class, check);
    assertEquals(Set.of(ProofMethod.SECURITY_KEY), required.available());
    assertTrue(required.satisfiable());
  }

  @Test
  @DisplayName("freshness: a key proof meets the requirement until maxAge, not a nanosecond later")
  void freshnessAtTheServiceClock() {
    StoreBackedStepUpService service = service();
    StepUpRequirement requirement = StepUpRequirement.securityKey(FIVE_MINUTES);
    AuthenticationProof key = AuthenticationProof.deviceBoundKey(T0, true);
    assertTrue(service.recordProof(SESSION, TENANT, ALICE, key).isSuccess());

    assertEquals(new StepUpCheck.Satisfied(key),
        service.check(SESSION, TENANT, ALICE, requirement));
    clock.advance(FIVE_MINUTES);
    assertEquals(new StepUpCheck.Satisfied(key),
        service.check(SESSION, TENANT, ALICE, requirement));
    clock.advance(Duration.ofNanos(1));
    assertInstanceOf(StepUpCheck.Required.class,
        service.check(SESSION, TENANT, ALICE, requirement));
  }

  @Test
  @DisplayName("method HARDWARE: a fresh password or TOTP never meets securityKey(..)")
  void hardwareMethod() {
    StoreBackedStepUpService service = service();
    service.recordProof(SESSION, TENANT, ALICE, AuthenticationProof.password(T0));
    service.recordProof(SESSION, TENANT, ALICE, AuthenticationProof.totp(T0));
    StepUpRequirement hardware = StepUpRequirement.securityKey(FIVE_MINUTES);
    assertEquals("HARDWARE", hardware.stepUpMethod());
    assertInstanceOf(StepUpCheck.Required.class,
        service.check(SESSION, TENANT, ALICE, hardware));
    StepUpRequirement mfa = StepUpRequirement.secondFactor(FIVE_MINUTES);
    assertEquals("MFA", mfa.stepUpMethod());
    assertEquals(new StepUpCheck.Satisfied(AuthenticationProof.totp(T0)),
        service.check(SESSION, TENANT, ALICE, mfa));
  }

  @Test
  @DisplayName("the assurance of another subject never meets a requirement (CWE-384)")
  void otherSubject() {
    StoreBackedStepUpService service = service();
    service.recordProof(SESSION, TENANT, ALICE, AuthenticationProof.deviceBoundKey(T0, true));
    assertInstanceOf(StepUpCheck.Required.class, service.check(SESSION, TENANT, MALLORY,
        StepUpRequirement.securityKey(FIVE_MINUTES)));
    assertInstanceOf(StepUpCheck.Required.class, service.check(SESSION,
        TenantId.of("other-tenant"), ALICE, StepUpRequirement.securityKey(FIVE_MINUTES)));
    Result<AuthenticationAssurance, AssuranceStoreRefusal> refused = service.recordProof(SESSION,
        TENANT, MALLORY, AuthenticationProof.deviceBoundKey(T0, true));
    assertTrue(refused.isFailure());
  }

  @Test
  @DisplayName("available: the accepted methods the account can use; empty when it has none")
  void availableMethods() {
    StepUpRequirement mfa = StepUpRequirement.secondFactor(FIVE_MINUTES);
    StepUpCheck.Required onlyTotp = assertInstanceOf(StepUpCheck.Required.class,
        service((tenant, subject) -> EnumSet.of(ProofMethod.TOTP, ProofMethod.PASSWORD))
            .check(SESSION, TENANT, ALICE, mfa));
    assertEquals(Set.of(ProofMethod.TOTP), onlyTotp.available());

    StepUpCheck.Required none = assertInstanceOf(StepUpCheck.Required.class,
        service((tenant, subject) -> Set.of(ProofMethod.PASSWORD))
            .check(SESSION, TENANT, ALICE, mfa));
    assertEquals(Set.of(), none.available());
    assertFalse(none.satisfiable());

    StepUpCheck.Required nullAnswer = assertInstanceOf(StepUpCheck.Required.class,
        service((tenant, subject) -> null).check(SESSION, TENANT, ALICE, mfa));
    assertEquals(Set.of(), nullAnswer.available());

    StepUpCheck.Required failing = assertInstanceOf(StepUpCheck.Required.class,
        service((tenant, subject) -> {
          throw new IllegalStateException("account store down");
        }).check(SESSION, TENANT, ALICE, mfa));
    assertEquals(Set.of(), failing.available());

    // a set that breaks while it is read: what was read before the failure is not offered
    Set<ProofMethod> breaking = new java.util.AbstractSet<>() {
      @Override
      public java.util.Iterator<ProofMethod> iterator() {
        return new java.util.Iterator<>() {
          private boolean first = true;

          @Override
          public boolean hasNext() {
            return true;
          }

          @Override
          public ProofMethod next() {
            if (first) {
              first = false;
              return ProofMethod.SECURITY_KEY;
            }
            throw new IllegalStateException("account store down");
          }
        };
      }

      @Override
      public int size() {
        return 2;
      }
    };
    StepUpCheck.Required partial = assertInstanceOf(StepUpCheck.Required.class,
        service((tenant, subject) -> breaking).check(SESSION, TENANT, ALICE, mfa));
    assertEquals(Set.of(), partial.available());
  }

  @Test
  @DisplayName("the account's methods are asked for the subject of the check")
  void availableForTheSubject() {
    List<SubjectId> asked = new java.util.ArrayList<>();
    service((tenant, subject) -> {
      asked.add(subject);
      return Set.of(ProofMethod.SECURITY_KEY);
    }).check(SESSION, TENANT, ALICE, StepUpRequirement.securityKey(FIVE_MINUTES));
    assertEquals(List.of(ALICE), asked);
  }

  @Test
  @DisplayName("a failing store is read as no proof (fail closed)")
  void failingStore() {
    AuthenticationAssuranceStore failing = (AuthenticationAssuranceStore) java.lang.reflect.Proxy
        .newProxyInstance(getClass().getClassLoader(),
            new Class<?>[] {AuthenticationAssuranceStore.class}, (proxy, method, args) -> {
              throw new IllegalStateException("store down");
            });
    StoreBackedStepUpService service = new StoreBackedStepUpService(failing,
        AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit, clock);
    assertInstanceOf(StepUpCheck.Required.class, service.check(SESSION, TENANT, ALICE,
        StepUpRequirement.secondFactor(FIVE_MINUTES)));
  }

  @Test
  @DisplayName("completeStepUp records the proof, answers Satisfied and audits StepUpSatisfied")
  void completeStepUp() {
    StoreBackedStepUpService service = service();
    service.recordProof(SESSION, TENANT, ALICE, AuthenticationProof.password(T0));
    clock.advance(Duration.ofHours(1));
    Instant now = clock.instant();
    AuthenticationProof key = AuthenticationProof.deviceBoundKey(now, true);

    Result<StepUpCheck, AssuranceStoreRefusal> result = service.completeStepUp(SESSION, TENANT,
        ALICE, key, StepUpRequirement.securityKey(FIVE_MINUTES), "/admin/delete");

    assertEquals(Optional.of(new StepUpCheck.Satisfied(key)), result.toOptional());
    assertEquals(List.of(new StepUpSatisfied(now, "alice", "/admin/delete", "HARDWARE",
        ProofMethod.SECURITY_KEY, SESSION.value())), audit.events);
    assertEquals(2, store.find(SESSION).orElseThrow().proofs().size());
  }

  @Test
  @DisplayName("a proof that does not meet the requirement is recorded but answers Required, no audit")
  void completeStepUpWithoutUv() {
    StoreBackedStepUpService service = service();
    AuthenticationProof keyWithoutUv = AuthenticationProof.deviceBoundKey(T0, false);
    Result<StepUpCheck, AssuranceStoreRefusal> result = service.completeStepUp(SESSION, TENANT,
        ALICE, keyWithoutUv, StepUpRequirement.securityKey(FIVE_MINUTES), null);
    assertInstanceOf(StepUpCheck.Required.class, result.getOrThrow());
    assertTrue(audit.events.isEmpty());
    assertEquals(Optional.of(keyWithoutUv),
        store.find(SESSION).orElseThrow().proof(ProofMethod.SECURITY_KEY));
  }

  @Test
  @DisplayName("completeStepUp passes a store refusal on and audits nothing")
  void completeStepUpRefused() {
    StoreBackedStepUpService service = service();
    service.recordProof(SESSION, TENANT, ALICE, AuthenticationProof.password(T0));
    Result<StepUpCheck, AssuranceStoreRefusal> result = service.completeStepUp(SESSION, TENANT,
        MALLORY, AuthenticationProof.deviceBoundKey(T0, true),
        StepUpRequirement.securityKey(FIVE_MINUTES), null);
    assertTrue(result.isFailure());
    assertInstanceOf(AssuranceStoreRefusal.SubjectMismatch.class,
        result.fold(ignored -> null, refusal -> refusal));
    assertTrue(audit.events.isEmpty());
  }

  @Test
  @DisplayName("a failing audit sink does not undo the step-up")
  void failingAudit() {
    JCustosAuditService failing = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        throw new IllegalStateException("sink down");
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    };
    StoreBackedStepUpService service = new StoreBackedStepUpService(store,
        AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), failing, clock);
    AuthenticationProof key = AuthenticationProof.deviceBoundKey(T0, true);
    assertEquals(new StepUpCheck.Satisfied(key), service.completeStepUp(SESSION, TENANT, ALICE,
        key, StepUpRequirement.securityKey(FIVE_MINUTES), null).getOrThrow());
  }

  @Test
  @DisplayName("the default constructor audits through the registered audit service")
  void defaultConstructorUsesResolver() {
    JCustosServiceResolver.setJCustosAuditService(audit);
    StoreBackedStepUpService service = new StoreBackedStepUpService(store);
    AuthenticationProof key = AuthenticationProof.deviceBoundKey(Instant.now(), true);
    service.completeStepUp(SESSION, TENANT, ALICE, key,
        StepUpRequirement.securityKey(FIVE_MINUTES), null);
    assertEquals(1, audit.events.size());
    assertInstanceOf(StepUpSatisfied.class, audit.events.getFirst());
  }

  @Test
  @DisplayName("null arguments are refused")
  void nulls() {
    StoreBackedStepUpService service = service();
    StepUpRequirement requirement = StepUpRequirement.securityKey(FIVE_MINUTES);
    AuthenticationProof proof = AuthenticationProof.password(T0);
    assertThrows(NullPointerException.class, () -> service.check(null, TENANT, ALICE, requirement));
    assertThrows(NullPointerException.class, () -> service.check(SESSION, null, ALICE, requirement));
    assertThrows(NullPointerException.class, () -> service.check(SESSION, TENANT, null, requirement));
    assertThrows(NullPointerException.class, () -> service.check(SESSION, TENANT, ALICE, null));
    assertThrows(NullPointerException.class, () -> service.recordProof(null, TENANT, ALICE, proof));
    assertThrows(NullPointerException.class, () -> service.recordProof(SESSION, null, ALICE, proof));
    assertThrows(NullPointerException.class, () -> service.recordProof(SESSION, TENANT, null, proof));
    assertThrows(NullPointerException.class, () -> service.recordProof(SESSION, TENANT, ALICE, null));
    assertThrows(NullPointerException.class,
        () -> service.completeStepUp(SESSION, TENANT, ALICE, proof, null, null));
    assertThrows(NullPointerException.class, () -> new StoreBackedStepUpService(null));
    assertThrows(NullPointerException.class, () -> new StoreBackedStepUpService(store, null,
        AssuranceVocabulary.standard(), audit, clock));
    assertThrows(NullPointerException.class, () -> new StoreBackedStepUpService(store,
        AvailableProofMethods.accepted(), null, audit, clock));
    assertThrows(NullPointerException.class, () -> new StoreBackedStepUpService(store,
        AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), null, clock));
    assertThrows(NullPointerException.class, () -> new StoreBackedStepUpService(store,
        AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit, null));
  }
}
