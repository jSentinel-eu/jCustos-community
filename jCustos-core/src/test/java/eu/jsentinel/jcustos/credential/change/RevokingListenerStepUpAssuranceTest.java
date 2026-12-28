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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC046 (CWE-613, CWE-672): {@link RevokingCredentialChangeListener.Builder#stepUp} removes the
 * step-up assurances of the account after every credential change, so that a session that
 * survives the change - or is resumed before the version check sees it - no longer meets a
 * step-up with a proof given with the revoked factor or the old password. Real assurance store
 * and step-up service; the failing store is a JDK dynamic proxy over the real one. No mocks.
 */
@DisplayName("SC046: RevokingCredentialChangeListener removes the step-up assurances")
class RevokingListenerStepUpAssuranceTest {

  static final Instant AT = Instant.parse("2026-12-22T09:00:00Z");
  static final TenantId ACME = new TenantId("acme");
  static final SessionId ALICE_SESSION = new SessionId("session-alice-s2");
  static final SessionId BOB_SESSION = new SessionId("session-bob-1");
  static final StepUpRequirement REQUIREMENT = StepUpRequirement.secondFactor(Duration.ofMinutes(5));

  final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(AT);
  final InMemoryAuthenticationAssuranceStore assurances = new InMemoryAuthenticationAssuranceStore();
  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();

  StoreBackedStepUpService stepUpOver(AuthenticationAssuranceStore store) {
    return new StoreBackedStepUpService(store, AvailableProofMethods.accepted(),
        AssuranceVocabulary.standard(), new CredentialTestKit.RecordingAudit(), clock);
  }

  void keyProof(SessionId session, TenantId tenant, SubjectId subject) {
    assurances.recordProof(session, tenant, subject,
        AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
  }

  @ParameterizedTest
  @EnumSource(CredentialChangeListener.Cause.class)
  @DisplayName("every cause removes the account's assurances, and only the account's")
  void everyCause_removesTheAssurances(CredentialChangeListener.Cause cause) {
    StoreBackedStepUpService stepUp = stepUpOver(assurances);
    SubjectId alice = SubjectId.of("alice");
    SubjectId bob = SubjectId.of("bob");
    keyProof(ALICE_SESSION, TenantId.DEFAULT, alice);
    keyProof(BOB_SESSION, TenantId.DEFAULT, bob);
    assertInstanceOf(StepUpCheck.Satisfied.class,
        stepUp.check(ALICE_SESSION, TenantId.DEFAULT, alice, REQUIREMENT));
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).stepUp(stepUp).failClosed().build();
    assertTrue(listener.removesAssurances());

    listener.credentialChanged("alice", cause, AT);

    assertTrue(assurances.find(ALICE_SESSION).isEmpty(), "the assurance of alice is removed");
    assertInstanceOf(StepUpCheck.Required.class,
        stepUp.check(ALICE_SESSION, TenantId.DEFAULT, alice, REQUIREMENT));
    assertTrue(assurances.find(BOB_SESSION).isPresent(), "bob keeps his assurance");
    assertInstanceOf(StepUpCheck.Satisfied.class,
        stepUp.check(BOB_SESSION, TenantId.DEFAULT, bob, REQUIREMENT));
  }

  @Test
  @DisplayName("the tenant of the change and the subject resolver are honoured")
  void tenantAndResolver() {
    StoreBackedStepUpService stepUp = stepUpOver(assurances);
    SubjectId resolved = SubjectId.of("uid-alice");
    keyProof(ALICE_SESSION, ACME, resolved);
    keyProof(BOB_SESSION, TenantId.DEFAULT, resolved);
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).stepUp(stepUp)
        .subjectResolver(username -> SubjectId.of("uid-" + username)).failClosed().build();

    listener.credentialChanged(ACME, "alice", CredentialChangeListener.Cause.ACCOUNT_COMPROMISED,
        AT);

    assertTrue(assurances.find(ALICE_SESSION).isEmpty(), "removed in the tenant of the change");
    assertTrue(assurances.find(BOB_SESSION).isPresent(),
        "the same subject id in another tenant keeps its assurance");
  }

  @Test
  @DisplayName("fail-closed: a failing assurance store is reported, the version is still raised")
  void failClosed_reportsAFailingStore() {
    AuthenticationAssuranceStore broken = (AuthenticationAssuranceStore) Proxy.newProxyInstance(
        AuthenticationAssuranceStore.class.getClassLoader(),
        new Class<?>[]{AuthenticationAssuranceStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("removeAllFor")) {
            throw new IllegalStateException("assurance store down");
          }
          try {
            return method.invoke(assurances, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).stepUp(stepUpOver(broken)).failClosed().build();

    IllegalStateException reported = assertThrows(IllegalStateException.class,
        () -> listener.credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET,
            AT));

    assertTrue(reported.getMessage().contains(
        RevokingCredentialChangeListener.STEP_UP_ASSURANCE_STEP), reported.getMessage());
    assertEquals(new JCustosVersion(1),
        versions.current(new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice"))));
  }

  @Test
  @DisplayName("without the step the listener says so and leaves the assurances")
  void withoutTheStep_nothingIsRemoved() {
    keyProof(ALICE_SESSION, TenantId.DEFAULT, SubjectId.of("alice"));
    RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
        .versionStore(versions).build();
    assertFalse(listener.removesAssurances());

    listener.credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_CHANGED, AT);

    assertTrue(assurances.find(ALICE_SESSION).isPresent());
  }
}
