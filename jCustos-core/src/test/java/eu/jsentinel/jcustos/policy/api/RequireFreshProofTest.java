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
package eu.jsentinel.jcustos.policy.api;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.credential.CredentialTestKit.MutableClock;
import eu.jsentinel.jcustos.credential.CredentialTestKit.RecordingAudit;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code JCustosPolicies.requireFreshProof} and the assurance hook of the {@link PolicyContext}
 * (00.86.00, S5a; Architecture 4.3): freshness and maximum age, the method token
 * {@code HARDWARE}/{@code MFA} through the bridge, fail-closed reads, composition with a role.
 */
@DisplayName("S5a — JCustosPolicies.requireFreshProof")
class RequireFreshProofTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration FIVE_MINUTES = Duration.ofMinutes(5);
  private static final SessionId SESSION = SessionId.of("sref-0123456789abcdef");
  private static final JCustosSubject ADMIN = new JCustosSubject("alice", "Alice",
      Set.of(new RoleName("ADMIN")), Set.of());
  private static final JCustosSubject USER = new JCustosSubject("bob", "Bob", Set.of(), Set.of());
  private static final JCustosSubject MALLORY = new JCustosSubject("mallory", "Mallory",
      Set.of(new RoleName("ADMIN")), Set.of());

  private final MutableClock clock = new MutableClock(T0);
  private final StepUpRequirement hardware = StepUpRequirement.securityKey(FIVE_MINUTES);
  private final StepUpRequirement mfa = StepUpRequirement.secondFactor(FIVE_MINUTES);

  @BeforeEach
  @AfterEach
  void reset() {
    AuthenticationAssuranceLookups.reset();
    JCustosServiceResolver.resetAll();
  }

  private static AuthenticationAssurance assuranceOf(AuthenticationProof... proofs) {
    AuthenticationAssurance assurance = AuthenticationAssurance.first(SESSION, TenantId.DEFAULT,
        SubjectId.of("alice"), proofs[0], T0);
    for (int i = 1; i < proofs.length; i++) {
      assurance = assurance.withProof(proofs[i], T0);
    }
    return assurance;
  }

  private static PolicyContext context(JCustosSubject subject, AuthenticationAssurance assurance) {
    Map<String, Object> attributes = new HashMap<>();
    if (assurance != null) {
      attributes.put(AuthenticationAssuranceLookups.ATTRIBUTE_KEY, assurance);
    }
    return new PolicyContext(new AccessContext(Optional.of(subject), "vaadin-view", "Delete",
        "navigate", attributes), "delete");
  }

  private Policy policy(StepUpRequirement requirement) {
    return JCustosPolicies.requireFreshProof("delete", requirement, clock,
        AssuranceVocabulary.standard());
  }

  @Test
  @DisplayName("a fresh key proof is allowed; after maxAge the policy asks for the step-up again")
  void freshnessAndMaxAge() {
    Policy policy = policy(hardware);
    PolicyContext context = context(ADMIN, assuranceOf(AuthenticationProof.password(T0),
        AuthenticationProof.deviceBoundKey(T0, true)));

    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(context));
    clock.advance(FIVE_MINUTES);
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(context));
    clock.advance(Duration.ofSeconds(1));
    PolicyDecision.StepUpRequired stepUp =
        assertInstanceOf(PolicyDecision.StepUpRequired.class, policy.evaluate(context));
    assertEquals(Optional.of(hardware), stepUp.requirement());
  }

  @Test
  @DisplayName("method HARDWARE: only a key is accepted; the bridged decision carries HARDWARE")
  void hardwareToken() {
    PolicyDecision decision = policy(hardware).evaluate(
        context(ADMIN, assuranceOf(AuthenticationProof.password(T0),
            AuthenticationProof.totp(T0))));
    PolicyDecision.StepUpRequired stepUp =
        assertInstanceOf(PolicyDecision.StepUpRequired.class, decision);
    assertEquals(PolicyDecision.StepUpMethod.MFA, stepUp.method(),
        "the enum keeps its constants; the requirement carries the finer method");
    assertEquals(StepUpRequirement.SECURITY_KEY_REASON, stepUp.reason());
    assertEquals("HARDWARE", stepUp.methodToken());
    assertEquals(new AuthorizationDecision.StepUpRequired(StepUpRequirement.SECURITY_KEY_REASON,
        "HARDWARE"), PolicyDecisions.toAuthorizationDecision(decision));
  }

  @Test
  @DisplayName("method MFA: a fresh TOTP code meets secondFactor(..); without it the token is MFA")
  void mfaToken() {
    Policy policy = policy(mfa);
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(
        context(ADMIN, assuranceOf(AuthenticationProof.password(T0),
            AuthenticationProof.totp(T0)))));
    PolicyDecision decision = policy.evaluate(context(ADMIN,
        assuranceOf(AuthenticationProof.password(T0))));
    assertEquals(new AuthorizationDecision.StepUpRequired(StepUpRequirement.SECOND_FACTOR_REASON,
        "MFA"), PolicyDecisions.toAuthorizationDecision(decision));
  }

  @Test
  @DisplayName("no assurance at all asks for the step-up (fail closed)")
  void noAssurance() {
    PolicyDecision decision = policy(mfa).evaluate(context(ADMIN, null));
    assertInstanceOf(PolicyDecision.StepUpRequired.class, decision);
  }

  @Test
  @DisplayName("the assurance comes through the registered lookup as well")
  void registeredLookup() {
    AuthenticationAssurance assurance = assuranceOf(AuthenticationProof.deviceBoundKey(T0, true));
    AuthenticationAssuranceLookups.use(access -> Optional.of(assurance));
    PolicyContext context = context(ADMIN, null);
    assertEquals(Optional.of(assurance), context.authenticationAssurance());
    assertInstanceOf(PolicyDecision.Allowed.class, policy(hardware).evaluate(context));
  }

  @Test
  @DisplayName("a minimum level is part of the requirement")
  void minimumLevel() {
    Policy policy = policy(hardware.withMinimumLevel(AssuranceLevel.HARDWARE_BOUND));
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(
        context(ADMIN, assuranceOf(AuthenticationProof.deviceBoundKey(T0, true)))));
    assertInstanceOf(PolicyDecision.StepUpRequired.class, policy.evaluate(
        context(ADMIN, assuranceOf(AuthenticationProof.syncedPasskey(T0, true)))));
  }

  @Test
  @DisplayName("a check that throws asks for the step-up (fail closed)")
  void throwingCheck() {
    AssuranceVocabulary throwing = new AssuranceVocabulary() {
      @Override
      public Set<String> amrOf(List<AuthenticationProof> proofs) {
        throw new UnsupportedOperationException("broken");
      }

      @Override
      public AssuranceLevel levelOf(List<AuthenticationProof> proofs) {
        throw new UnsupportedOperationException("broken");
      }

      @Override
      public Optional<String> acrOf(AssuranceLevel level) {
        return Optional.empty();
      }

      @Override
      public Optional<AssuranceLevel> levelOfAcr(String issuer, String acr) {
        return Optional.empty();
      }
    };
    Policy policy = JCustosPolicies.requireFreshProof("delete",
        mfa.withMinimumLevel(AssuranceLevel.SINGLE_FACTOR), clock, throwing);
    assertInstanceOf(PolicyDecision.StepUpRequired.class, policy.evaluate(
        context(ADMIN, assuranceOf(AuthenticationProof.totp(T0)))));
  }

  @Test
  @DisplayName("builder: a role check denies first, the fresh proof is asked of the right subject")
  void builderComposition() {
    Policy policy = Policy.named("account.delete")
        .denyIf(SubjectPredicates.hasRole("ADMIN").negate())
        .requireFreshProof(hardware, clock, AssuranceVocabulary.standard())
        .allowIf(ctx -> true)
        .build();
    AuthenticationAssurance fresh = assuranceOf(AuthenticationProof.deviceBoundKey(T0, true));
    assertInstanceOf(PolicyDecision.Denied.class, policy.evaluate(context(USER, fresh)));
    assertInstanceOf(PolicyDecision.StepUpRequired.class,
        policy.evaluate(context(ADMIN, assuranceOf(AuthenticationProof.password(T0)))));
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(context(ADMIN, fresh)));
  }

  @Test
  @DisplayName("CWE-384: the fresh proof of another subject never meets the requirement")
  void otherSubjectsAssurance() {
    AuthenticationAssurance alices = assuranceOf(AuthenticationProof.deviceBoundKey(T0, true));
    Policy policy = policy(hardware);
    assertInstanceOf(PolicyDecision.StepUpRequired.class,
        policy.evaluate(context(MALLORY, alices)), "handed over in the attributes");

    AuthenticationAssuranceLookups.use(access -> Optional.of(alices));
    assertInstanceOf(PolicyDecision.StepUpRequired.class,
        policy.evaluate(context(MALLORY, null)), "answered by a lookup");
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(context(ADMIN, null)));

    Policy composed = Policy.named("account.delete")
        .denyIf(SubjectPredicates.hasRole("ADMIN").negate())
        .requireFreshProof(hardware, clock, AssuranceVocabulary.standard())
        .allowIf(ctx -> true)
        .build();
    assertInstanceOf(PolicyDecision.StepUpRequired.class,
        composed.evaluate(context(MALLORY, alices)), "the role alone does not lend the proof");
  }

  @Test
  @DisplayName("the convenience overloads use the system clock and the standard vocabulary")
  void defaults() {
    Instant now = Instant.now();
    Policy policy = JCustosPolicies.requireFreshProof("delete", hardware);
    assertEquals("delete", policy.name());
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(
        context(ADMIN, assuranceOf(AuthenticationProof.deviceBoundKey(now, true)))));
    assertInstanceOf(PolicyDecision.StepUpRequired.class, policy.evaluate(
        context(ADMIN, assuranceOf(AuthenticationProof.deviceBoundKey(
            now.minus(Duration.ofMinutes(10)), true)))));
    Policy built = Policy.named("p").requireFreshProof(hardware).allowIf(ctx -> true).build();
    assertInstanceOf(PolicyDecision.StepUpRequired.class, built.evaluate(context(ADMIN, null)));
  }

  @Test
  @DisplayName("null arguments are refused")
  void nulls() {
    assertThrows(NullPointerException.class,
        () -> JCustosPolicies.requireFreshProof(null, hardware));
    assertThrows(NullPointerException.class,
        () -> JCustosPolicies.requireFreshProof("p", null));
    assertThrows(NullPointerException.class, () -> JCustosPolicies.requireFreshProof("p",
        hardware, null, AssuranceVocabulary.standard()));
    assertThrows(NullPointerException.class,
        () -> JCustosPolicies.requireFreshProof("p", hardware, clock, null));
  }

  @Test
  @DisplayName("through @RequiresPolicy: StepUpRequired with HARDWARE, audited as HARDWARE")
  void throughTheEvaluator() {
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(policy(hardware));
    JCustosServiceResolver.setPolicyRegistry(registry);
    RecordingAudit audit = new RecordingAudit();
    JCustosServiceResolver.setJCustosAuditService(audit);

    AuthorizationDecision decision = new RequiresPolicyEvaluator().evaluate(
        new AccessContext(Optional.of(ADMIN), "rest-endpoint", "/accounts/7", "DELETE",
            Map.of()), "delete");

    assertEquals(new AuthorizationDecision.StepUpRequired(StepUpRequirement.SECURITY_KEY_REASON,
        "HARDWARE"), decision);
    List<AuditEvent> events = audit.events;
    PolicyEvaluated evaluated = (PolicyEvaluated) events.stream()
        .filter(PolicyEvaluated.class::isInstance).findFirst().orElseThrow();
    assertEquals("StepUpRequired", evaluated.decision());
    assertTrue(evaluated.reason().startsWith("HARDWARE:"), evaluated.reason());
  }
}
