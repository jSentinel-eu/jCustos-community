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
package eu.jsentinel.jcustos.webauthn;

import com.svenruppert.functional.result.Result;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.test.TestAttestationUtil;
import com.webauthn4j.test.authenticator.webauthn.PackedAuthenticator;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * SC004 (CWE-287, CWE-841): after the enrolment period of a required rule - or without a
 * recorded one - a session that proved only the password no longer opens a registration
 * ({@code webauthn/enrolment-period-ended}); the period itself, the enrolment link and the
 * replacement with a fresh key proof (Architecture 5.6) stay open. Emulated authenticators,
 * in-memory stores of the core; no mocks.
 */
@DisplayName("SC004 - registration after the enrolment period")
class OverdueRegistrationGateTest {

  private static final String RP_ID = "example.com";
  private static final String ORIGIN = "https://example.com";
  private static final UUID MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-00000000c0de");
  private static final RoleName ADMIN = new RoleName("admin");
  private static final RoleName OFFICE = new RoleName("office");
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final CeremonyBinding SESSION =
      new CeremonyBinding("session-4711", ORIGIN, Optional.of("203.0.113.7"));
  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");

  private final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(MODEL)),
          RoleSecurityKeyRule.requiredSecondFactor(OFFICE))));
  private final SecureRandom random = new SecureRandom();

  private AdjustableClock clock;
  private InMemoryWebAuthnCredentialStore credentials;
  private InMemorySecurityKeyAccountStateStore accounts;
  private InMemoryRoleAssignmentStore roles;
  private InMemoryAuthenticationAssuranceStore assurances;
  private EnrolmentLinkStore links;
  private RecordingAudit audit;
  private DefaultWebAuthnCeremonyService service;

  @BeforeEach
  void setUp() {
    clock = new AdjustableClock(NOW);
    credentials = new InMemoryWebAuthnCredentialStore();
    accounts = new InMemorySecurityKeyAccountStateStore();
    roles = new InMemoryRoleAssignmentStore();
    assurances = new InMemoryAuthenticationAssuranceStore();
    links = EnrolmentLinkStore.inMemory(clock);
    audit = new RecordingAudit();
    service = builder(SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE),
        sessionCheck()).build();
  }

  private FreshProofCheck sessionCheck() {
    return FreshProofCheck.fromAssuranceStore(assurances,
        binding -> Optional.of(SessionId.of(binding.sessionRef())));
  }

  private DefaultWebAuthnCeremonyService.Builder builder(SecurityKeyRules rules,
                                                         FreshProofCheck check) {
    return DefaultWebAuthnCeremonyService.builder(
            WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN)
                .attestationTrustAnchor(TestAttestationUtil.load3tierTestRootCACertificate())
                .build(),
            credentials, accounts, rules)
        .signInPaths(SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).clock(clock)
            .build())
        .freshProof(check, Duration.ofMinutes(5))
        .enrolmentLinks(links)
        .audit(audit)
        .clock(clock)
        .random(random);
  }

  private void role(RoleName role) {
    roles.assignRole(new RoleAssignmentKey(TenantId.DEFAULT, ALICE), role);
  }

  /** The account state with the enrolment period {@code [since, deadline)}. */
  private void period(Instant since, Instant deadline) {
    SecurityKeyAccountState created = success(accounts.createIfAbsent(
        SecurityKeyAccountState.initial(TenantId.DEFAULT, ALICE, RP_ID,
            UserHandle.random(random))));
    success(accounts.update(created, created.withRequirement(since, deadline)));
  }

  private void proof(AuthenticationProof proof) {
    success(assurances.recordProof(SessionId.of(SESSION.sessionRef()), TenantId.DEFAULT, ALICE,
        proof, clock.instant()));
  }

  private Result<CeremonyOptions, CeremonyError> start(DefaultWebAuthnCeremonyService on) {
    return on.startRegistration(
        RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION));
  }

  private WebAuthnCredentialRecord registerKey() {
    EmulatedBrowser browser = new EmulatedBrowser(ORIGIN,
        new PackedAuthenticator(new AAGUID(MODEL)));
    CeremonyOptions options = success(start(service));
    return success(service.finishRegistration(options.id(), browser.create(options), SESSION));
  }

  private static <T, E> T success(Result<T, E> result) {
    if (result instanceof Result.Failure<T, E> failure) {
      fail("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }

  private static <T> CeremonyError failure(Result<T, CeremonyError> result) {
    if (result instanceof Result.Failure<T, CeremonyError> failure) {
      return failure.error();
    }
    return fail("expected a refusal, got " + result.getOrThrow());
  }

  private void assertPeriodEnded(Result<CeremonyOptions, CeremonyError> result) {
    CeremonyError error = failure(result);
    assertInstanceOf(CeremonyError.EnrolmentPeriodEnded.class, error);
    assertEquals("webauthn/enrolment-period-ended", error.code());
    SecurityKeyRequirementUnmet unmet = audit.of(SecurityKeyRequirementUnmet.class).getLast();
    assertEquals(SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE, unmet.reason());
    assertEquals("alice", unmet.subjectId());
  }

  @Test
  @DisplayName("deadline 30 days ago, password only: the registration is refused")
  void overdue_passwordOnly_isRefused() {
    role(ADMIN);
    period(NOW.minus(Duration.ofDays(37)), NOW.minus(Duration.ofDays(30)));
    proof(AuthenticationProof.password(NOW.minusSeconds(60)));

    assertPeriodEnded(start(service));
  }

  @Test
  @DisplayName("no deadline recorded, password only: refused as well (fail closed)")
  void noDeadline_passwordOnly_isRefused() {
    role(ADMIN);
    assertTrue(accounts.createIfAbsent(SecurityKeyAccountState.initial(TenantId.DEFAULT, ALICE,
        RP_ID, UserHandle.random(random))).isSuccess());
    proof(AuthenticationProof.password(NOW.minusSeconds(60)));

    assertPeriodEnded(start(service));
  }

  @Test
  @DisplayName("control: during the period the password opens the first registration")
  void pending_passwordOnly_isOpened() {
    role(ADMIN);
    period(NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(6)));
    proof(AuthenticationProof.password(NOW.minusSeconds(60)));

    assertTrue(start(service).isSuccess());
  }

  @Test
  @DisplayName("control: an account without a required rule registers with the password")
  void notRequired_passwordOnly_isOpened() {
    proof(AuthenticationProof.password(NOW.minusSeconds(60)));

    assertTrue(start(service).isSuccess());
  }

  @Test
  @DisplayName("the enrolment link of an administrator still registers the first key")
  void overdue_enrolmentLink_isOpened() {
    role(ADMIN);
    period(NOW.minus(Duration.ofDays(37)), NOW.minus(Duration.ofDays(30)));
    var issued = success(links.issue(TenantId.DEFAULT, ALICE, RP_ID,
        EnrolmentLinkPurpose.ADMIN_RESET, Optional.of(SubjectId.of("root")),
        Duration.ofHours(1)));
    EnrolmentLinkRecord redeemed = success(links.redeem(TenantId.DEFAULT, RP_ID,
        issued.token()));

    assertTrue(service.startRegistration(
        RegistrationRequest.throughEnrolmentLink(redeemed, "alice", SESSION)).isSuccess());
  }

  @Test
  @DisplayName("replacement (5.6): one key left after the deadline - a fresh key proof opens, "
      + "the password does not")
  void overdueWithOneKey_needsAKeyProof() {
    role(ADMIN);
    period(NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(6)));
    proof(AuthenticationProof.password(NOW.minusSeconds(60)));
    registerKey();
    clock.advance(Duration.ofDays(7));
    proof(AuthenticationProof.password(clock.instant().minusSeconds(30)));

    assertEquals(new AccountKeyStatus.EnrolmentOverdue(1, 2), evaluator.statusOf(
        evaluator.effectiveRule(Set.of(ADMIN)).getOrThrow(), new SecondFactorInventory(1, false),
        accounts.find(TenantId.DEFAULT, ALICE, RP_ID).orElseThrow().enrolmentDeadline(),
        clock.instant()));
    assertPeriodEnded(start(service));

    proof(AuthenticationProof.deviceBoundKey(clock.instant().minusSeconds(10), true));
    assertTrue(start(service).isSuccess(), "the remaining key proves the holder");
  }

  @Test
  @DisplayName("a rule that accepts TOTP: a fresh TOTP proof opens after the deadline, a "
      + "recovery code or the password does not")
  void overdue_totpRule_acceptsATotpProof() {
    role(OFFICE);
    period(NOW.minus(Duration.ofDays(37)), NOW.minus(Duration.ofDays(30)));
    proof(AuthenticationProof.password(NOW.minusSeconds(60)));
    assertPeriodEnded(start(service));

    proof(AuthenticationProof.recoveryCode(NOW.minusSeconds(30)));
    assertPeriodEnded(start(service));

    proof(AuthenticationProof.totp(NOW.minusSeconds(10)));
    assertTrue(start(service).isSuccess());
  }

  @Test
  @DisplayName("a stale key proof does not open it")
  void overdue_staleKeyProof_isRefused() {
    role(OFFICE);
    period(NOW.minus(Duration.ofDays(37)), NOW.minus(Duration.ofDays(30)));
    proof(AuthenticationProof.deviceBoundKey(NOW.minus(Duration.ofMinutes(6)), true));
    proof(AuthenticationProof.password(NOW.minusSeconds(10)));

    assertPeriodEnded(start(service));
  }

  @Test
  @DisplayName("rules and a fresh-proof check of the application: still refused without a key "
      + "proof (fail closed)")
  void applicationRulesAndCheck_failClosed() {
    role(ADMIN);
    period(NOW.minus(Duration.ofDays(37)), NOW.minus(Duration.ofDays(30)));
    SecurityKeyRules own = (tenant, subject) -> Result.success(
        evaluator.effectiveRule(Set.of(ADMIN)).getOrThrow());
    FreshProofCheck anyProof = (tenant, subject, binding, maxAge, now) -> true;

    assertPeriodEnded(start(builder(own, sessionCheck()).build()));
    proof(AuthenticationProof.deviceBoundKey(NOW.minusSeconds(10), true));
    assertPeriodEnded(start(builder(own, anyProof).build()));
  }

  /** Records every audit event; a real sink, not a mock. */
  private static final class RecordingAudit implements JCustosAuditService {
    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    <T extends AuditEvent> List<T> of(Class<T> type) {
      return events.stream().filter(type::isInstance).map(type::cast).toList();
    }
  }
}
