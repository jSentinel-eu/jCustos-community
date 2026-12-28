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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.EmergencyAccessRedeemed;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC011 (00.87.00): the redemption audits every record in the audit service of the tenant the
 * link is presented in, and the emergency records carry that tenant. Two real
 * {@link StoreBackedJCustosAuditService}s over one real {@link InMemoryAuditEventStore}, real
 * link store, real counters, real password check. No mocks.
 */
@DisplayName("SC011 - EnrolmentLinkRedemption audits in the tenant of the link")
class EnrolmentLinkRedemptionTenantAuditTest {

  static final String RP_ID = "login.example.com";
  static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");
  static final TenantId TENANT_A = TenantId.of("tenant-a");
  static final TenantId TENANT_B = TenantId.of("tenant-b");
  static final SubjectId BOB = SubjectId.of("bob");
  static final String SESSION = "http-session-1";

  final CredentialTestKit kit = new CredentialTestKit();
  final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  final InMemoryAuditEventStore auditStore = new InMemoryAuditEventStore();
  final Map<TenantId, JCustosAuditService> trails = Map.of(
      TENANT_A, new StoreBackedJCustosAuditService(auditStore, TENANT_A),
      TENANT_B, new StoreBackedJCustosAuditService(auditStore, TENANT_B));
  final SignInPathPolicies paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
      .clock(clock).auditService(new CredentialTestKit.RecordingAudit()).build();
  final EnrolmentLinkStore links = new EnrolmentLinkStore(EnrolmentLinkStore.service(
      new InMemorySingleUseTokenStore<>(), new TokenDigestService(), clock));
  final EnrolmentLinkRedemption base = new EnrolmentLinkRedemption(links, paths,
      new InMemorySecurityKeyAccountStateStore(),
      EnrolmentPasswordCheck.over(kit.credentials, kit.hashing, SubjectId::value), RP_ID)
      .withClock(clock)
      .withChangeListener((username, cause, at) -> { })
      .withEmergencyRevocation(EmergencyKeyRevocation.over(new InMemoryWebAuthnCredentialStore()))
      .withStepUp(new StoreBackedStepUpService(new InMemoryAuthenticationAssuranceStore()))
      .withoutRecoveryCodes();

  SecretValue emergencyLink(TenantId tenant) {
    return links.issue(tenant, BOB, RP_ID, EnrolmentLinkPurpose.EMERGENCY, Optional.empty(),
        EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL).getOrThrow().token();
  }

  List<Object> trail(TenantId tenant) {
    return auditStore.query(tenant, AuditQuery.all()).stream()
        .map(AuditEnvelope::event).map(Object.class::cast).toList();
  }

  <E> List<E> trail(TenantId tenant, Class<E> type) {
    return trail(tenant).stream().filter(type::isInstance).map(type::cast).toList();
  }

  @Test
  @DisplayName("redemption and replay of a tenant-b link are audited in tenant-b only")
  void perTenantAudit() {
    EnrolmentLinkRedemption redemption = base.withAudit(trails.get(TENANT_A))
        .withTenantAudit(trails::get);
    SecretValue link = emergencyLink(TENANT_B);

    redemption.redeem(TENANT_B, link, Optional.empty(), "203.0.113.7", SESSION).getOrThrow();
    assertTrue(redemption.redeem(TENANT_B, link, Optional.empty(), "203.0.113.7", SESSION)
        .isFailure(), "the replay is refused");

    assertEquals(List.of(), trail(TENANT_A), "nothing lands in the trail of tenant-a");
    List<EmergencyAccessRedeemed> redeemed = trail(TENANT_B, EmergencyAccessRedeemed.class);
    assertEquals(1, redeemed.size());
    assertEquals("tenant-b", redeemed.getFirst().auditFields().get("tenant"));
    assertEquals(1, trail(TENANT_B, EnrolmentLinkRedeemed.class).size());
    assertEquals(1, trail(TENANT_B, EnrolmentLinkRejected.class).size());
    List<EmergencyAccessRejected> rejected = trail(TENANT_B, EmergencyAccessRejected.class);
    assertEquals(1, rejected.size());
    assertEquals(EmergencyAccessRejected.Reason.LINK_ALREADY_USED, rejected.getFirst().reason());
    assertEquals("tenant-b", rejected.getFirst().tenant());
  }

  @Test
  @DisplayName("one shared audit service still learns the tenant from the record")
  void sharedService_recordCarriesTenant() {
    CredentialTestKit.RecordingAudit shared = new CredentialTestKit.RecordingAudit();
    EnrolmentLinkRedemption redemption = base.withAudit(shared);

    redemption.redeem(TENANT_B, emergencyLink(TENANT_B), Optional.empty(), "203.0.113.7",
        SESSION).getOrThrow();

    List<MultiFactorAuditEvent> emergency = shared.events.stream()
        .filter(EmergencyAccessRedeemed.class::isInstance)
        .map(MultiFactorAuditEvent.class::cast).toList();
    assertEquals(1, emergency.size());
    assertEquals("tenant-b", emergency.getFirst().auditFields().get("tenant"));
    // SC022: every record of the redemption is published in the audit tenant scope of the link
    shared.events.forEach(event -> assertEquals(Optional.of(TENANT_B), shared.tenantOf(event),
        event.getClass().getSimpleName()));
  }

  @Test
  @DisplayName("an audit service that cannot be resolved changes no outcome")
  void unresolvedAudit_sameOutcome() {
    EnrolmentLinkRedemption throwing = base.withTenantAudit(tenant -> {
      throw new IllegalStateException("no trail for " + tenant.value());
    });
    EnrolmentLinkRedemption answeringNull = base.withTenantAudit(tenant -> null);

    throwing.redeem(TENANT_B, emergencyLink(TENANT_B), Optional.empty(), "203.0.113.7",
        SESSION).getOrThrow();
    answeringNull.redeem(TENANT_A, emergencyLink(TENANT_A), Optional.empty(), "203.0.113.7",
        SESSION).getOrThrow();

    assertEquals(List.of(), trail(TENANT_A));
    assertEquals(List.of(), trail(TENANT_B));
  }
}
