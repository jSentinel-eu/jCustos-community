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

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EmergencyKeyRevocation;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentPasswordCheck;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC040 (00.87.00): after an emergency enrolment link is redeemed, a session that held a key
 * proof of the account - one that survived the raised security version - no longer counts as a
 * fresh proof for a registration. Real stores and a real redemption, no mocks.
 */
@DisplayName("SC040 - FreshProofCheck after an emergency redemption")
class FreshProofCheckEmergencyTest {

  static final String RP_ID = "login.example.com";
  static final String ORIGIN = "https://login.example.com";
  static final TenantId TENANT = TenantId.DEFAULT;
  static final SubjectId ADMIN = SubjectId.of("admin");
  static final SessionId ATTACKER_SESSION = new SessionId("attacker-session-S");
  static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");

  @Test
  @DisplayName("a key proof of 09:00 is no fresh proof at 09:02 once the emergency link was "
      + "redeemed at 09:01")
  void keyProofDoesNotSurviveEmergencyRedemption() {
    Clock redeemedAt = Clock.fixed(T0.plus(Duration.ofMinutes(1)), ZoneOffset.UTC);
    InMemoryAuthenticationAssuranceStore assurances = new InMemoryAuthenticationAssuranceStore();
    StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
        AvailableProofMethods.accepted(), AssuranceVocabulary.standard(),
        NoopJCustosAuditService.INSTANCE, redeemedAt);
    EnrolmentLinkStore links = new EnrolmentLinkStore(EnrolmentLinkStore.service(
        new InMemorySingleUseTokenStore<>(), new TokenDigestService(), redeemedAt));
    EnrolmentLinkRedemption redemption = new EnrolmentLinkRedemption(links,
        SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).clock(redeemedAt)
            .auditService(NoopJCustosAuditService.INSTANCE).build(),
        new InMemorySecurityKeyAccountStateStore(), EnrolmentPasswordCheck.noPasswords(), RP_ID)
        .withClock(redeemedAt)
        .withAudit(NoopJCustosAuditService.INSTANCE)
        .withChangeListener((username, cause, at) -> { })
        .withEmergencyRevocation(EmergencyKeyRevocation.over(new InMemoryWebAuthnCredentialStore()))
        .withStepUp(stepUp)
        .withoutRecoveryCodes();
    assurances.recordProof(ATTACKER_SESSION, TENANT, ADMIN,
        AuthenticationProof.deviceBoundKey(T0, true), T0).getOrThrow();
    CeremonyBinding binding = CeremonyBinding.of(ATTACKER_SESSION.value(), ORIGIN);
    FreshProofCheck check = FreshProofCheck.fromAssuranceStore(assurances,
        ceremony -> Optional.of(ATTACKER_SESSION));
    Instant later = T0.plus(Duration.ofMinutes(2));
    assertTrue(check.hasFreshProof(TENANT, ADMIN, binding, Duration.ofMinutes(5), later),
        "before the redemption the proof counts");

    SecretValue link = links.issue(TENANT, ADMIN, RP_ID, EnrolmentLinkPurpose.EMERGENCY,
        Optional.empty(), EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL).getOrThrow().token();
    redemption.redeem(TENANT, link, Optional.empty(), "203.0.113.7", "owner-session")
        .getOrThrow();

    assertFalse(check.hasFreshProof(TENANT, ADMIN, binding, Duration.ofMinutes(5), later),
        "the proof of a revoked key opens no registration");
  }
}
