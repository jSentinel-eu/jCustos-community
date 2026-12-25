/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.RecoveryCodeRejected;
import eu.jsentinel.jcustos.audit.RecoveryCodesGenerated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.audit.TotpVerified;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.EDITOR;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC022 (CWE-668): the producers of the multi-factor audit records publish inside the
 * {@link AuditTenant} scope of the tenant they were called for, so that a consumer behind the one
 * process-wide audit service - the multi-factor audit bus bridge - can put each record under the
 * right tenant. One set of real TOTP, recovery-code and step-up services serves two tenants in
 * which the same subject id exists (TotpFixture, no mocks); the recording audit sink notes the
 * scope at each publish. Without the scopes every record arrives with no tenant.
 */
@DisplayName("SC022: TOTP, recovery-code and step-up records carry the tenant of the account")
class MultiFactorAuditTenantScopeTest {

  private static final TenantId ACME = TenantId.ofExternal("acme");
  private static final TenantId EVIL = TenantId.ofExternal("evil");

  private final TotpFixture f = new TotpFixture();
  private final TotpEnrolmentService enrolment = f.enrolment();
  private final TotpVerificationService verification = f.verification();

  @AfterEach
  void noScopeLeftBehind() {
    assertEquals(Optional.empty(), AuditTenant.current(), "every producer closes its scope");
    AuditTenant.resetCurrentThread();
  }

  private static SessionId sessionOf(TenantId tenant) {
    return SessionId.of(SessionRef.of("session-of-alice@" + tenant.value()));
  }

  private static LoginAttemptContext attemptFrom(String address) {
    return new LoginAttemptContext(ALICE.value(), address, "sid-alice",
        CredentialTestKit.T0);
  }

  private TotpFixture.App enrol(TenantId tenant) {
    f.roles.setRoles(new RoleAssignmentKey(tenant, ALICE), Set.of(EDITOR));
    assertTrue(f.stepUp.recordProof(sessionOf(tenant), tenant, ALICE,
        AuthenticationProof.password(f.kit.clock.instant())).isSuccess());
    TotpEnrolment started = enrolment.start(tenant, ALICE, sessionOf(tenant),
        "alice@example.org").getOrThrow();
    TotpFixture.App app = new TotpFixture.App(started);
    enrolment.confirm(tenant, ALICE, attemptFrom("198.51.100.10"), started.enrolmentToken(),
        secret(app.codeAt(f.kit.clock.instant()))).getOrThrow();
    started.destroy();
    return app;
  }

  private String wrongCode(TotpFixture.App app) {
    long step = app.stepAt(f.kit.clock.instant());
    Set<String> valid = Set.of(app.codeFor(step - 1), app.codeFor(step), app.codeFor(step + 1));
    for (int candidate = 0; ; candidate++) {
      String code = String.format(Locale.ROOT, "%06d", candidate * 7919 % 1_000_000);
      if (!valid.contains(code)) {
        return code;
      }
    }
  }

  private <E extends AuditEvent> E last(Class<E> type) {
    List<E> events = f.events(type);
    assertFalse(events.isEmpty(), "no " + type.getSimpleName() + " was audited");
    return events.getLast();
  }

  private Optional<TenantId> tenantOf(AuditEvent event) {
    return f.kit.audit.tenantOf(event);
  }

  @Test
  @DisplayName("TotpEnrolled, TotpRejected and TotpVerified are published in the account's tenant")
  void totpRecordsCarryTheTenant() {
    TotpFixture.App acme = enrol(ACME);
    assertEquals(Optional.of(ACME), tenantOf(last(TotpEnrolled.class)));
    TotpFixture.App evil = enrol(EVIL);
    assertEquals(Optional.of(EVIL), tenantOf(last(TotpEnrolled.class)));
    f.nextStep();

    verification.verifySecondFactor(EVIL, ALICE, attemptFrom("198.51.100.20"),
        secret(wrongCode(evil)));
    assertEquals(Optional.of(EVIL), tenantOf(last(TotpRejected.class)));

    assertTrue(verification.verifySecondFactor(ACME, ALICE, attemptFrom("198.51.100.21"),
        secret(acme.codeAt(f.kit.clock.instant()))).isSuccess());
    assertEquals(Optional.of(ACME), tenantOf(last(TotpVerified.class)));
  }

  @Test
  @DisplayName("RecoveryCodesGenerated and RecoveryCodeRejected are published in the account's "
      + "tenant")
  void recoveryCodeRecordsCarryTheTenant() {
    assertTrue(f.stepUp.recordProof(sessionOf(EVIL), EVIL, ALICE,
        AuthenticationProof.totp(f.kit.clock.instant())).isSuccess());
    assertTrue(f.recoveryCodes.regenerate(EVIL, ALICE, sessionOf(EVIL)).isSuccess());
    assertEquals(Optional.of(EVIL), tenantOf(last(RecoveryCodesGenerated.class)));

    f.recoveryCodes.redeem(ACME, ALICE, attemptFrom("198.51.100.30"),
        secret("AAAA-BBBB-CCCC-DDDD"));
    assertEquals(Optional.of(ACME), tenantOf(last(RecoveryCodeRejected.class)));
  }

  @Test
  @DisplayName("StepUpSatisfied is published in the tenant of the step-up")
  void stepUpCarriesTheTenant() {
    AuthenticationProof proof = AuthenticationProof.totp(f.kit.clock.instant());
    assertTrue(f.stepUp.completeStepUp(sessionOf(ACME), ACME, ALICE, proof,
        StepUpRequirement.secondFactor(Duration.ofMinutes(5)), "billing").isSuccess());
    assertEquals(Optional.of(ACME), tenantOf(last(StepUpSatisfied.class)));
  }

  @Test
  @DisplayName("a host scope around the call is overridden by the producer's own tenant")
  void producerScopeWins() {
    try (AuditTenant.Scope ignored = AuditTenant.open(ACME)) {
      AuthenticationProof proof = AuthenticationProof.totp(f.kit.clock.instant());
      f.stepUp.completeStepUp(sessionOf(EVIL), EVIL, ALICE, proof,
          StepUpRequirement.secondFactor(Duration.ofMinutes(5)), "billing").getOrThrow();
      assertEquals(Optional.of(EVIL), tenantOf(last(StepUpSatisfied.class)));
      assertEquals(Optional.of(ACME), AuditTenant.current(), "the host scope is restored");
    }
  }
}
