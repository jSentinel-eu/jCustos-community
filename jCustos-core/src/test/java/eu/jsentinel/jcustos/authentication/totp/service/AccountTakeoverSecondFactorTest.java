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

import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ADMIN;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.TENANT;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.attempt;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.error;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.session;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC169 (CWE-613): after an account takeover neither the status change of the playbook
 * {@code account-takeover.md} nor the TOTP reset removes the recovery codes the attacker
 * generated; only {@code RecoveryCodeService.retireAll} - step 3a of the playbook - does. Real
 * services over {@link TotpFixture}: the credential lifecycle, the TOTP administration with the
 * revoking listener and the recovery-code service. No mocks.
 */
@DisplayName("SC169: TOTP and recovery codes an attacker enrolled outlive status change and TOTP reset")
class AccountTakeoverSecondFactorTest {

  private final TotpFixture f = new TotpFixture();
  private IssuedRecoveryCodes attackersCodes;

  @BeforeEach
  void theAttackerEnrolledTotpAndRecoveryCodes() {
    TotpEnrolmentService enrolment = f.enrolment();
    f.freshPassword(ALICE);   // the leaked password is a fresh enough proof
    TotpEnrolment started = enrolment.start(TENANT, ALICE, session(ALICE), "alice@example.org")
        .getOrThrow();
    enrolment.confirm(TENANT, ALICE, attempt(ALICE), started.enrolmentToken(),
        secret(new TotpFixture.App(started).codeAt(f.kit.clock.instant()))).getOrThrow();
    f.freshTotpProof(ALICE);
    attackersCodes = f.recoveryCodes.regenerate(TENANT, ALICE, session(ALICE)).getOrThrow();
    f.freshTotpProof(ADMIN);
  }

  private TotpAdminAction incident() {
    return new TotpAdminAction(TENANT, ADMIN, "INC-42 account takeover", session(ADMIN));
  }

  @Test
  @DisplayName("COMPROMISED: the TOTP credential and the recovery codes are still there")
  void statusChange_removesNoSecondFactor() {
    int issued = attackersCodes.codes().size();
    f.kit.lifecycle().transition(ALICE.value(), CredentialStatus.ACTIVE,
        CredentialStatus.COMPROMISED, "INC-42");
    assertTrue(f.credentials.find(TENANT, ALICE).isPresent(), "the attacker's TOTP stays");
    assertEquals(issued, f.recoveryCodes.remaining(TENANT, ALICE), "the attacker's codes stay");
  }

  @Test
  @DisplayName("step 3a: the TOTP reset leaves the codes; retireAll retires them and they no longer redeem")
  void step3a_totpResetAndRetireAll() {
    int issued = attackersCodes.codes().size();
    // on an ACTIVE account, as after the reset link of step 4: a locked account refuses every
    // redemption anyway, and the redemption below has to show the effect of retireAll alone
    assertTrue(f.administration().reset(TENANT, ALICE, incident()).isSuccess());
    assertTrue(f.credentials.find(TENANT, ALICE).isEmpty(), "the TOTP credential is gone");
    assertEquals(issued, f.recoveryCodes.remaining(TENANT, ALICE),
        "the TOTP reset leaves the recovery codes alone - why step 3a retires them explicitly");

    assertEquals(issued, f.recoveryCodes.retireAll(TENANT, ALICE));
    assertEquals(0, f.recoveryCodes.remaining(TENANT, ALICE));

    assertInstanceOf(RecoveryCodeError.Rejected.class, error(f.recoveryCodes.redeem(TENANT, ALICE,
        attempt(ALICE), attackersCodes.codes().getFirst())),
        "a retired code of the attacker is no way back");
  }
}
