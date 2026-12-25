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
package eu.jsentinel.jcustos.credential.webauthn.account;

import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementAdded;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountServiceTest.ALICE;
import static eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountServiceTest.OFFICE;
import static eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountServiceTest.SESSION;
import static eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountServiceTest.TENANT;
import static eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountServiceTest.success;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SC022 (CWE-668): the security-key account service and the requirement tracker publish their
 * records inside the {@link AuditTenant} scope of the account's tenant. Uses the real fixture of
 * {@link DefaultSecurityKeyAccountServiceTest} (in-memory stores, the real tracker and step-up
 * service); the recording audit sink notes the scope at each publish.
 */
@DisplayName("SC022: security-key records carry the tenant of the account")
class SecurityKeyAuditTenantScopeTest {

  private final DefaultSecurityKeyAccountServiceTest f = new DefaultSecurityKeyAccountServiceTest();

  @AfterEach
  void noScopeLeftBehind() {
    assertEquals(Optional.empty(), AuditTenant.current(), "every producer closes its scope");
    AuditTenant.resetCurrentThread();
  }

  @Test
  @DisplayName("SecurityKeyRequirementAdded and SecurityKeyRemoved are published in the tenant")
  void requirementAndRemovalCarryTheTenant() {
    f.grant(ALICE, OFFICE);
    SecurityKeyRequirementAdded added = f.audit.events.stream()
        .filter(SecurityKeyRequirementAdded.class::isInstance)
        .map(SecurityKeyRequirementAdded.class::cast).findFirst().orElseThrow();
    assertEquals(Optional.of(TENANT), f.audit.tenantOf(added));

    WebAuthnCredentialRecord first = f.hardwareKey(ALICE);
    f.hardwareKey(ALICE);
    f.proveKey();
    success(f.service.remove(TENANT, ALICE, first.credentialId(), SESSION));

    SecurityKeyRemoved removed = f.audit.events.stream()
        .filter(SecurityKeyRemoved.class::isInstance)
        .map(SecurityKeyRemoved.class::cast).findFirst().orElseThrow();
    assertEquals(Optional.of(TENANT), f.audit.tenantOf(removed));
  }
}
