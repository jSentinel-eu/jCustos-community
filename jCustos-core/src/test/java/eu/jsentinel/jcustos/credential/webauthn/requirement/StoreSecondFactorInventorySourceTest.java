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
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.HeldSecondFactors;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ALICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.EDITOR;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.FINANCE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.NITROKEY;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.OFFICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.OTHER_MODEL;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.RP_ID;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.TENANT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5c (00.86.00): which keys count for a rule's key class (Architecture-WebAuthn 4.2, 6.4).
 * SC001 (00.87.00): the view of every held factor, without the rule.
 */
@DisplayName("StoreSecondFactorInventorySource - compliant keys and TOTP (S5c)")
class StoreSecondFactorInventorySourceTest {

  @Test
  @DisplayName("each key class accepts only the keys it names; inactive keys never count")
  void acceptsByClass() {
    RequirementFixture f = new RequirementFixture();
    AcceptedKeyClass any = new AcceptedKeyClass.AnyAuthenticator();
    AcceptedKeyClass deviceBound = new AcceptedKeyClass.DeviceBound();
    AcceptedKeyClass hardware = new AcceptedKeyClass.AttestedHardware(Set.of(NITROKEY));

    WebAuthnCredentialRecord nitro = f.key(1, false, Optional.of(NITROKEY),
        AttestationTrust.TRUSTED_ANCHOR, KeyStatus.ACTIVE);
    WebAuthnCredentialRecord mds = f.key(2, false, Optional.of(NITROKEY),
        AttestationTrust.METADATA_VERIFIED, KeyStatus.ACTIVE);
    WebAuthnCredentialRecord otherModel = f.key(3, false, Optional.of(OTHER_MODEL),
        AttestationTrust.TRUSTED_ANCHOR, KeyStatus.ACTIVE);
    WebAuthnCredentialRecord selfAttested = f.key(4, false, Optional.of(NITROKEY),
        AttestationTrust.SELF, KeyStatus.ACTIVE);
    WebAuthnCredentialRecord unattested = f.key(5, false, Optional.empty(),
        AttestationTrust.NONE, KeyStatus.ACTIVE);
    WebAuthnCredentialRecord synced = f.key(6, true, Optional.of(NITROKEY),
        AttestationTrust.TRUSTED_ANCHOR, KeyStatus.ACTIVE);
    WebAuthnCredentialRecord revoked = f.key(7, false, Optional.of(NITROKEY),
        AttestationTrust.TRUSTED_ANCHOR, KeyStatus.REVOKED);

    assertTrue(StoreSecondFactorInventorySource.accepts(hardware, nitro));
    assertTrue(StoreSecondFactorInventorySource.accepts(hardware, mds));
    assertFalse(StoreSecondFactorInventorySource.accepts(hardware, otherModel));
    assertFalse(StoreSecondFactorInventorySource.accepts(hardware, selfAttested));
    assertFalse(StoreSecondFactorInventorySource.accepts(hardware, unattested));
    assertFalse(StoreSecondFactorInventorySource.accepts(hardware, synced));
    assertFalse(StoreSecondFactorInventorySource.accepts(hardware, revoked));

    assertTrue(StoreSecondFactorInventorySource.accepts(deviceBound, unattested));
    assertFalse(StoreSecondFactorInventorySource.accepts(deviceBound, synced));
    assertFalse(StoreSecondFactorInventorySource.accepts(deviceBound, revoked));

    assertTrue(StoreSecondFactorInventorySource.accepts(any, synced));
    assertFalse(StoreSecondFactorInventorySource.accepts(any, revoked));
    assertThrows(NullPointerException.class,
        () -> StoreSecondFactorInventorySource.accepts(null, nitro));
  }

  @Test
  @DisplayName("the inventory counts compliant keys and TOTP only where the rule accepts TOTP")
  void inventory() {
    RequirementFixture f = new RequirementFixture();
    f.registerHardwareKey();
    f.registerSyncedPasskey();
    f.activateTotp();

    assertEquals(new SecondFactorInventory(1, false), f.inventory.inventoryOf(TENANT, ALICE,
        f.evaluator.effectiveRule(Set.of(OFFICE)).getOrThrow()), "no TOTP for hardware");
    assertEquals(new SecondFactorInventory(2, true), f.inventory.inventoryOf(TENANT, ALICE,
        f.evaluator.effectiveRule(Set.of(FINANCE)).getOrThrow()));
    assertEquals(new SecondFactorInventory(2, false),
        new StoreSecondFactorInventorySource(f.keys, RP_ID).inventoryOf(TENANT, ALICE,
            f.evaluator.effectiveRule(Set.of(FINANCE)).getOrThrow()), "without a TOTP store");
    assertEquals(new SecondFactorInventory(0, false),
        new StoreSecondFactorInventorySource(f.keys, "other.example.com").inventoryOf(TENANT,
            ALICE, f.evaluator.effectiveRule(Set.of(EDITOR)).getOrThrow()), "per RP ID");
    assertThrows(NullPointerException.class,
        () -> new StoreSecondFactorInventorySource(f.keys, RP_ID, null));
    assertThrows(NullPointerException.class, () -> f.inventory.inventoryOf(TENANT, ALICE, null));
  }

  @Test
  @DisplayName("SC001: heldFactors counts every active key and the TOTP credential, whatever a rule accepts")
  void heldFactors_ignoreTheRule() {
    RequirementFixture f = new RequirementFixture();
    f.registerSyncedPasskey();
    f.register(false, Optional.of(OTHER_MODEL), AttestationTrust.TRUSTED_ANCHOR);
    WebAuthnCredentialRecord revoked = f.registerHardwareKey();
    f.keys.update(revoked, revoked.withStatus(KeyStatus.REVOKED)).getOrThrow();
    f.activateTotp();

    assertEquals(new SecondFactorInventory(0, false), f.inventory.inventoryOf(TENANT, ALICE,
        f.evaluator.effectiveRule(Set.of(OFFICE)).getOrThrow()),
        "the hardware rule accepts none of them");
    assertEquals(new HeldSecondFactors(2, true), f.inventory.heldFactors(TENANT, ALICE),
        "the synced passkey and the key of another model are held; the revoked key is not");
    assertTrue(f.inventory.heldFactors(TENANT, ALICE).holdsAny());
    assertEquals(new HeldSecondFactors(2, false),
        new StoreSecondFactorInventorySource(f.keys, RP_ID).heldFactors(TENANT, ALICE),
        "without a TOTP store");
    assertEquals(new HeldSecondFactors(0, true),
        new StoreSecondFactorInventorySource(f.keys, "other.example.com", f.totp)
            .heldFactors(TENANT, ALICE), "keys per RP ID");
    assertEquals(HeldSecondFactors.none(),
        f.inventory.heldFactors(TENANT, SubjectId.of("dave")), "an account without a factor");
    assertFalse(HeldSecondFactors.none().holdsAny());
    assertThrows(NullPointerException.class, () -> f.inventory.heldFactors(TENANT, null));
    assertThrows(NullPointerException.class, () -> f.inventory.heldFactors(null, ALICE));
  }

  @Test
  @DisplayName("SC001: a source that does not override heldFactors fails closed - the account is assumed to hold a factor")
  void heldFactors_defaultFailsClosed() {
    SecondFactorInventorySource onlyTheRuleView =
        (tenant, subject, rule) -> new SecondFactorInventory(0, false);

    HeldSecondFactors held = onlyTheRuleView.heldFactors(TENANT, ALICE);

    assertEquals(HeldSecondFactors.assumedHeld(), held);
    assertTrue(held.holdsAny());
    assertThrows(IllegalArgumentException.class, () -> new HeldSecondFactors(-1, false));
  }
}
