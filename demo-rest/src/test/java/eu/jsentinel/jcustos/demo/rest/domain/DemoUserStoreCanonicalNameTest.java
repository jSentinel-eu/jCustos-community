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
package eu.jsentinel.jcustos.demo.rest.domain;

import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL097 (CWE-1289): an account name is unique without regard to case - {@code ADMIN} next to
 * {@code admin} reads as one account in the audit trail. Real store, real hashing service; no
 * mocks.
 */
@DisplayName("SL097 - DemoUserStore refuses case twins of an existing name")
class DemoUserStoreCanonicalNameTest {

  private final DemoUserStore store = new DemoUserStore(PasswordHashingServices.defaults());

  @Test
  @DisplayName("acceptance 5: create(admin) then create(ADMIN) - IllegalStateException")
  void caseTwinIsRefusedByCreate() {
    store.create("admin", "Admin-Pass-7x9q", "Admin", DemoRole.ROLE_ADMIN);
    assertThrows(IllegalStateException.class,
        () -> store.create("ADMIN", "Other-Pass-7x9q", "Twin", DemoRole.ROLE_ADMIN));
    assertThrows(IllegalStateException.class,
        () -> store.create("Admin", "Other-Pass-7x9q", "Twin", DemoRole.ROLE_VIEWER));
    assertEquals(1, store.listAll().size(), "only the first account exists");
  }

  @Test
  @DisplayName("register applies the same comparison")
  void caseTwinIsRefusedByRegister() {
    store.create("ops", "Ops-Pass-7x9q-Lw", "Ops", DemoRole.ROLE_EDITOR);
    DemoUser twin = new DemoUser("OPS", "Twin", "unused-hash", DemoRole.ROLE_EDITOR);
    assertThrows(IllegalStateException.class, () -> store.register(twin));
  }

  @Test
  @DisplayName("different names stay apart, and the stored name keeps its case")
  void distinctNamesAreKept() {
    store.create("Ops.1", "Ops-Pass-7x9q-Lw", "Ops", DemoRole.ROLE_EDITOR);
    store.create("ops.2", "Ops-Pass-7x9q-Lw", "Ops", DemoRole.ROLE_EDITOR);
    assertTrue(store.findUser("Ops.1").isPresent());
    // SC113: since 00.87.00 every spelling finds the account; it keeps the spelling it was
    // created with (until 00.86.00 "ops.1" found nothing)
    assertEquals("Ops.1", store.findUser("ops.1").orElseThrow().username());
    assertEquals("ops.2", store.findUser("OPS.2").orElseThrow().username());
  }
}
