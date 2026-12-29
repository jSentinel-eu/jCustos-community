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
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC113 (JS-SEC-123, CWE-178): {@link DemoUserStore} keys its accounts like the demo's login
 * throttle ({@code SubjectKeyCanonicalizer.defaults()}: NFKC, lower case, trimmed), as the
 * {@code CredentialStore} contract requires. Until 00.86.00 only case was compared on creation
 * (SL097) and every lookup matched exactly, so {@code alice} with a full-width or padded twin
 * shared one failure counter, and {@code ALICE} found no record although the throttle counted it
 * as {@code alice}. Real store, real hashing service; no mocks.
 */
@DisplayName("SC113 - DemoUserStore keeps one account per canonical name")
class DemoUserStoreCaseVariantTest {

  private static final String PASSWORD = "Alice-Pass-7x9q";
  private static final String FULL_WIDTH_ALICE = "ａｌｉｃｅ";

  private final DemoUserStore store = new DemoUserStore(PasswordHashingServices.defaults());

  @Test
  @DisplayName("width and white-space twins are refused like case twins")
  void widthAndSpaceTwinsAreRefused() {
    store.create("alice", PASSWORD, "Alice", DemoRole.ROLE_VIEWER);
    for (String twin : List.of(FULL_WIDTH_ALICE, " alice", "alice ", "ALICE")) {
      assertThrows(IllegalStateException.class,
          () -> store.create(twin, "Other-Pass-7x9q", "Twin", DemoRole.ROLE_ADMIN), twin);
      assertThrows(IllegalStateException.class,
          () -> store.register(new DemoUser(twin, "Twin", "unused-hash", DemoRole.ROLE_ADMIN)),
          twin);
    }
    assertEquals(1, store.listAll().size(), "only the first account exists");
  }

  @Test
  @DisplayName("every spelling signs in to the account and names it by its own spelling")
  void everySpellingSignsIn() {
    store.create("Alice", PASSWORD, "Alice", DemoRole.ROLE_VIEWER);
    for (String variant : List.of("Alice", "alice", "ALICE", " alice ", FULL_WIDTH_ALICE)) {
      assertEquals("Alice", store.authenticate(variant, PASSWORD).orElseThrow().username(),
          variant);
      assertEquals("Alice", store.findByUsername(variant).orElseThrow().username(), variant);
    }
    assertTrue(store.authenticate("alice", "Wrong-Pass-7x9q").isEmpty());
  }

  @Test
  @DisplayName("a status change under another spelling reaches the account (CredentialStore)")
  void lifecycleUnderAnotherSpellingReachesTheAccount() {
    store.create("alice", PASSWORD, "Alice", DemoRole.ROLE_VIEWER);
    CredentialUpdateResult result = store.updateStatusIfCurrent("ALICE",
        CredentialStatus.ACTIVE, CredentialStatus.DISABLED, Instant.now());
    assertInstanceOf(CredentialUpdateResult.Updated.class, result);
    CredentialRecord record = store.findByUsername("alice").orElseThrow();
    assertEquals(CredentialStatus.DISABLED, record.status());
    assertTrue(store.authenticate("alice", PASSWORD).isEmpty(), "a disabled account is refused");
  }

  @Test
  @DisplayName("role change and deletion under another spelling act on the one account")
  void roleAndDeletionUnderAnotherSpelling() {
    store.create("root", "Root-Pass-7x9q-Lw", "Root", DemoRole.ROLE_ADMIN);
    store.create("alice", PASSWORD, "Alice", DemoRole.ROLE_VIEWER);
    assertTrue(store.setRole("Alice", DemoRole.ROLE_EDITOR, "root").isSuccess());
    assertEquals(DemoRole.ROLE_EDITOR, store.findUser("alice").orElseThrow().role());
    assertEquals("alice", store.deleteUser("ALICE", "root").getOrThrow().username());
    assertTrue(store.findUser("alice").isEmpty());
    assertTrue(store.findByUsername("alice").isEmpty());
  }
}
