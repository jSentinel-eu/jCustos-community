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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntConsumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S7: what the Eclipse-Store security-key and assurance stores write, beyond the contracts - the
 * write volume of a sign-in (JS-SEC-125), no session id in the assurance table, the bound per
 * account as a property of the view, and {@code toString} of the stored types (CWE-532).
 */
@DisplayName("S7 - Eclipse-Store security-key and assurance stores")
class EclipseStoreSecurityKeyStoresTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final String RP_ID = "login.example.org";
  private static final int OPERATIONS = 2_000;
  /** Generous for what the operations really write, far below a rewrite of the table each. */
  private static final long BYTES_ALLOWED = 3_000_000L;

  @TempDir
  Path tempDir;

  private static long bytesOnDisk(Path directory) {
    try (Stream<Path> files = Files.walk(directory)) {
      return files.filter(Files::isRegularFile).mapToLong(file -> {
        try {
          return Files.size(file);
        } catch (IOException gone) {
          return 0L; // a file the housekeeping removed meanwhile
        }
      }).sum();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private long growth(int count, IntConsumer operation) {
    long before = bytesOnDisk(tempDir);
    for (int i = 0; i < count; i++) {
      operation.accept(i);
    }
    return bytesOnDisk(tempDir) - before;
  }

  private static WebAuthnCredentialRecord key(String subject, int id) {
    byte[] credentialId = {(byte) (id >>> 8), (byte) id, 5, 5};
    byte[] handle = new byte[UserHandle.LENGTH];
    handle[0] = (byte) (id >>> 8);
    handle[1] = (byte) id;
    return new WebAuthnCredentialRecord(TenantId.DEFAULT, SubjectId.of(subject), RP_ID,
        new CredentialId(credentialId), new UserHandle(handle),
        new byte[] {(byte) 0xA5, 0x11, 0x22, 0x33, 0x44}, 0L, Optional.empty(),
        Set.of(KeyTransport.USB), "packed", AttestationTrust.TRUSTED_ANCHOR, Optional.empty(),
        true, false, false, "key " + id, KeyStatus.ACTIVE, T0, Optional.empty(), 0L);
  }

  @Test
  @DisplayName("2 000 keys, then 2 000 sign-ins with one of them: each writes its slot, not the table")
  void signInWritesTheKeyOnly() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      WebAuthnCredentialStore store = storage.webAuthnCredentialStore();
      long registered = growth(OPERATIONS, i -> store.add(key("user-" + i, i)).getOrThrow());
      assertTrue(registered < BYTES_ALLOWED,
          "registering " + OPERATIONS + " keys wrote " + registered + " bytes");

      WebAuthnCredentialRecord[] current = {
          store.find(TenantId.DEFAULT, RP_ID, key("user-7", 7).credentialId()).orElseThrow()};
      long signIns = growth(OPERATIONS, i -> current[0] = store.update(current[0],
          current[0].afterAssertion(i + 1L, false, T0.plusSeconds(i))).getOrThrow());
      assertTrue(signIns < BYTES_ALLOWED,
          OPERATIONS + " sign-ins with one key among " + OPERATIONS + " wrote " + signIns
              + " bytes");
      assertEquals(OPERATIONS, store.find(TenantId.DEFAULT, RP_ID,
          current[0].credentialId()).orElseThrow().signCount());
    }
  }

  @Test
  @DisplayName("the assurance table is keyed by a digest: no session id reaches the storage files")
  void noSessionIdOnDisk() throws IOException {
    String sessionId = "s7-session-id-that-must-not-be-stored-" + HexFormat.of().formatHex(
        new byte[] {1, 2, 3, 4, 5, 6, 7, 8});
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      AuthenticationAssuranceStore store = storage.authenticationAssuranceStore();
      store.recordProof(SessionId.of(sessionId), TenantId.DEFAULT, SubjectId.of("alice"),
          AuthenticationProof.password(T0), T0).getOrThrow();
      assertTrue(store.find(SessionId.of(sessionId)).isPresent());
    }
    byte[] utf8 = sessionId.getBytes(StandardCharsets.UTF_8);
    byte[] utf16 = sessionId.getBytes(StandardCharsets.UTF_16LE);
    try (Stream<Path> files = Files.walk(tempDir)) {
      for (Path file : files.filter(Files::isRegularFile).toList()) {
        byte[] content = Files.readAllBytes(file);
        assertFalse(contains(content, utf8) || contains(content, utf16),
            "the session id is stored in " + file.getFileName());
      }
    }
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      assertTrue(storage.authenticationAssuranceStore().find(SessionId.of(sessionId))
          .isPresent(), "found by the digest after a restart");
    }
  }

  @Test
  @DisplayName("every view works on one table; the bound per account belongs to the view")
  void viewsShareTheTable() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      WebAuthnCredentialStore narrow = storage.webAuthnCredentialStore(1);
      WebAuthnCredentialStore wide = storage.webAuthnCredentialStore();
      narrow.add(key("alice", 1)).getOrThrow();
      SecurityKeyStoreRefusal.CapacityExceeded full = assertInstanceOf(
          SecurityKeyStoreRefusal.CapacityExceeded.class,
          ((Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal>)
              narrow.add(key("alice", 2))).error());
      assertEquals("persistence/webauthn-credential-store-account-capacity-exceeded",
          full.code());
      assertEquals(SecurityKeyStoreRefusal.CapacityExceeded.Scope.ACCOUNT, full.scope());
      wide.add(key("alice", 2)).getOrThrow();
      assertEquals(2, narrow.listFor(TenantId.DEFAULT, SubjectId.of("alice"), RP_ID).size());
      assertThrows(IllegalArgumentException.class, () -> storage.webAuthnCredentialStore(0));
    }
  }

  @Test
  @DisplayName("toString of the stored types shows neither public key, user handle nor credential id")
  void storedTypesMaskTheirBytes() {
    WebAuthnCredentialRecord record = key("alice", 0x1234);
    String credential = StoredWebAuthnCredential.of(record).toString();
    assertTrue(credential.contains(record.keyRef()), credential);
    for (String forbidden : List.of(record.credentialId().toBase64Url(), "[-91, 17, 34",
        "a511223344", HexFormat.of().formatHex(record.credentialId().bytes()))) {
      assertFalse(credential.contains(forbidden), credential);
    }
    String state = StoredSecurityKeyAccountState.of(SecurityKeyAccountState.initial(
        TenantId.DEFAULT, SubjectId.of("alice"), RP_ID, record.userHandle())).toString();
    assertFalse(state.contains(record.userHandle().toBase64Url()), state);
    assertFalse(state.contains("[18, 52"), state);
  }

  private static boolean contains(byte[] haystack, byte[] needle) {
    outer:
    for (int i = 0; i + needle.length <= haystack.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          continue outer;
        }
      }
      return true;
    }
    return false;
  }
}
