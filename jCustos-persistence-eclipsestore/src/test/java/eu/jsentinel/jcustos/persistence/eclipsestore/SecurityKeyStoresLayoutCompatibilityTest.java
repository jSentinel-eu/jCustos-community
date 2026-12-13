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
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonySpec;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.OpenedCeremony;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.ChildJvm;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.TokenTablesReader0850;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.TokenTablesWriter0850;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * S7 (G12): a security store written by 00.85.00 has none of the tables of the security-key and
 * assurance stores. Opening it creates none; the first call of each accessor creates its empty
 * table, which 00.85.00 can still open; the first stored entry is the documented one-way step
 * (rollback-boundaries.md). Everything stored survives a restart next to the data of the
 * release, and the indexes that are never stored are rebuilt from it. The storage is written by
 * {@link TokenTablesWriter0850} in a child JVM on the released artefacts of
 * {@value SingleUseTokenLayoutCompatibilityTest#RELEASE} and read back by
 * {@link TokenTablesReader0850} the same way. Synthetic data only.
 */
@DisplayName("S7 - security-key and assurance stores in a storage written by 00.85.00")
class SecurityKeyStoresLayoutCompatibilityTest {

  private static final String RELEASE = SingleUseTokenLayoutCompatibilityTest.RELEASE;
  private static final String RP_ID = "login.example.org";
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SessionId SESSION = SessionId.of("layout-session-1");
  private static final SessionId ROTATED = SessionId.of("layout-session-2");

  @TempDir
  Path tempDir;

  private Path storageDir;

  @BeforeEach
  void writeStorageWithTheRelease() throws Exception {
    storageDir = tempDir.resolve("written-by-" + RELEASE);
    Files.createDirectories(storageDir);
    try (ChildJvm child = ChildJvm.start(SingleUseTokenLayoutCompatibilityTest.releaseClassPath(),
        TokenTablesWriter0850.class, storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String fields = child.nextLine();
      assertTrue(fields.startsWith("tables-fields ") && !fields.contains("webAuthnCredentials")
              && !fields.contains("securityKeyAccountStates")
              && !fields.contains("authenticationAssurances"),
          () -> "the layout of " + RELEASE + ": " + fields);
      assertEquals("written", child.nextLine(), child::transcript);
      assertEquals(0, child.awaitExit(), child::transcript);
    }
  }

  @Test
  @DisplayName("opening creates no table, the accessors create empty ones, and " + RELEASE
      + " still opens the storage")
  void emptyTablesKeepTheStorageReadable() throws Exception {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      assertNull(storage.tables().webAuthnCredentials, "opening alone creates no key table");
      assertNull(storage.tables().securityKeyAccountStates);
      assertNull(storage.tables().authenticationAssurances);

      WebAuthnCredentialStore keys = storage.webAuthnCredentialStore();
      SecurityKeyAccountStateStore states = storage.securityKeyAccountStateStore();
      AuthenticationAssuranceStore assurances = storage.authenticationAssuranceStore();
      assertNotNull(storage.tables().webAuthnCredentials);
      assertNotNull(storage.tables().securityKeyAccountStates);
      assertNotNull(storage.tables().authenticationAssurances);
      assertEquals(List.of(), keys.listFor(TenantId.DEFAULT, ALICE, RP_ID));
      assertEquals(Optional.empty(), states.find(TenantId.DEFAULT, ALICE, RP_ID));
      assertEquals(Optional.empty(), assurances.find(SESSION));
      assertInstanceOf(SecurityKeyStoreRefusal.NotFound.class, error(
          keys.remove(TenantId.DEFAULT, ALICE, RP_ID, new CredentialId(new byte[] {1}), 0)));
    }
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      assertNotNull(storage.tables().webAuthnCredentials, "the empty tables are stored");
      assertEquals(List.of(), storage.webAuthnCredentialStore()
          .listFor(TenantId.DEFAULT, ALICE, RP_ID));
    }
    assertEquals("opened alice-open=true", readWithTheRelease(),
        "no entry was stored, so the release opens the storage");
  }

  @Test
  @DisplayName("keys, account state, assurance and enrolment link survive the restart next to the"
      + " data of " + RELEASE + ", which refuses the storage from then on")
  void storedEntriesSurviveAndAreThePointOfNoReturn() throws Exception {
    Instant now = Instant.now();
    Clock clock = Clock.fixed(now, ZoneOffset.UTC);
    UserHandle handle = new UserHandle(new byte[UserHandle.LENGTH]);
    WebAuthnCredentialRecord first = key(1, handle, now);
    WebAuthnCredentialRecord second = key(2, handle, now);
    WebAuthnCredentialRecord used;
    SecurityKeyAccountState state;
    AuthenticationAssurance assurance;
    char[] linkToken;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      WebAuthnCredentialStore keys = storage.webAuthnCredentialStore();
      keys.add(first).getOrThrow();
      keys.add(second).getOrThrow();
      used = keys.update(first, first.afterAssertion(17, false, now.plusSeconds(5)))
          .getOrThrow();

      SecurityKeyAccountStateStore states = storage.securityKeyAccountStateStore();
      SecurityKeyAccountState initial =
          states.createIfAbsent(SecurityKeyAccountState.initial(TenantId.DEFAULT, ALICE, RP_ID,
              handle)).getOrThrow();
      state = states.update(initial, initial.withRequirement(now, now.plus(Duration.ofDays(7))))
          .getOrThrow();

      AuthenticationAssuranceStore assurances = storage.authenticationAssuranceStore();
      assurances.recordProof(SESSION, TenantId.DEFAULT, ALICE, AuthenticationProof.password(now),
          now).getOrThrow();
      assurances.recordProof(SESSION, TenantId.DEFAULT, ALICE,
          AuthenticationProof.deviceBoundKey(now.plusSeconds(5), true), now.plusSeconds(5))
          .getOrThrow();
      assurances.withholdRoles(SESSION, Set.of(new RoleName("admin")), now.plusSeconds(6))
          .getOrThrow();
      assurance = assurances.rekey(SESSION, ROTATED).getOrThrow();

      EnrolmentLinkStore links = storage.enrolmentLinkStore(clock);
      try (SecretValue token = links.issue(TenantId.DEFAULT, ALICE, RP_ID,
          EnrolmentLinkPurpose.ADMIN_RESET, Optional.of(SubjectId.of("admin")),
          Duration.ofHours(24)).getOrThrow().token()) {
        linkToken = token.asChars();
      }
    }

    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      WebAuthnCredentialStore keys = storage.webAuthnCredentialStore();
      assertEquals(List.of(used, second), keys.listFor(TenantId.DEFAULT, ALICE, RP_ID),
          "the rebuilt index keeps the registration order");
      assertEquals(Optional.of(used), keys.find(TenantId.DEFAULT, RP_ID, used.credentialId()));
      assertEquals(Optional.empty(),
          keys.find(new TenantId("acme"), RP_ID, used.credentialId()), "tenant separation");
      assertInstanceOf(SecurityKeyStoreRefusal.Duplicate.class, error(keys.add(first)));
      assertInstanceOf(SecurityKeyStoreRefusal.BelowMinimum.class, error(
          keys.remove(TenantId.DEFAULT, ALICE, RP_ID, second.credentialId(), 2)));

      SecurityKeyAccountStateStore states = storage.securityKeyAccountStateStore();
      assertEquals(Optional.of(state), states.find(TenantId.DEFAULT, ALICE, RP_ID));
      assertEquals(Optional.of(state), states.findByUserHandle(TenantId.DEFAULT, RP_ID, handle),
          "the rebuilt user-handle index");
      assertInstanceOf(SecurityKeyStoreRefusal.Duplicate.class, error(states.createIfAbsent(
          SecurityKeyAccountState.initial(TenantId.DEFAULT, SubjectId.of("bob"), RP_ID, handle))));

      AuthenticationAssuranceStore assurances = storage.authenticationAssuranceStore();
      assertEquals(Optional.empty(), assurances.find(SESSION), "the rotation moved it");
      assertEquals(Optional.of(assurance), assurances.find(ROTATED));
      assertEquals(Set.of(ProofMethod.PASSWORD, ProofMethod.SECURITY_KEY),
          Set.copyOf(assurance.proofs().stream().map(AuthenticationProof::method).toList()));

      EnrolmentLinkStore links = storage.enrolmentLinkStore(Clock.fixed(now, ZoneOffset.UTC));
      try (SecretValue presented = SecretValue.ofChars(linkToken.clone())) {
        EnrolmentLinkRecord redeemed =
            links.redeem(TenantId.DEFAULT, RP_ID, presented).getOrThrow();
        assertTrue(links.confirmsRedemption(redeemed, RP_ID));
        assertTrue(links.redeem(TenantId.DEFAULT, RP_ID, presented).isFailure(),
            "redeemed once, also across the restart");
      }

      WebAuthnCeremonyStore ceremonies = storage.webAuthnCeremonyStore(clock);
      CeremonyBinding binding = CeremonyBinding.of("layout-session-2", "https://" + RP_ID);
      OpenedCeremony opened = ceremonies.open(TenantId.DEFAULT, binding, CeremonySpec.signIn(
          CeremonyKind.SECOND_FACTOR, RP_ID, ALICE, handle, UserVerification.REQUIRED,
          Set.of(used.credentialId(), second.credentialId()))).getOrThrow();
      CeremonyRecord consumed = ceremonies.consume(TenantId.DEFAULT, opened.id(), binding,
          CeremonyKind.SECOND_FACTOR).getOrThrow();
      assertEquals(SingleUseState.CONSUMED, consumed.state());
      assertArrayEquals(opened.record().challenge(), consumed.challenge());
      assertEquals(opened.record().credentialIds(), consumed.credentialIds());
      assertTrue(ceremonies.consume(TenantId.DEFAULT, opened.id(), binding,
          CeremonyKind.SECOND_FACTOR).isFailure(), "a ceremony is consumed once");

      assertTrue(storage.passwordResetTokenStore().findByHash(
              new Sha256TokenHasher().hash("reset-alice".toCharArray())).isPresent(),
          "the data of the release are untouched");
    }

    String outcome = readWithTheRelease();
    assertTrue(outcome.startsWith("refused ") && outcome.contains("Missing runtime type"),
        () -> "the documented one-way step (rollback-boundaries.md): " + outcome);
  }

  private static WebAuthnCredentialRecord key(int id, UserHandle handle, Instant createdAt) {
    return new WebAuthnCredentialRecord(TenantId.DEFAULT, ALICE, RP_ID,
        new CredentialId(new byte[] {(byte) id, 9, 9, 9}), handle,
        new byte[] {(byte) 0xA5, (byte) id, 2, 3}, 0L,
        Optional.of(UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a")),
        Set.of(KeyTransport.USB, KeyTransport.NFC), "packed", AttestationTrust.TRUSTED_ANCHOR,
        id == 1 ? Optional.of(true) : Optional.empty(), true, false, false, "Nitrokey " + id,
        KeyStatus.ACTIVE, createdAt, Optional.empty(), 0L);
  }

  private static <V, E> E error(Result<V, E> result) {
    if (result instanceof Result.Failure<V, E> failure) {
      return failure.error();
    }
    return fail("expected a refusal, got " + result);
  }

  /** Opens the storage in a child JVM on the released artefacts and returns its verdict. */
  private String readWithTheRelease() throws Exception {
    try (ChildJvm child = ChildJvm.start(SingleUseTokenLayoutCompatibilityTest.releaseClassPath(),
        TokenTablesReader0850.class, storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String outcome = child.nextLine();
      assertEquals(0, child.awaitExit(), child::transcript);
      return outcome;
    }
  }
}
