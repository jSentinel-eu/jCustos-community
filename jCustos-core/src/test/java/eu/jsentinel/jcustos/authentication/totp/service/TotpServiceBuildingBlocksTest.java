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
package eu.jsentinel.jcustos.authentication.totp.service;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpMatch;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.TotpStoreRefusal;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenMaterial;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.BOB;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.CAROL;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.EDITOR;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.FINANCE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.OFFICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.TENANT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The building blocks of the TOTP services (T3 of 00.86.00): the {@code otpauth} URI, the pending
 * enrolment record, the eligibility by roles, the step-up offer and the value types. Real
 * implementations; the only test double is a JDK dynamic proxy around the real in-memory store.
 */
@DisplayName("T3 - TOTP service building blocks")
class TotpServiceBuildingBlocksTest {

  private static final Instant T0 = Instant.parse("2026-11-10T10:00:00Z");

  @Nested
  @DisplayName("otpauth URI")
  class Uri {

    @Test
    @DisplayName("percent-encodes the label and carries every parameter")
    void format() {
      char[] uri = OtpauthUri.of("Ä Corp", "max mustermann+1@example.org",
          "JBSWY3DPEHPK3PXP".toCharArray(),
          TotpParameters.DEFAULT.withAlgorithm(TotpAlgorithm.SHA512).withDigits(8));
      assertEquals("otpauth://totp/%C3%84%20Corp:max%20mustermann%2B1%40example.org"
          + "?secret=JBSWY3DPEHPK3PXP&issuer=%C3%84%20Corp&algorithm=SHA512&digits=8&period=30",
          new String(uri));
    }

    @Test
    @DisplayName("refuses a colon, a control character and a blank name")
    void labelParts() {
      for (String bad : List.of("a:b", "a\nb", "", "  ")) {
        assertThrows(IllegalArgumentException.class,
            () -> OtpauthUri.requireLabelPart(bad, "issuer"), bad);
      }
      assertThrows(NullPointerException.class, () -> OtpauthUri.requireLabelPart(null, "x"));
      assertEquals("alice", OtpauthUri.requireLabelPart("alice", "account"));
    }
  }

  @Nested
  @DisplayName("pending enrolment record")
  class Record {

    private final EncryptedSecret sealed =
        new EncryptedSecret("totp-k1", new byte[12], new byte[36]);
    private final TotpCredentialId id = new TotpCredentialId("enrolment-1");
    private final TokenMaterial material = new TokenMaterial(TokenPurpose.TOTP_ENROLMENT,
        new TokenOwner(TENANT, "alice"), "lookup-hash", new byte[0], T0,
        T0.plus(Duration.ofMinutes(10)));

    @Test
    @DisplayName("is built from the minted material, opens and changes state only")
    void fromMaterial() {
      TotpEnrolmentRecord record = TotpEnrolmentRecord.of(material, id, TotpParameters.DEFAULT,
          sealed);
      assertEquals(SingleUseState.OPEN, record.state());
      assertEquals(0L, record.version());
      assertEquals(TotpParameters.DEFAULT, record.parameters(TotpParameters.MAX_WINDOW));
      TotpEnrolmentRecord consumed = record.withState(SingleUseState.CONSUMED, 1L);
      assertEquals(SingleUseState.CONSUMED, consumed.state());
      assertEquals(1L, consumed.version());
      assertEquals(record.sealed(), consumed.sealed());
      assertEquals(record.credentialId(), consumed.credentialId());
      assertEquals(0, record.verifierDigest().length, "an opaque hash token keeps no digest");
    }

    @Test
    @DisplayName("toString names the enrolment but neither the hash nor the sealed bytes")
    void toStringRedacts() {
      String text = TotpEnrolmentRecord.of(material, id, TotpParameters.DEFAULT, sealed)
          .toString();
      assertFalse(text.contains("lookup-hash"));
      assertTrue(text.contains("enrolment-1"));
      assertTrue(text.contains("keyId totp-k1"));
    }

    @Test
    @DisplayName("refuses another purpose, a blank key, a bad lifetime and bad parameters")
    void validation() {
      TokenOwner owner = new TokenOwner(TENANT, "alice");
      Instant later = T0.plusSeconds(600);
      assertThrows(IllegalArgumentException.class, () -> new TotpEnrolmentRecord(
          TokenPurpose.RECOVERY_CODE, owner, "k", T0, later, SingleUseState.OPEN, 0, id,
          TotpAlgorithm.SHA1, 6, TotpParameters.DEFAULT_PERIOD, sealed));
      assertThrows(IllegalArgumentException.class, () -> new TotpEnrolmentRecord(
          TokenPurpose.TOTP_ENROLMENT, owner, " ", T0, later, SingleUseState.OPEN, 0, id,
          TotpAlgorithm.SHA1, 6, TotpParameters.DEFAULT_PERIOD, sealed));
      assertThrows(IllegalArgumentException.class, () -> new TotpEnrolmentRecord(
          TokenPurpose.TOTP_ENROLMENT, owner, "k", T0, T0, SingleUseState.OPEN, 0, id,
          TotpAlgorithm.SHA1, 6, TotpParameters.DEFAULT_PERIOD, sealed));
      assertThrows(IllegalArgumentException.class, () -> new TotpEnrolmentRecord(
          TokenPurpose.TOTP_ENROLMENT, owner, "k", T0, later, SingleUseState.OPEN, -1, id,
          TotpAlgorithm.SHA1, 6, TotpParameters.DEFAULT_PERIOD, sealed));
      assertThrows(IllegalArgumentException.class, () -> new TotpEnrolmentRecord(
          TokenPurpose.TOTP_ENROLMENT, owner, "k", T0, later, SingleUseState.OPEN, 0, id,
          TotpAlgorithm.SHA1, 7, TotpParameters.DEFAULT_PERIOD, sealed));
      assertThrows(IllegalArgumentException.class, () -> new TotpEnrolmentRecord(
          TokenPurpose.TOTP_ENROLMENT, owner, "k", T0, later, SingleUseState.OPEN, 0, id,
          TotpAlgorithm.SHA1, 6, Duration.ofSeconds(60), sealed));
    }
  }

  @Nested
  @DisplayName("eligibility by roles")
  class Eligibility {

    private final TotpFixture f = new TotpFixture();
    private final Set<SubjectId> withKeys = new HashSet<>();
    private final SecondFactorInventorySource keys = (tenant, subject, rule) ->
        new SecondFactorInventory(withKeys.contains(subject) ? 1 : 0, false);
    private final BiFunction<TenantId, SubjectId, Set<RoleName>> roleMap = (tenant, subject) ->
        subject.equals(ALICE) ? Set.of(EDITOR)
            : subject.equals(BOB) ? Set.of(FINANCE)
            : subject.equals(CAROL) ? Set.of(OFFICE) : null;

    @Test
    @DisplayName("optional and second-factor roles accept TOTP, a hardware role does not")
    void allows() {
      TotpEligibility eligibility = TotpEligibility.byRoles(f.evaluator, roleMap,
          () -> NoopRoleHierarchy.INSTANCE);
      assertTrue(eligibility.allows(TENANT, ALICE).getOrThrow());
      assertTrue(eligibility.allows(TENANT, BOB).getOrThrow());
      assertFalse(eligibility.allows(TENANT, CAROL).getOrThrow());
      assertTrue(eligibility.allows(TENANT, SubjectId.of("ghost")).isFailure(),
          "unknown roles fail closed");
    }

    @Test
    @DisplayName("removal: free for optional rules; under a requirement only with enough keys")
    void mayRemove() {
      TotpEligibility withoutKeys = TotpEligibility.byRoles(f.evaluator, roleMap,
          () -> NoopRoleHierarchy.INSTANCE);
      assertTrue(withoutKeys.mayRemove(TENANT, ALICE).getOrThrow());
      assertFalse(withoutKeys.mayRemove(TENANT, BOB).getOrThrow());

      TotpEligibility counting = TotpEligibility.byRoles(f.evaluator, roleMap,
          () -> NoopRoleHierarchy.INSTANCE, keys);
      assertFalse(counting.mayRemove(TENANT, BOB).getOrThrow());
      withKeys.add(BOB);
      assertTrue(counting.mayRemove(TENANT, BOB).getOrThrow());
      assertTrue(counting.mayRemove(TENANT, SubjectId.of("ghost")).isFailure());

      TotpEligibility failingKeys = TotpEligibility.byRoles(f.evaluator, roleMap,
          () -> NoopRoleHierarchy.INSTANCE, (tenant, subject, rule) -> {
            throw new IllegalStateException("key store down");
          });
      assertTrue(failingKeys.mayRemove(TENANT, BOB).isFailure());
    }

    @Test
    @DisplayName("a lambda eligibility keeps the credential; always() allows everything")
    void defaults() {
      TotpEligibility lambda = (tenant, subject) -> Result.success(Boolean.TRUE);
      assertFalse(lambda.mayRemove(TENANT, ALICE).getOrThrow());
      assertTrue(TotpEligibility.always().allows(TENANT, CAROL).getOrThrow());
      assertTrue(TotpEligibility.always().mayRemove(TENANT, CAROL).getOrThrow());
    }

    @Test
    @DisplayName("an eligibility that throws or answers null is undecidable")
    void undecidable() {
      assertTrue(TotpServiceSupport.judge(() -> {
        throw new IllegalStateException("down");
      }, "test").isFailure());
      assertTrue(TotpServiceSupport.judge(() -> null, "test").isFailure());
      assertTrue(TotpServiceSupport.judge(() -> Result.success(null), "test").isFailure());
      assertTrue(TotpServiceSupport.judge(() -> Result.success(Boolean.TRUE), "test")
          .getOrThrow());
    }
  }

  @Nested
  @DisplayName("step-up offer")
  class Offer {

    private final TotpFixture f = new TotpFixture();

    @Test
    @DisplayName("TOTP is offered only with a credential and a rule that accepts it")
    void offer() {
      AvailableProofMethods available = TotpProofMethods.including(
          AvailableProofMethods.accepted(), f.credentials, f.eligibility);
      assertFalse(available.availableFor(TENANT, ALICE).contains(ProofMethod.TOTP));
      assertTrue(available.availableFor(TENANT, ALICE).contains(ProofMethod.SECURITY_KEY));
      activate(f.credentials, ALICE);
      activate(f.credentials, CAROL);
      assertTrue(available.availableFor(TENANT, ALICE).contains(ProofMethod.TOTP));
      assertFalse(available.availableFor(TENANT, CAROL).contains(ProofMethod.TOTP),
          "never under a hardware requirement");
    }

    @Test
    @DisplayName("a base without methods, and a failing store, leave TOTP out or alone")
    void edgeCases() {
      activate(f.credentials, ALICE);
      AvailableProofMethods fromNothing = TotpProofMethods.including(
          (tenant, subject) -> Set.of(), f.credentials, f.eligibility);
      assertEquals(EnumSet.of(ProofMethod.TOTP), fromNothing.availableFor(TENANT, ALICE));
      AvailableProofMethods fromNull = TotpProofMethods.including(
          (tenant, subject) -> null, f.credentials, f.eligibility);
      assertEquals(EnumSet.of(ProofMethod.TOTP), fromNull.availableFor(TENANT, ALICE));

      TotpCredentialStore failing = failingFind(f.credentials);
      AvailableProofMethods broken = TotpProofMethods.including(
          AvailableProofMethods.accepted(), failing, f.eligibility);
      assertFalse(broken.availableFor(TENANT, ALICE).contains(ProofMethod.TOTP));
    }

    private void activate(TotpCredentialStore store, SubjectId subject) {
      store.activate(TotpCredentialRecord.activated(TENANT, subject,
          new TotpCredentialId("c-" + subject.value()), TotpParameters.DEFAULT,
          new EncryptedSecret("totp-k1", new byte[12], new byte[36]), -1L, T0)).getOrThrow();
    }
  }

  /** The real store behind a JDK proxy whose {@code find} fails. */
  static TotpCredentialStore failingFind(TotpCredentialStore real) {
    InvocationHandler handler = (proxy, method, args) -> {
      if (method.getName().equals("find")) {
        throw new IllegalStateException("store down");
      }
      try {
        return method.invoke(real, args);
      } catch (java.lang.reflect.InvocationTargetException e) {
        throw e.getCause();
      }
    };
    return (TotpCredentialStore) Proxy.newProxyInstance(TotpCredentialStore.class.getClassLoader(),
        new Class<?>[] {TotpCredentialStore.class}, handler);
  }

  @Nested
  @DisplayName("value types")
  class Values {

    @Test
    @DisplayName("a verification proves TOTP within the window and is no passwordless sign-in")
    void verification() {
      AuthenticationProof totp = AuthenticationProof.totp(T0);
      assertEquals(1, new TotpVerification(TENANT, ALICE, ProofUse.STEP_UP, totp, 1).drift());
      assertThrows(IllegalArgumentException.class,
          () -> new TotpVerification(TENANT, ALICE, ProofUse.PASSWORDLESS, totp, 0));
      assertThrows(IllegalArgumentException.class, () -> new TotpVerification(TENANT, ALICE,
          ProofUse.SECOND_FACTOR, AuthenticationProof.password(T0), 0));
      assertThrows(IllegalArgumentException.class,
          () -> new TotpVerification(TENANT, ALICE, ProofUse.SECOND_FACTOR, totp, 2));
      assertThrows(IllegalArgumentException.class,
          () -> new TotpVerification(TENANT, ALICE, ProofUse.SECOND_FACTOR, totp, -2));
    }

    @Test
    @DisplayName("results validate their components")
    void results() {
      assertThrows(IllegalArgumentException.class,
          () -> new TotpResetOutcome(TENANT, ALICE, true, -1, T0));
      assertThrows(NullPointerException.class,
          () -> new TotpActivation(TENANT, ALICE, null, false, T0));
      assertThrows(IllegalArgumentException.class,
          () -> new TotpEnrolmentError.Throttled(Duration.ofSeconds(-1)));
      assertThrows(IllegalArgumentException.class,
          () -> new TotpVerificationError.Throttled(Duration.ofSeconds(-1)));
      assertThrows(NullPointerException.class,
          () -> new TotpVerificationError.NotAccepted(null));
      assertThrows(NullPointerException.class,
          () -> new TotpAdministrationError.FreshProofRequired(null));
      assertThrows(NullPointerException.class,
          () -> new TotpEnrolmentError.FreshProofRequired(null));
    }

    @Test
    @DisplayName("every error has its own stable code")
    void codes() {
      StepUpRequirement requirement = StepUpRequirement.secondFactor(Duration.ofMinutes(5));
      List<String> codes = List.of(
          new TotpEnrolmentError.NotAllowedForAccount().code(),
          new TotpEnrolmentError.FreshProofRequired(requirement).code(),
          new TotpEnrolmentError.CodeRejected().code(),
          new TotpEnrolmentError.EnrolmentInvalid().code(),
          new TotpEnrolmentError.NotEnrolled().code(),
          new TotpEnrolmentError.RemovalRefused().code(),
          new TotpEnrolmentError.Throttled(Duration.ZERO).code(),
          new TotpEnrolmentError.Unavailable().code(),
          new TotpVerificationError.Rejected().code(),
          new TotpVerificationError.Throttled(Duration.ZERO).code(),
          new TotpVerificationError.NotAccepted(requirement).code(),
          new TotpVerificationError.Unavailable().code(),
          new TotpAdministrationError.SelfResetRefused().code(),
          new TotpAdministrationError.FreshProofRequired(requirement).code(),
          new TotpAdministrationError.NotEnrolled().code(),
          new TotpAdministrationError.Unavailable().code());
      assertEquals(codes.size(), Set.copyOf(codes).size());
      assertTrue(codes.stream().allMatch(code -> code.startsWith("totp/")));
    }

    @Test
    @DisplayName("acceptsTotp: TOTP accepted and no level above multi-factor")
    void acceptsTotp() {
      StepUpRequirement secondFactor = StepUpRequirement.secondFactor(Duration.ofMinutes(5));
      assertTrue(TotpVerificationService.acceptsTotp(secondFactor));
      assertTrue(TotpVerificationService.acceptsTotp(secondFactor.withMinimumLevel(
          eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.MULTI_FACTOR)));
      assertFalse(TotpVerificationService.acceptsTotp(secondFactor.withMinimumLevel(
          eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.HARDWARE_BOUND)));
      assertFalse(TotpVerificationService.acceptsTotp(
          StepUpRequirement.securityKey(Duration.ofMinutes(5))));
    }

    @Test
    @DisplayName("the summary of a credential shows no secret")
    void summary() {
      TotpCredentialRecord record = TotpCredentialRecord.activated(TENANT, ALICE,
          new TotpCredentialId("c1"), TotpParameters.DEFAULT,
          new EncryptedSecret("totp-k1", new byte[12], new byte[36]), 5L, T0);
      TotpCredentialSummary summary = TotpCredentialSummary.of(
          record.withAcceptedStep(6L, T0.plusSeconds(30)));
      assertEquals(TotpAlgorithm.SHA1, summary.algorithm());
      assertEquals(Optional.of(T0.plusSeconds(30)), summary.lastUsedAt());
      assertEquals(T0, summary.createdAt());
    }

    @Test
    @DisplayName("the store refusals the verification service maps are complete")
    void storeRefusals() {
      // the service maps exactly these; a new variant must be considered there
      assertEquals(5, TotpStoreRefusal.class.getPermittedSubclasses().length);
      assertEquals(0, new TotpMatch(0, 0).drift());
    }
  }

  @Nested
  @DisplayName("other second factors")
  class OtherFactors {

    private final OtherSecondFactors failing = (tenant, subject) -> Result.failure("down");
    private final OtherSecondFactors throwing = (tenant, subject) -> {
      throw new IllegalStateException("down");
    };

    @Test
    @DisplayName("assumed and none answer without looking")
    void constants() {
      assertEquals(Boolean.TRUE, OtherSecondFactors.assumed().heldBy(TENANT, ALICE).getOrThrow());
      assertEquals(Boolean.FALSE, OtherSecondFactors.none().heldBy(TENANT, ALICE).getOrThrow());
    }

    @Test
    @DisplayName("or: a factor wins, an undecided source is not hidden by a negative one")
    void or() {
      OtherSecondFactors none = OtherSecondFactors.none();
      OtherSecondFactors held = OtherSecondFactors.assumed();
      assertEquals(Boolean.FALSE, none.or(none).heldBy(TENANT, ALICE).getOrThrow());
      assertEquals(Boolean.TRUE, none.or(held).heldBy(TENANT, ALICE).getOrThrow());
      assertEquals(Boolean.TRUE, failing.or(held).heldBy(TENANT, ALICE).getOrThrow());
      assertEquals(Boolean.TRUE, held.or(throwing).heldBy(TENANT, ALICE).getOrThrow());
      assertTrue(failing.or(none).heldBy(TENANT, ALICE).isFailure());
      assertTrue(none.or(throwing).heldBy(TENANT, ALICE).isFailure());
      assertTrue(none.or((tenant, subject) -> null).heldBy(TENANT, ALICE).isFailure());
    }

    @Test
    @DisplayName("security keys: an active key of the account counts; a failing store is undecided")
    void securityKeys() {
      TotpFixture f = new TotpFixture();
      OtherSecondFactors keys = OtherSecondFactors.securityKeys(f.keys, TotpFixture.RP_ID);
      assertEquals(Boolean.FALSE, keys.heldBy(TENANT, BOB).getOrThrow());
      f.addSecurityKey(BOB, KeyStatus.SUSPENDED_COUNTER_REGRESSION);
      assertEquals(Boolean.FALSE, keys.heldBy(TENANT, BOB).getOrThrow());
      f.addSecurityKey(ALICE, KeyStatus.ACTIVE);
      assertEquals(Boolean.TRUE, keys.heldBy(TENANT, ALICE).getOrThrow());
      assertEquals(Boolean.FALSE, OtherSecondFactors.securityKeys(f.keys, "other.example.com")
          .heldBy(TENANT, ALICE).getOrThrow(), "keys of another RP ID do not count");

      WebAuthnCredentialStore down = (WebAuthnCredentialStore) Proxy.newProxyInstance(
          WebAuthnCredentialStore.class.getClassLoader(),
          new Class<?>[] {WebAuthnCredentialStore.class}, (proxy, method, args) -> {
            throw new IllegalStateException("store down");
          });
      assertTrue(OtherSecondFactors.securityKeys(down, TotpFixture.RP_ID)
          .heldBy(TENANT, ALICE).isFailure());
      assertThrows(NullPointerException.class,
          () -> OtherSecondFactors.securityKeys(null, TotpFixture.RP_ID));
    }

    @Test
    @DisplayName("recovery codes: unused codes count; a failing service is undecided")
    void recoveryCodes() {
      TotpFixture f = new TotpFixture();
      OtherSecondFactors codes = OtherSecondFactors.recoveryCodes(f.recoveryCodes);
      assertEquals(Boolean.FALSE, codes.heldBy(TENANT, ALICE).getOrThrow());
      f.prove(ALICE, AuthenticationProof.deviceBoundKey(f.kit.clock.instant(), true));
      assertTrue(f.recoveryCodes.regenerate(TENANT, ALICE, TotpFixture.session(ALICE))
          .isSuccess());
      assertEquals(Boolean.TRUE, codes.heldBy(TENANT, ALICE).getOrThrow());

      RecoveryCodeService down = (RecoveryCodeService) Proxy.newProxyInstance(
          RecoveryCodeService.class.getClassLoader(), new Class<?>[] {RecoveryCodeService.class},
          (proxy, method, args) -> {
            throw new IllegalStateException("store down");
          });
      assertTrue(OtherSecondFactors.recoveryCodes(down).heldBy(TENANT, ALICE).isFailure());
    }

    @Test
    @DisplayName("SC049: TOTP counts for a key registration; a failing or null-answering store is undecided")
    void totp() {
      TotpFixture f = new TotpFixture();
      OtherSecondFactors totp = OtherSecondFactors.totp(f.credentials);
      assertEquals(Boolean.FALSE, totp.heldBy(TENANT, ALICE).getOrThrow());
      f.credentials.activate(TotpCredentialRecord.activated(TENANT, ALICE,
          new TotpCredentialId("c-alice"), TotpParameters.DEFAULT,
          new EncryptedSecret("totp-k1", new byte[12], new byte[36]), -1L, T0)).getOrThrow();
      assertEquals(Boolean.TRUE, totp.heldBy(TENANT, ALICE).getOrThrow());
      assertEquals(Boolean.FALSE, totp.heldBy(TENANT, BOB).getOrThrow());
      assertEquals(Boolean.FALSE, totp.heldBy(new TenantId("other"), ALICE).getOrThrow(),
          "a TOTP credential of another tenant does not count");

      assertTrue(OtherSecondFactors.totp(failingFind(f.credentials)).heldBy(TENANT, ALICE)
          .isFailure());
      TotpCredentialStore nulling = (TotpCredentialStore) Proxy.newProxyInstance(
          TotpCredentialStore.class.getClassLoader(), new Class<?>[] {TotpCredentialStore.class},
          (proxy, method, args) -> null);
      assertTrue(OtherSecondFactors.totp(nulling).heldBy(TENANT, ALICE).isFailure());
      assertThrows(NullPointerException.class, () -> OtherSecondFactors.totp(null));
    }
  }
}
