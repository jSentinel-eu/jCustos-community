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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The step-up requirement (00.86.00, S5a; Architecture 4.3, bridge concept 0.1): freshness and
 * maximum age, accepted methods with user verification, minimum level, method token
 * {@code HARDWARE}/{@code MFA}.
 */
@DisplayName("S5a — StepUpRequirement")
class StepUpRequirementTest {

  private static final Instant NOW = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration FIVE_MINUTES = Duration.ofMinutes(5);
  private static final SessionId SESSION = SessionId.of("sref-0123456789abcdef");
  private static final SubjectId ALICE = SubjectId.of("alice");

  private static AuthenticationAssurance assuranceOf(AuthenticationProof... proofs) {
    AuthenticationAssurance assurance = AuthenticationAssurance.first(SESSION, TenantId.DEFAULT,
        ALICE, proofs[0], NOW);
    for (int i = 1; i < proofs.length; i++) {
      assurance = assurance.withProof(proofs[i], NOW);
    }
    return assurance;
  }

  @Nested
  @DisplayName("validation")
  class Validation {

    @Test
    @DisplayName("maxAge must be positive")
    void maxAgePositive() {
      assertThrows(IllegalArgumentException.class, () -> new StepUpRequirement(Duration.ZERO,
          Set.of(ProofMethod.TOTP), false, "r"));
      assertThrows(IllegalArgumentException.class, () -> new StepUpRequirement(
          Duration.ofSeconds(-1), Set.of(ProofMethod.TOTP), false, "r"));
      assertEquals(Duration.ofNanos(1), new StepUpRequirement(Duration.ofNanos(1),
          Set.of(ProofMethod.TOTP), false, "r").maxAge());
      assertThrows(NullPointerException.class,
          () -> new StepUpRequirement(null, Set.of(ProofMethod.TOTP), false, "r"));
    }

    @Test
    @DisplayName("at least one accepted method, never the enrolment link")
    void acceptedMethods() {
      assertThrows(IllegalArgumentException.class,
          () -> new StepUpRequirement(FIVE_MINUTES, Set.of(), false, "r"));
      assertThrows(IllegalArgumentException.class, () -> new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.TOTP, ProofMethod.ENROLMENT_LINK), false, "r"));
      assertThrows(NullPointerException.class,
          () -> new StepUpRequirement(FIVE_MINUTES, null, false, "r"));
    }

    @Test
    @DisplayName("user verification needs the security key among the accepted methods")
    void userVerificationNeedsKey() {
      assertThrows(IllegalArgumentException.class, () -> new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.TOTP, ProofMethod.PASSWORD), true, "r"));
      assertTrue(new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.TOTP, ProofMethod.SECURITY_KEY), true, "r").userVerification());
    }

    @Test
    @DisplayName("the reason is non-blank, the minimum level non-null")
    void reasonAndLevel() {
      assertThrows(IllegalArgumentException.class,
          () -> new StepUpRequirement(FIVE_MINUTES, Set.of(ProofMethod.TOTP), false, " "));
      assertThrows(NullPointerException.class,
          () -> new StepUpRequirement(FIVE_MINUTES, Set.of(ProofMethod.TOTP), false, null));
      assertThrows(NullPointerException.class, () -> new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.TOTP), false, null, "r"));
    }

    @Test
    @DisplayName("accepted is an unmodifiable copy; equality ignores the set implementation")
    void acceptedCopied() {
      Set<ProofMethod> source = EnumSet.of(ProofMethod.TOTP);
      StepUpRequirement requirement =
          new StepUpRequirement(FIVE_MINUTES, source, false, "r");
      source.add(ProofMethod.PASSWORD);
      assertEquals(Set.of(ProofMethod.TOTP), requirement.accepted());
      assertThrows(UnsupportedOperationException.class,
          () -> requirement.accepted().add(ProofMethod.PASSWORD));
      assertEquals(requirement,
          new StepUpRequirement(FIVE_MINUTES, Set.of(ProofMethod.TOTP), false, "r"));
    }
  }

  @Nested
  @DisplayName("factories and method token")
  class Factories {

    @Test
    @DisplayName("securityKey: only the key, with user verification, token HARDWARE")
    void securityKey() {
      StepUpRequirement requirement = StepUpRequirement.securityKey(FIVE_MINUTES);
      assertEquals(Set.of(ProofMethod.SECURITY_KEY), requirement.accepted());
      assertTrue(requirement.userVerification());
      assertEquals(Optional.empty(), requirement.minimumLevel());
      assertEquals(StepUpRequirement.SECURITY_KEY_REASON, requirement.reason());
      assertEquals(FIVE_MINUTES, requirement.maxAge());
      assertEquals("HARDWARE", requirement.stepUpMethod());
      assertEquals(StepUpRequirement.METHOD_HARDWARE, requirement.stepUpMethod());
    }

    @Test
    @DisplayName("secondFactor: key or TOTP, no user verification, token MFA")
    void secondFactor() {
      StepUpRequirement requirement = StepUpRequirement.secondFactor(FIVE_MINUTES);
      assertEquals(Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP), requirement.accepted());
      assertFalse(requirement.userVerification());
      assertEquals(StepUpRequirement.SECOND_FACTOR_REASON, requirement.reason());
      assertEquals("MFA", requirement.stepUpMethod());
      assertEquals(StepUpRequirement.METHOD_MFA, requirement.stepUpMethod());
    }

    @Test
    @DisplayName("the token is HARDWARE exactly when the key is the only accepted method")
    void methodToken() {
      assertEquals("HARDWARE", new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.SECURITY_KEY), false, "r").stepUpMethod());
      assertEquals("MFA", new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.SECURITY_KEY, ProofMethod.PASSWORD), false, "r").stepUpMethod());
      assertEquals("MFA", new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.TOTP), false, "r").stepUpMethod());
      assertEquals("MFA", new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.FEDERATED), false, "r").stepUpMethod());
    }

    @Test
    @DisplayName("withMinimumLevel keeps everything else; the default maximum age is 5 minutes")
    void withMinimumLevel() {
      StepUpRequirement base = StepUpRequirement.securityKey(FIVE_MINUTES, "delete");
      StepUpRequirement leveled = base.withMinimumLevel(AssuranceLevel.HARDWARE_BOUND);
      assertEquals(Optional.of(AssuranceLevel.HARDWARE_BOUND), leveled.minimumLevel());
      assertEquals(base.maxAge(), leveled.maxAge());
      assertEquals(base.accepted(), leveled.accepted());
      assertEquals(base.userVerification(), leveled.userVerification());
      assertEquals("delete", leveled.reason());
      assertThrows(NullPointerException.class, () -> base.withMinimumLevel(null));
      assertEquals(Duration.ofMinutes(5), StepUpRequirement.DEFAULT_MAX_AGE);
      assertEquals(Duration.ofMinutes(1), StepUpRequirement.MAX_FUTURE_SKEW);
    }
  }

  @Nested
  @DisplayName("accepts: method and user verification")
  class Accepts {

    @Test
    @DisplayName("a method that is not accepted is refused")
    void otherMethod() {
      assertFalse(StepUpRequirement.securityKey(FIVE_MINUTES)
          .accepts(AuthenticationProof.password(NOW)));
      assertFalse(StepUpRequirement.secondFactor(FIVE_MINUTES)
          .accepts(AuthenticationProof.recoveryCode(NOW)));
    }

    @Test
    @DisplayName("with user verification, a key without UV is refused and one with UV accepted")
    void userVerification() {
      StepUpRequirement requirement = StepUpRequirement.securityKey(FIVE_MINUTES);
      assertFalse(requirement.accepts(AuthenticationProof.deviceBoundKey(NOW, false)));
      assertTrue(requirement.accepts(AuthenticationProof.deviceBoundKey(NOW, true)));
      assertTrue(requirement.accepts(AuthenticationProof.syncedPasskey(NOW, true)));
    }

    @Test
    @DisplayName("user verification does not concern the other accepted methods")
    void userVerificationOnlyForKeys() {
      StepUpRequirement requirement = new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP), true, "r");
      assertTrue(requirement.accepts(AuthenticationProof.totp(NOW)));
      assertFalse(requirement.accepts(AuthenticationProof.syncedPasskey(NOW, false)));
    }

    @Test
    @DisplayName("without user verification, a key without UV is accepted")
    void withoutUserVerification() {
      assertTrue(StepUpRequirement.secondFactor(FIVE_MINUTES)
          .accepts(AuthenticationProof.deviceBoundKey(NOW, false)));
    }
  }

  @Nested
  @DisplayName("isFresh: maximum age and clock skew")
  class Freshness {

    private final StepUpRequirement requirement = StepUpRequirement.secondFactor(FIVE_MINUTES);

    @Test
    @DisplayName("exactly maxAge old is fresh, one nanosecond older is not")
    void maxAgeBoundary() {
      assertTrue(requirement.isFresh(AuthenticationProof.totp(NOW.minus(FIVE_MINUTES)), NOW));
      assertFalse(requirement.isFresh(
          AuthenticationProof.totp(NOW.minus(FIVE_MINUTES).minusNanos(1)), NOW));
      assertTrue(requirement.isFresh(AuthenticationProof.totp(NOW), NOW));
    }

    @Test
    @DisplayName("a proof up to one minute in the future is fresh, later ones are not")
    void futureSkew() {
      Instant skew = NOW.plus(StepUpRequirement.MAX_FUTURE_SKEW);
      assertTrue(requirement.isFresh(AuthenticationProof.totp(skew), NOW));
      assertFalse(requirement.isFresh(AuthenticationProof.totp(skew.plusNanos(1)), NOW));
      assertFalse(requirement.isFresh(AuthenticationProof.totp(NOW.plus(Duration.ofDays(365))),
          NOW));
    }
  }

  @Nested
  @DisplayName("satisfiedBy: the session's proofs")
  class SatisfiedBy {

    private final AssuranceVocabulary vocabulary = AssuranceVocabulary.standard();

    @Test
    @DisplayName("a fresh accepted proof meets the requirement")
    void freshProof() {
      AuthenticationProof key = AuthenticationProof.deviceBoundKey(NOW.minusSeconds(30), true);
      AuthenticationAssurance assurance =
          assuranceOf(AuthenticationProof.password(NOW.minusSeconds(3600)), key);
      assertEquals(Optional.of(key), StepUpRequirement.securityKey(FIVE_MINUTES)
          .satisfiedBy(assurance, NOW, vocabulary));
    }

    @Test
    @DisplayName("a proof older than maxAge does not")
    void staleProof() {
      AuthenticationAssurance assurance = assuranceOf(
          AuthenticationProof.deviceBoundKey(NOW.minus(FIVE_MINUTES).minusSeconds(1), true));
      assertEquals(Optional.empty(), StepUpRequirement.securityKey(FIVE_MINUTES)
          .satisfiedBy(assurance, NOW, vocabulary));
    }

    @Test
    @DisplayName("a fresh proof of a method that is not accepted does not (HARDWARE vs. TOTP)")
    void freshButNotAccepted() {
      AuthenticationAssurance assurance = assuranceOf(AuthenticationProof.totp(NOW),
          AuthenticationProof.password(NOW));
      assertEquals(Optional.empty(), StepUpRequirement.securityKey(FIVE_MINUTES)
          .satisfiedBy(assurance, NOW, vocabulary));
      assertEquals(Optional.of(AuthenticationProof.totp(NOW)),
          StepUpRequirement.secondFactor(FIVE_MINUTES).satisfiedBy(assurance, NOW, vocabulary));
    }

    @Test
    @DisplayName("a fresh key without user verification does not meet securityKey(..)")
    void keyWithoutUv() {
      AuthenticationAssurance assurance = assuranceOf(AuthenticationProof.deviceBoundKey(NOW,
          false));
      assertEquals(Optional.empty(), StepUpRequirement.securityKey(FIVE_MINUTES)
          .satisfiedBy(assurance, NOW, vocabulary));
    }

    @Test
    @DisplayName("the newest of several fresh accepted proofs is the one reported")
    void newest() {
      AuthenticationProof totp = AuthenticationProof.totp(NOW.minusSeconds(10));
      AuthenticationProof key = AuthenticationProof.syncedPasskey(NOW.minusSeconds(60), false);
      assertEquals(Optional.of(totp), StepUpRequirement.secondFactor(FIVE_MINUTES)
          .satisfiedBy(assuranceOf(key, totp), NOW, vocabulary));
      AuthenticationProof newerKey = AuthenticationProof.syncedPasskey(NOW.minusSeconds(1), false);
      assertEquals(Optional.of(newerKey), StepUpRequirement.secondFactor(FIVE_MINUTES)
          .satisfiedBy(assuranceOf(newerKey, totp), NOW, vocabulary));
    }

    @Test
    @DisplayName("minimum level: fresh password and TOTP together reach MULTI_FACTOR")
    void minimumLevelMet() {
      StepUpRequirement requirement = StepUpRequirement.secondFactor(FIVE_MINUTES)
          .withMinimumLevel(AssuranceLevel.MULTI_FACTOR);
      AuthenticationAssurance assurance = assuranceOf(
          AuthenticationProof.password(NOW.minusSeconds(20)),
          AuthenticationProof.totp(NOW.minusSeconds(10)));
      assertEquals(Optional.of(AuthenticationProof.totp(NOW.minusSeconds(10))),
          requirement.satisfiedBy(assurance, NOW, vocabulary));
    }

    @Test
    @DisplayName("minimum level: a stale password does not lift a fresh TOTP code")
    void minimumLevelOnlyFreshProofs() {
      StepUpRequirement requirement = StepUpRequirement.secondFactor(FIVE_MINUTES)
          .withMinimumLevel(AssuranceLevel.MULTI_FACTOR);
      AuthenticationAssurance assurance = assuranceOf(
          AuthenticationProof.password(NOW.minus(Duration.ofHours(1))),
          AuthenticationProof.totp(NOW.minusSeconds(10)));
      assertEquals(Optional.empty(), requirement.satisfiedBy(assurance, NOW, vocabulary));
    }

    @Test
    @DisplayName("minimum level HARDWARE_BOUND: a device-bound key meets it, a synced passkey not")
    void minimumLevelHardware() {
      StepUpRequirement requirement = StepUpRequirement.securityKey(FIVE_MINUTES)
          .withMinimumLevel(AssuranceLevel.HARDWARE_BOUND);
      assertTrue(requirement.satisfiedBy(assuranceOf(AuthenticationProof.deviceBoundKey(NOW,
          true)), NOW, vocabulary).isPresent());
      assertEquals(Optional.empty(), requirement.satisfiedBy(
          assuranceOf(AuthenticationProof.syncedPasskey(NOW, true)), NOW, vocabulary));
    }

    @Test
    @DisplayName("minimum level of a federated proof: the level its issuer was rated with")
    void minimumLevelFederated() {
      StepUpRequirement requirement = new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.FEDERATED), false, "r")
          .withMinimumLevel(AssuranceLevel.MULTI_FACTOR);
      AuthenticationProof strong = AuthenticationProof.federated(NOW, new UpstreamAuthentication(
          "https://idp.example", Optional.empty(), Set.of("pwd", "otp"),
          AssuranceLevel.MULTI_FACTOR));
      AuthenticationProof weak = AuthenticationProof.federated(NOW, new UpstreamAuthentication(
          "https://idp.example", Optional.empty(), Set.of("pwd"), AssuranceLevel.SINGLE_FACTOR));
      assertTrue(requirement.satisfiedBy(assuranceOf(strong), NOW, vocabulary).isPresent());
      assertEquals(Optional.empty(),
          requirement.satisfiedBy(assuranceOf(weak), NOW, vocabulary));
    }

    @Test
    @DisplayName("minimum level under UV: a key proof without UV does not lift a TOTP code")
    void minimumLevelIgnoresKeyWithoutUv() {
      StepUpRequirement requirement = new StepUpRequirement(FIVE_MINUTES,
          Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP), true, "x")
          .withMinimumLevel(AssuranceLevel.PHISHING_RESISTANT);
      AuthenticationProof totp = AuthenticationProof.totp(NOW.minusSeconds(5));
      assertEquals(Optional.empty(), requirement.satisfiedBy(
          assuranceOf(AuthenticationProof.syncedPasskey(NOW, false), totp), NOW, vocabulary),
          "only the key without UV would reach PHISHING_RESISTANT");
      AuthenticationProof verified = AuthenticationProof.syncedPasskey(NOW, true);
      assertEquals(Optional.of(verified),
          requirement.satisfiedBy(assuranceOf(verified, totp), NOW, vocabulary));
      assertTrue(new StepUpRequirement(FIVE_MINUTES,
              Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP), false, "x")
              .withMinimumLevel(AssuranceLevel.PHISHING_RESISTANT)
              .satisfiedBy(assuranceOf(AuthenticationProof.syncedPasskey(NOW, false), totp),
                  NOW, vocabulary).isPresent(),
          "without userVerification the key counts as it is");
    }

    @Test
    @DisplayName("a vocabulary that breaks its contract does not meet a minimum level (fail closed)")
    void brokenVocabulary() {
      AssuranceVocabulary broken = new AssuranceVocabulary() {
        @Override
        public Set<String> amrOf(List<AuthenticationProof> proofs) {
          return Set.of("otp");
        }

        @Override
        public AssuranceLevel levelOf(List<AuthenticationProof> proofs) {
          return null;
        }

        @Override
        public Optional<String> acrOf(AssuranceLevel level) {
          return Optional.empty();
        }

        @Override
        public Optional<AssuranceLevel> levelOfAcr(String issuer, String acr) {
          return Optional.empty();
        }
      };
      StepUpRequirement requirement = StepUpRequirement.secondFactor(FIVE_MINUTES)
          .withMinimumLevel(AssuranceLevel.SINGLE_FACTOR);
      AuthenticationAssurance assurance = assuranceOf(AuthenticationProof.totp(NOW));
      assertEquals(Optional.empty(), requirement.satisfiedBy(assurance, NOW, broken));
      assertTrue(StepUpRequirement.secondFactor(FIVE_MINUTES)
          .satisfiedBy(assurance, NOW, broken).isPresent(),
          "without a minimum level the vocabulary is not consulted");
    }

    @Test
    @DisplayName("the minimum level is rated on the fresh proofs only")
    void ratedOnFreshProofs() {
      List<List<AuthenticationProof>> seen = new ArrayList<>();
      AssuranceVocabulary recording = new AssuranceVocabulary() {
        @Override
        public Set<String> amrOf(List<AuthenticationProof> proofs) {
          return AssuranceVocabulary.standard().amrOf(proofs);
        }

        @Override
        public AssuranceLevel levelOf(List<AuthenticationProof> proofs) {
          seen.add(List.copyOf(proofs));
          return AssuranceVocabulary.standard().levelOf(proofs);
        }

        @Override
        public Optional<String> acrOf(AssuranceLevel level) {
          return Optional.empty();
        }

        @Override
        public Optional<AssuranceLevel> levelOfAcr(String issuer, String acr) {
          return Optional.empty();
        }
      };
      AuthenticationProof fresh = AuthenticationProof.totp(NOW);
      StepUpRequirement.secondFactor(FIVE_MINUTES).withMinimumLevel(AssuranceLevel.SINGLE_FACTOR)
          .satisfiedBy(assuranceOf(AuthenticationProof.password(NOW.minus(Duration.ofHours(2))),
              fresh), NOW, recording);
      assertEquals(List.of(List.of(fresh)), seen);
    }

    @Test
    @DisplayName("null arguments are refused")
    void nulls() {
      StepUpRequirement requirement = StepUpRequirement.secondFactor(FIVE_MINUTES);
      AuthenticationAssurance assurance = assuranceOf(AuthenticationProof.totp(NOW));
      assertThrows(NullPointerException.class,
          () -> requirement.satisfiedBy(null, NOW, vocabulary));
      assertThrows(NullPointerException.class,
          () -> requirement.satisfiedBy(assurance, null, vocabulary));
      assertThrows(NullPointerException.class,
          () -> requirement.satisfiedBy(assurance, NOW, null));
      assertThrows(NullPointerException.class, () -> requirement.accepts(null));
      assertThrows(NullPointerException.class,
          () -> requirement.isFresh(AuthenticationProof.totp(NOW), null));
      assertThrows(NullPointerException.class, () -> requirement.isFresh(null, NOW));
    }
  }
}
