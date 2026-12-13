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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.HARDWARE_BOUND;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.MULTI_FACTOR;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.PHISHING_RESISTANT;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.SINGLE_FACTOR;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** B1: AssuranceLevel, AuthenticationProof, UpstreamAuthentication and AmrValues. */
@DisplayName("B1 - assurance value types")
class AssuranceValueTypesTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final String IDP = "https://idp.example";

  private static UpstreamAuthentication upstream() {
    return new UpstreamAuthentication(IDP, Optional.of("phr"), Set.of("hwk"), PHISHING_RESISTANT);
  }

  @Test
  @DisplayName("AssuranceLevel is ordered weakest first")
  void levelOrder() {
    assertEquals(List.of(SINGLE_FACTOR, MULTI_FACTOR, PHISHING_RESISTANT, HARDWARE_BOUND),
        Arrays.asList(AssuranceLevel.values()));
  }

  @Test
  @DisplayName("satisfies: the same or a stronger level meets a minimum")
  void satisfies() {
    AssuranceLevel[] levels = AssuranceLevel.values();
    for (int have = 0; have < levels.length; have++) {
      for (int need = 0; need < levels.length; need++) {
        assertEquals(have >= need, levels[have].satisfies(levels[need]),
            levels[have] + " satisfies " + levels[need]);
      }
    }
    assertThrows(NullPointerException.class, () -> SINGLE_FACTOR.satisfies(null));
  }

  @Test
  @DisplayName("strongest picks the higher level, in either order")
  void strongest() {
    for (AssuranceLevel a : AssuranceLevel.values()) {
      for (AssuranceLevel b : AssuranceLevel.values()) {
        AssuranceLevel expected = a.ordinal() >= b.ordinal() ? a : b;
        assertEquals(expected, AssuranceLevel.strongest(a, b), a + "/" + b);
      }
    }
    assertThrows(NullPointerException.class, () -> AssuranceLevel.strongest(null, SINGLE_FACTOR));
    assertThrows(NullPointerException.class, () -> AssuranceLevel.strongest(SINGLE_FACTOR, null));
  }

  @Test
  @DisplayName("the proof factories set the method and nothing else")
  void proofFactories() {
    assertProof(AuthenticationProof.password(T0), ProofMethod.PASSWORD, false, false);
    assertProof(AuthenticationProof.totp(T0), ProofMethod.TOTP, false, false);
    assertProof(AuthenticationProof.recoveryCode(T0), ProofMethod.RECOVERY_CODE, false, false);
    assertProof(AuthenticationProof.enrolmentLink(T0), ProofMethod.ENROLMENT_LINK, false, false);
    assertProof(AuthenticationProof.deviceBoundKey(T0, true), ProofMethod.SECURITY_KEY, true,
        true);
    assertProof(AuthenticationProof.deviceBoundKey(T0, false), ProofMethod.SECURITY_KEY, false,
        true);
    assertProof(AuthenticationProof.syncedPasskey(T0, true), ProofMethod.SECURITY_KEY, true,
        false);
    assertProof(AuthenticationProof.syncedPasskey(T0, false), ProofMethod.SECURITY_KEY, false,
        false);
    AuthenticationProof federated = AuthenticationProof.federated(T0, upstream());
    assertEquals(ProofMethod.FEDERATED, federated.method());
    assertEquals(T0, federated.at());
    assertEquals(Optional.of(upstream()), federated.upstream());
    assertFalse(federated.userVerified());
    assertFalse(federated.deviceBound());
  }

  private static void assertProof(AuthenticationProof proof, ProofMethod method, boolean uv,
                                  boolean deviceBound) {
    assertEquals(method, proof.method());
    assertEquals(T0, proof.at());
    assertEquals(uv, proof.userVerified(), "userVerified of " + method);
    assertEquals(deviceBound, proof.deviceBound(), "deviceBound of " + method);
    assertEquals(Optional.empty(), proof.upstream());
  }

  @Test
  @DisplayName("a proof refuses facts that do not belong to its method")
  void proofCombinations() {
    for (ProofMethod method : ProofMethod.values()) {
      boolean key = method == ProofMethod.SECURITY_KEY;
      boolean federated = method == ProofMethod.FEDERATED;
      Optional<UpstreamAuthentication> upstream =
          federated ? Optional.of(upstream()) : Optional.empty();
      if (!key) {
        assertThrows(IllegalArgumentException.class,
            () -> new AuthenticationProof(method, T0, true, false, upstream), "UV " + method);
        assertThrows(IllegalArgumentException.class,
            () -> new AuthenticationProof(method, T0, false, true, upstream), "BE=0 " + method);
      }
      Optional<UpstreamAuthentication> wrong =
          federated ? Optional.empty() : Optional.of(upstream());
      assertThrows(IllegalArgumentException.class,
          () -> new AuthenticationProof(method, T0, false, false, wrong), "upstream " + method);
      assertEquals(method, new AuthenticationProof(method, T0, false, false, upstream).method());
    }
    assertThrows(NullPointerException.class, () -> AuthenticationProof.password(null));
    assertThrows(NullPointerException.class, () -> new AuthenticationProof(null, T0, false,
        false, Optional.empty()));
    assertThrows(NullPointerException.class, () -> new AuthenticationProof(ProofMethod.PASSWORD,
        T0, false, false, null));
    assertThrows(NullPointerException.class, () -> AuthenticationProof.federated(T0, null));
  }

  @Test
  @DisplayName("UpstreamAuthentication keeps the provider's amr order, unmodifiable")
  void upstreamOrder() {
    UpstreamAuthentication up = new UpstreamAuthentication(IDP, Optional.empty(),
        new LinkedHashSet<>(List.of("pwd", "mfa", "hwk")), MULTI_FACTOR);
    assertEquals(List.of("pwd", "mfa", "hwk"), List.copyOf(up.amr()));
    assertThrows(UnsupportedOperationException.class, () -> up.amr().add("x"));
    assertEquals(IDP, up.issuer());
    assertEquals(MULTI_FACTOR, up.level());
  }

  @Test
  @DisplayName("UpstreamAuthentication refuses blank or missing values")
  void upstreamValidation() {
    assertThrows(IllegalArgumentException.class, () -> new UpstreamAuthentication(" ",
        Optional.empty(), Set.of(), SINGLE_FACTOR));
    assertThrows(IllegalArgumentException.class, () -> new UpstreamAuthentication(IDP,
        Optional.of(" "), Set.of(), SINGLE_FACTOR));
    assertThrows(IllegalArgumentException.class, () -> new UpstreamAuthentication(IDP,
        Optional.empty(), Set.of("pwd", ""), SINGLE_FACTOR));
    Set<String> withNull = new HashSet<>();
    withNull.add(null);
    assertThrows(NullPointerException.class, () -> new UpstreamAuthentication(IDP,
        Optional.empty(), withNull, SINGLE_FACTOR));
    assertThrows(NullPointerException.class, () -> new UpstreamAuthentication(null,
        Optional.empty(), Set.of(), SINGLE_FACTOR));
    assertThrows(NullPointerException.class, () -> new UpstreamAuthentication(IDP, null,
        Set.of(), SINGLE_FACTOR));
    assertThrows(NullPointerException.class, () -> new UpstreamAuthentication(IDP,
        Optional.empty(), null, SINGLE_FACTOR));
    assertThrows(NullPointerException.class, () -> new UpstreamAuthentication(IDP,
        Optional.empty(), Set.of(), null));
  }

  @Test
  @DisplayName("AmrValues: the RFC 8176 registry, factor groups disjoint and registered")
  void amrValues() {
    assertEquals(20, AmrValues.REGISTERED.size());
    assertEquals(Set.of("pwd", "pin", "kba"), AmrValues.KNOWLEDGE);
    assertEquals(Set.of("hwk", "swk", "otp", "sms", "tel", "sc"), AmrValues.POSSESSION);
    assertEquals(Set.of("face", "fpt", "iris", "retina", "vbm"), AmrValues.INHERENCE);
    Set<String> grouped = new HashSet<>();
    for (Set<String> group : List.of(AmrValues.KNOWLEDGE, AmrValues.POSSESSION,
        AmrValues.INHERENCE)) {
      assertTrue(AmrValues.REGISTERED.containsAll(group));
      for (String value : group) {
        assertTrue(grouped.add(value), value + " in one group only");
      }
    }
    for (String noFactor : List.of("geo", "mca", "mfa", "rba", "user", "wia")) {
      assertTrue(AmrValues.REGISTERED.contains(noFactor));
      assertFalse(grouped.contains(noFactor), noFactor + " is no factor");
    }
  }
}
