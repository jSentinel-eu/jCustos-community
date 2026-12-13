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

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The assurance record of a session (00.86.00, S2b; Architecture 3.5, 4.3). */
@DisplayName("S2b — AuthenticationAssurance")
class AuthenticationAssuranceTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final SessionId SESSION = SessionId.of("session-secret-abc");
  private static final SubjectId ALICE = SubjectId.of("alice");

  private static AuthenticationProof federated(String issuer, Instant at) {
    return AuthenticationProof.federated(at, new UpstreamAuthentication(issuer, Optional.empty(),
        Set.of("pwd"), AssuranceLevel.SINGLE_FACTOR));
  }

  @Test
  @DisplayName("invariants: a proof, one per method, one federated issuer, version >= 0")
  void invariants() {
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationAssurance(SESSION,
        TenantId.DEFAULT, ALICE, List.of(), Set.of(), T0, 0));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationAssurance(SESSION,
        TenantId.DEFAULT, ALICE, List.of(AuthenticationProof.password(T0),
        AuthenticationProof.password(T0.plusSeconds(1))), Set.of(), T0, 0));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationAssurance(SESSION,
        TenantId.DEFAULT, ALICE, List.of(AuthenticationProof.password(T0)), Set.of(), T0, -1));
    AuthenticationAssurance assurance = AuthenticationAssurance.first(SESSION, TenantId.DEFAULT,
        ALICE, federated("https://a.example", T0), T0);
    assertThrows(IllegalArgumentException.class,
        () -> assurance.withProof(federated("https://b.example", T0.plusSeconds(1)), T0));
    assertFalse(assurance.sameIssuerAs(federated("https://b.example", T0)));
    assertTrue(assurance.sameIssuerAs(AuthenticationProof.password(T0)));
  }

  @Test
  @DisplayName("withProof adds a method, replaces an older proof and ignores an older one")
  void withProof() {
    AuthenticationAssurance first = AuthenticationAssurance.first(SESSION, TenantId.DEFAULT,
        ALICE, AuthenticationProof.password(T0), T0);
    assertEquals(0, first.version());
    AuthenticationAssurance withKey = first.withProof(
        AuthenticationProof.deviceBoundKey(T0.plusSeconds(10), true), T0.plusSeconds(10));
    assertEquals(1, withKey.version());
    assertEquals(T0.plusSeconds(10), withKey.updatedAt());
    assertEquals(2, withKey.proofs().size());
    AuthenticationAssurance renewed = withKey.withProof(
        AuthenticationProof.password(T0.plusSeconds(20)), T0.plusSeconds(20));
    assertEquals(List.of(AuthenticationProof.password(T0.plusSeconds(20)),
        AuthenticationProof.deviceBoundKey(T0.plusSeconds(10), true)), renewed.proofs(),
        "the replaced proof keeps its place");
    assertSame(renewed, renewed.withProof(AuthenticationProof.password(T0), T0.plusSeconds(30)));
    assertSame(renewed, renewed.withProof(AuthenticationProof.password(T0.plusSeconds(20)),
        T0.plusSeconds(30)), "a proof of the same time is not newer");
    assertEquals(Optional.of(AuthenticationProof.deviceBoundKey(T0.plusSeconds(10), true)),
        renewed.proof(ProofMethod.SECURITY_KEY));
    assertEquals(Optional.empty(), renewed.proof(ProofMethod.TOTP));
  }

  @Test
  @DisplayName("withheld roles, rekey and ownership")
  void withheldRolesAndRekey() {
    AuthenticationAssurance first = AuthenticationAssurance.first(SESSION, TenantId.DEFAULT,
        ALICE, AuthenticationProof.password(T0), T0);
    AuthenticationAssurance withheld = first.withWithheldRoles(Set.of(new RoleName("admin")),
        T0.plusSeconds(1));
    assertEquals(Set.of(new RoleName("admin")), withheld.withheldRoles());
    assertEquals(1, withheld.version());
    AuthenticationAssurance moved = withheld.withSessionId(SessionId.of("rotated"));
    assertEquals(SessionId.of("rotated"), moved.sessionId());
    assertEquals(withheld.proofs(), moved.proofs());
    assertEquals(withheld.withheldRoles(), moved.withheldRoles());
    assertEquals(2, moved.version());
    assertTrue(first.belongsTo(TenantId.DEFAULT, ALICE));
    assertFalse(first.belongsTo(TenantId.DEFAULT, SubjectId.of("bob")));
    assertFalse(first.belongsTo(new TenantId("other"), ALICE));
  }

  @Test
  @DisplayName("the context of password and hardware key is hardware-bound")
  void context() {
    AuthenticationAssurance assurance = AuthenticationAssurance.first(SESSION, TenantId.DEFAULT,
        ALICE, AuthenticationProof.password(T0), T0)
        .withProof(AuthenticationProof.deviceBoundKey(T0.plusSeconds(5), true), T0);
    AuthenticationContext context = assurance.context(DefaultAssuranceVocabulary.standard())
        .getOrThrow();
    assertEquals(AssuranceLevel.HARDWARE_BOUND, context.level());
    assertEquals(T0, context.authTime());
  }

  @Test
  @DisplayName("toString shows the session reference, never the session id")
  void toStringHidesTheSessionId() {
    String text = AuthenticationAssurance.first(SESSION, TenantId.DEFAULT, ALICE,
        AuthenticationProof.password(T0), T0).withWithheldRoles(Set.of(new RoleName("admin")), T0)
        .toString();
    assertFalse(text.contains("session-secret-abc"), text);
    assertTrue(text.contains(SessionRef.of("session-secret-abc")), text);
    assertTrue(text.contains("admin"), text);
  }
}
