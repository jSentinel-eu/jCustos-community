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
package eu.jsentinel.jcustos.rest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * B3 (TOTP/bridge concept B.1, item 2): {@link RestAuthenticationAssurance#recordFederatedLogin}
 * records the {@code FEDERATED} proof of a REST session under its {@link SessionRef} key. The real
 * {@link InMemoryAuthenticationAssuranceStore}; no mocks.
 */
@DisplayName("B3 — RestAuthenticationAssurance.recordFederatedLogin")
class RestFederatedLoginAssuranceTest {

  private static final String ISSUER = "https://idp.example";
  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");
  private static final Instant AUTH_TIME = NOW.minusSeconds(20);
  private static final SessionId SESSION = SessionId.of("bearer-session-1");
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final UpstreamAssuranceMapper MAPPER = UpstreamAssuranceTable.forIssuer(ISSUER)
      .acr("loa2", AssuranceLevel.MULTI_FACTOR).build().getOrThrow();

  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore();
  private final RestAuthenticationAssurance assurance =
      new RestAuthenticationAssurance(store, new RestSubjectResolver() {
        @Override
        public Optional<eu.jsentinel.jcustos.authorization.api.JCustosSubject> resolveSubject(
            RestRequest request) {
          return Optional.empty();
        }
      }, TenantId.DEFAULT);

  @BeforeEach
  void registerMapper() {
    JCustosServiceResolver.resetAll();
    UpstreamAssuranceMappers.use(MAPPER);
  }

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private static FederatedLoginFacts facts(String issuer, String acr,
                                           Optional<Instant> authTime) {
    return new FederatedLoginFacts(issuer, Optional.ofNullable(acr), List.of("pwd"), authTime);
  }

  @Test
  @DisplayName("the proof lands under the session's SessionRef key with auth_time and the mapped level")
  void recordsUnderTheSessionKey() {
    Result<AuthenticationAssurance, AssuranceStoreRefusal> recorded = assurance.recordFederatedLogin(
        SESSION, ALICE, facts(ISSUER, "loa2", Optional.of(AUTH_TIME)), NOW);

    assertTrue(recorded.isSuccess());
    AuthenticationAssurance stored =
        store.find(RestAuthenticationAssurance.sessionKey(SESSION)).orElseThrow();
    assertEquals(SessionId.of(SessionRef.of(SESSION.value())), stored.sessionId(),
        "the key is the reference, never the bearer token itself");
    AuthenticationProof proof = stored.proof(ProofMethod.FEDERATED).orElseThrow();
    assertEquals(AUTH_TIME, proof.at());
    assertEquals(AssuranceLevel.MULTI_FACTOR, proof.upstream().orElseThrow().level());
    assertEquals(TenantId.DEFAULT, stored.tenant());
    assertEquals(ALICE, stored.subject());
  }

  @Test
  @DisplayName("BR-2: an unknown acr is SINGLE_FACTOR; without auth_time the proof is never fresh")
  void unknownAcrAndNoAuthTime() {
    AuthenticationAssurance recorded = assurance.recordFederatedLogin(
            SESSION, ALICE, facts(ISSUER, "gold", Optional.empty()), NOW)
        .getOrThrow();
    AuthenticationProof proof = recorded.proof(ProofMethod.FEDERATED).orElseThrow();
    assertEquals(UpstreamAssuranceMappers.UNKNOWN_AUTH_TIME, proof.at());
    assertEquals(NOW, recorded.updatedAt(), "now dates the record, not the login");
    assertEquals(AssuranceLevel.SINGLE_FACTOR, proof.upstream().orElseThrow().level());
    assertFalse(StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE)
        .isFresh(proof, NOW));
  }

  @Test
  @DisplayName("the proof follows the process-wide mapper, the one @OidcAuthenticated rates with")
  void followsTheProcessWideMapper() {
    UpstreamAssuranceMappers.use(UpstreamAssuranceMapper.none());
    AuthenticationProof proof = assurance.recordFederatedLogin(
            SESSION, ALICE, facts(ISSUER, "loa2", Optional.of(AUTH_TIME)), NOW)
        .getOrThrow().proof(ProofMethod.FEDERATED).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR, proof.upstream().orElseThrow().level());
  }

  @Test
  @DisplayName("a federated proof of another issuer, or for another subject, is refused by the store")
  void otherIssuerOrSubjectIsRefused() {
    assurance.recordFederatedLogin(SESSION, ALICE, facts(ISSUER, "loa2", Optional.of(AUTH_TIME)),
        NOW).getOrThrow();

    Result<AuthenticationAssurance, AssuranceStoreRefusal> otherIssuer =
        assurance.recordFederatedLogin(SESSION, ALICE,
            facts("https://other.example", "loa2", Optional.of(NOW)), NOW);
    assertInstanceOf(AssuranceStoreRefusal.SubjectMismatch.class,
        otherIssuer.fold(ok -> null, refusal -> refusal));

    Result<AuthenticationAssurance, AssuranceStoreRefusal> otherSubject =
        assurance.recordFederatedLogin(SESSION, SubjectId.of("mallory"),
            facts(ISSUER, "loa2", Optional.of(NOW)), NOW);
    assertTrue(otherSubject.isFailure());
  }

  @Test
  @DisplayName("null arguments are programming errors")
  void nullArguments() {
    FederatedLoginFacts facts = facts(ISSUER, null, Optional.empty());
    assertThrows(NullPointerException.class,
        () -> assurance.recordFederatedLogin(null, ALICE, facts, NOW));
    assertThrows(NullPointerException.class,
        () -> assurance.recordFederatedLogin(SESSION, null, facts, NOW));
    assertThrows(NullPointerException.class,
        () -> assurance.recordFederatedLogin(SESSION, ALICE, null, NOW));
    assertThrows(NullPointerException.class,
        () -> assurance.recordFederatedLogin(SESSION, ALICE, facts, null));
  }
}
