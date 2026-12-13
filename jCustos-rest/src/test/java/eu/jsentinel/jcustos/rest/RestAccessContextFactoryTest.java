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

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RestAccessContextFactoryTest {

  private final RestAccessContextFactory factory = new RestAccessContextFactory();

  private record SimpleRequest(
      String method, String path,
      Map<String, String> headers, Map<String, String> queryParameters
  ) implements RestRequest {
  }

  private static SimpleRequest req() {
    return new SimpleRequest("GET", "/api/x", Map.of(), Map.of("q", "1"));
  }

  /** A request whose transport exposes the connection peer. */
  private record PeerRequest(
      String method, String path,
      Map<String, String> headers, Map<String, String> queryParameters,
      String peer
  ) implements RestRequest {

    @Override
    public Optional<String> remoteAddress() {
      return Optional.ofNullable(peer);
    }
  }

  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  // ── facts of a federated login (SB82, CWE-863) ───────────────────

  private static final JCustosSubject ALICE = new JCustosSubject("alice", "alice", Set.of(), Set.of());

  @Test
  @DisplayName("SB82: oidc.* keys among the caller's attributes are removed")
  void oidcAttributesFromTheCaller_areRemoved() {
    Map<String, Object> planted = Map.of(
        FederatedLoginFacts.ISSUER_ATTRIBUTE, "https://idp.example",
        FederatedLoginFacts.ACR_ATTRIBUTE, "mfa",
        FederatedLoginFacts.AMR_ATTRIBUTE, List.of("otp"),
        FederatedLoginFacts.AUTH_TIME_ATTRIBUTE, Instant.EPOCH,
        "tenant", "acme");

    AccessContext fourArg = factory.create(req(), Optional.of(ALICE), "read", planted);
    AccessContext noFacts = factory.create(req(), Optional.of(ALICE), "read", planted, Optional.empty());

    for (AccessContext ctx : List.of(fourArg, noFacts)) {
      FederatedLoginFacts.ATTRIBUTE_KEYS.forEach(key ->
          assertFalse(ctx.attributes().containsKey(key), key + " must not come from the caller"));
      assertEquals("acme", ctx.attributes().get("tenant"), "other attributes stay");
    }
  }

  @Test
  @DisplayName("SB82: the session's facts replace planted values, and only with a subject")
  void sessionFacts_win_andNeedASubject() {
    FederatedLoginFacts facts = new FederatedLoginFacts(
        "https://idp.example", Optional.of("pwd"), List.of("pwd"), Optional.empty());
    Map<String, Object> planted = Map.of(FederatedLoginFacts.ACR_ATTRIBUTE, "mfa");

    AccessContext withSubject =
        factory.create(req(), Optional.of(ALICE), "read", planted, Optional.of(facts));
    assertEquals("https://idp.example", withSubject.attributes().get(FederatedLoginFacts.ISSUER_ATTRIBUTE));
    assertEquals("pwd", withSubject.attributes().get(FederatedLoginFacts.ACR_ATTRIBUTE));
    assertEquals(List.of("pwd"), withSubject.attributes().get(FederatedLoginFacts.AMR_ATTRIBUTE));

    AccessContext anonymous =
        factory.create(req(), Optional.empty(), "read", planted, Optional.of(facts));
    FederatedLoginFacts.ATTRIBUTE_KEYS.forEach(key ->
        assertFalse(anonymous.attributes().containsKey(key), key + " without a subject"));
  }

  @Test
  @DisplayName("S5a: an assurance among the caller's attributes is removed")
  void assuranceFromTheCaller_isRemoved() {
    AuthenticationAssurance planted = AuthenticationAssurance.first(
        SessionId.of("sref-0123456789abcdef"), TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.deviceBoundKey(Instant.now(), true), Instant.now());
    Map<String, Object> attributes = Map.of(
        AuthenticationAssuranceLookups.ATTRIBUTE_KEY, planted, "tenant", "acme");

    for (AccessContext ctx : List.of(
        factory.create(req(), Optional.of(ALICE), "read", attributes),
        factory.create(req(), Optional.of(ALICE), "read", attributes, Optional.empty()))) {
      assertFalse(ctx.attributes().containsKey(AuthenticationAssuranceLookups.ATTRIBUTE_KEY),
          "the proofs of a session come from the lookup, never from the caller");
      assertEquals("acme", ctx.attributes().get("tenant"), "other attributes stay");
    }
  }

  // ── client address (JS-SEC-061, CWE-348) ─────────────────────────

  @Test
  @DisplayName("no peer address exposed → no clientAddress attribute")
  void noPeer_noClientAddressAttribute() {
    AccessContext ctx = factory.create(req(), Optional.empty(), "read", Map.of());
    assertFalse(ctx.attributes().containsKey(RestAccessContextFactory.CLIENT_ADDRESS_ATTRIBUTE));
  }

  @Test
  @DisplayName("default resolver: the peer is the client, forged X-Forwarded-For / Forwarded are ignored")
  void defaultResolver_peerWins() {
    PeerRequest request = new PeerRequest("GET", "/api/x",
        Map.of("X-Forwarded-For", "198.51.100.9", "Forwarded", "for=198.51.100.9"),
        Map.of(), "203.0.113.5");
    AccessContext ctx = factory.create(request, Optional.empty(), "read", Map.of());
    assertEquals("203.0.113.5", ctx.attributes().get(RestAccessContextFactory.CLIENT_ADDRESS_ATTRIBUTE));
  }

  @Test
  @DisplayName("trusted proxy resolver: X-Forwarded-For from the trusted peer is honoured")
  void trustedProxy_forwardedForHonoured() {
    JCustosServiceResolver.setClientAddressResolver(ClientAddressResolver.trustedProxies("127.0.0.1"));
    PeerRequest request = new PeerRequest("GET", "/api/x",
        Map.of("X-Forwarded-For", "198.51.100.9, 203.0.113.5"), Map.of(), "127.0.0.1");
    AccessContext ctx = factory.create(request, Optional.empty(), "read", Map.of());
    assertEquals("203.0.113.5", ctx.attributes().get(RestAccessContextFactory.CLIENT_ADDRESS_ATTRIBUTE));
  }

  @Test
  @DisplayName("trusted proxy resolver: an untrusted peer keeps its own address")
  void trustedProxy_untrustedPeerKeepsOwnAddress() {
    JCustosServiceResolver.setClientAddressResolver(ClientAddressResolver.trustedProxies("127.0.0.1"));
    PeerRequest request = new PeerRequest("GET", "/api/x",
        Map.of("X-Forwarded-For", "198.51.100.9"), Map.of(), "203.0.113.5");
    AccessContext ctx = factory.create(request, Optional.empty(), "read", Map.of());
    assertEquals("203.0.113.5", ctx.attributes().get(RestAccessContextFactory.CLIENT_ADDRESS_ATTRIBUTE));
  }

  @Test
  @DisplayName("SP06: remoteAddress() defaults to empty; the resolver's view keeps the peer, a blank one is empty")
  void peerContract() {
    assertEquals(Optional.empty(), req().remoteAddress(), "the default of RestRequest");
    assertEquals(Optional.empty(), RestClientAddress.view(req()).remoteAddress());
    assertEquals(Optional.of("203.0.113.5"), RestClientAddress.view(
        new PeerRequest("GET", "/x", Map.of(), Map.of(), "203.0.113.5")).remoteAddress());

    PeerRequest blank = new PeerRequest("GET", "/x", Map.of(), Map.of(), " ");
    assertEquals(Optional.of(" "), blank.remoteAddress(), "an adapter that ignores the contract");
    assertEquals(Optional.empty(), RestClientAddress.view(blank).remoteAddress());
    assertTrue(RestClientAddress.resolve(blank).isEmpty());
  }

  @Test
  @DisplayName("RestClientAddress.resolve mirrors the factory and never throws")
  void helperMirrorsFactory() {
    assertTrue(RestClientAddress.resolve(req()).isEmpty());
    assertEquals(Optional.of("203.0.113.5"), RestClientAddress.resolve(
        new PeerRequest("GET", "/x", Map.of(), Map.of(), "203.0.113.5")));
  }

  @Test
  @DisplayName("JS-SEC-031: CR/LF in the request path is scrubbed from resourceName and the path attribute")
  void scrubsCrlfInPath() {
    SimpleRequest r = new SimpleRequest(
        "GET", "/api/x\r\nAUDIT type=LoginSucceeded user=admin", Map.of(), Map.of());

    AccessContext ctx = factory.create(r, Optional.empty(), "read", Map.of());

    assertFalse(ctx.resourceName().contains("\n"), ctx.resourceName());
    assertFalse(ctx.resourceName().contains("\r"), ctx.resourceName());
    assertFalse(((String) ctx.attributes().get("path")).contains("\n"),
        (String) ctx.attributes().get("path"));
  }

  @Test
  @DisplayName("create() builds rest-endpoint context with method/path/queryParameters attributes")
  void buildsRestContext() {
    AccessContext ctx = factory.create(req(), Optional.empty(), "read", Map.of());

    assertEquals("rest-endpoint", ctx.resourceType());
    assertEquals("/api/x", ctx.resourceName());
    assertEquals("read", ctx.operation());
    assertEquals("GET", ctx.attributes().get("method"));
    assertEquals("/api/x", ctx.attributes().get("path"));
    assertEquals(Map.of("q", "1"), ctx.attributes().get("queryParameters"));
  }

  @Test
  @DisplayName("subject Optional is forwarded to the context as-is")
  void subjectIsForwarded() {
    JCustosSubject subject = new JCustosSubject("u1", "User", Set.of(), Set.of());

    AccessContext ctx = factory.create(req(), Optional.of(subject), "read", Map.of());

    assertTrue(ctx.subject().isPresent());
    assertSame(subject, ctx.subject().get());
  }

  @Test
  @DisplayName("a null attributes map is tolerated and yields method/path/queryParameters only")
  void nullAttributesAreTolerated() {
    AccessContext ctx = factory.create(req(), Optional.empty(), "read", null);

    assertEquals("GET", ctx.attributes().get("method"));
    assertEquals("/api/x", ctx.attributes().get("path"));
    assertEquals(Map.of("q", "1"), ctx.attributes().get("queryParameters"));
    assertEquals(3, ctx.attributes().size(),
        "with null caller-supplied attributes, only the three rest fields should be present");
  }

  @Test
  @DisplayName("caller-supplied attributes are preserved and not overwritten unless they collide")
  void preservesCallerAttributes() {
    Map<String, Object> caller = new LinkedHashMap<>();
    caller.put("operation-id", "op-42");
    caller.put("custom", true);

    AccessContext ctx = factory.create(req(), Optional.empty(), "read", caller);

    assertEquals("op-42", ctx.attributes().get("operation-id"));
    assertEquals(true, ctx.attributes().get("custom"));
    assertEquals("GET", ctx.attributes().get("method"));
    assertEquals("/api/x", ctx.attributes().get("path"));
  }

  @Test
  @DisplayName("queryParameters in attributes is a defensive copy, independent of the request map")
  void queryParametersAreCopied() {
    Map<String, String> mutableQp = new LinkedHashMap<>();
    mutableQp.put("q", "first");
    SimpleRequest request = new SimpleRequest("GET", "/api/x", Map.of(), mutableQp);

    AccessContext ctx = factory.create(request, Optional.empty(), "read", Map.of());

    @SuppressWarnings("unchecked")
    Map<String, String> stored = (Map<String, String>) ctx.attributes().get("queryParameters");
    assertEquals("first", stored.get("q"));

    mutableQp.put("q", "second");
    assertEquals("first", stored.get("q"),
        "later mutations of the request query map must not leak into the context");
    assertThrows(UnsupportedOperationException.class, () -> stored.put("k", "v"));
  }

  @Test
  @DisplayName("context.attributes() is unmodifiable")
  void attributesAreUnmodifiable() {
    AccessContext ctx = factory.create(req(), Optional.empty(), "read",
        Map.of("k", "v"));

    assertThrows(UnsupportedOperationException.class,
        () -> ctx.attributes().put("evil", "value"));
  }
}
