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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookup;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10a (decision S5a-D2): the REST assurance lookup counts an assurance only for the
 * configured tenant and the request's subject, and the authorization filter hands it the
 * request being decided. Real stores, a real filter and a real fresh-proof policy; the failing
 * store is a JDK proxy.
 */
@DisplayName("S10a - RestAuthenticationAssurance: tenant-checking assurance lookup")
class RestAuthenticationAssuranceTest {

  private static final String TOKEN = "access-token-of-alice";
  private static final TenantId OTHER_TENANT = TenantId.of("other");

  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore();
  private final BearerSessions sessions = new BearerSessions();
  private RestAuthenticationAssurance lookup;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    lookup = new RestAuthenticationAssurance(store, sessions, TenantId.DEFAULT);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the session key is the SessionRef of the resolved id, and idempotent")
  void sessionKey_isTheReference() {
    SessionId key = RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN));
    assertEquals(SessionRef.of(TOKEN), key.value());
    assertEquals(key, RestAuthenticationAssurance.sessionKey(key));
  }

  @Test
  @DisplayName("rekey moves the assurance from the old to the new session key, and never merges")
  void rekey_followsTheRotation() {
    record(TenantId.DEFAULT, "alice");
    SessionId rotated = SessionId.of("access-token-after-refresh");

    Result<AuthenticationAssurance, AssuranceStoreRefusal> moved =
        RestAuthenticationAssurance.rekey(store, SessionId.of(TOKEN), rotated);

    assertTrue(moved.isSuccess(), String.valueOf(moved));
    assertTrue(store.find(RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN))).isEmpty());
    assertEquals(SubjectId.of("alice"),
        store.find(RestAuthenticationAssurance.sessionKey(rotated)).orElseThrow().subject());
    assertInstanceOf(AssuranceStoreRefusal.NotFound.class, RestAuthenticationAssurance
        .rekey(store, SessionId.of(TOKEN), SessionId.of("third")).fold(a -> null, e -> e),
        "nothing left under the old key");

    record(TenantId.DEFAULT, "alice");
    assertInstanceOf(AssuranceStoreRefusal.TargetOccupied.class, RestAuthenticationAssurance
        .rekey(store, SessionId.of(TOKEN), rotated).fold(a -> null, e -> e),
        "an occupied target is never merged into");
    assertThrows(NullPointerException.class,
        () -> RestAuthenticationAssurance.rekey(store, null, rotated));
  }

  @Test
  @DisplayName("an assurance of the configured tenant and the request's subject is found")
  void ownAssurance_isFound() {
    record(TenantId.DEFAULT, "alice");
    Optional<AuthenticationAssurance> found = lookup.find(request(TOKEN), subject("alice"));
    assertTrue(found.isPresent());
    assertEquals(SubjectId.of("alice"), found.get().subject());
  }

  @Test
  @DisplayName("S5a-D2: an assurance of another tenant does not count")
  void foreignTenant_doesNotCount() {
    record(OTHER_TENANT, "alice");
    assertTrue(lookup.find(request(TOKEN), subject("alice")).isEmpty());
  }

  @Test
  @DisplayName("CWE-384: an assurance of another subject does not count")
  void foreignSubject_doesNotCount() {
    record(TenantId.DEFAULT, "mallory");
    assertTrue(lookup.find(request(TOKEN), subject("alice")).isEmpty());
  }

  @Test
  @DisplayName("no session id, a failing resolver or a failing store read as no assurance")
  void failures_readAsNoAssurance() {
    record(TenantId.DEFAULT, "alice");
    assertTrue(lookup.find(request(null), subject("alice")).isEmpty(), "no bearer, no session");

    RestSubjectResolver failing = new RestSubjectResolver() {
      @Override
      public Optional<JCustosSubject> resolveSubject(RestRequest request) {
        return Optional.empty();
      }

      @Override
      public Optional<SessionId> resolveSessionId(RestRequest request) {
        throw new IllegalStateException("session table down");
      }
    };
    assertTrue(new RestAuthenticationAssurance(store, failing, TenantId.DEFAULT)
        .find(request(TOKEN), subject("alice")).isEmpty());

    AuthenticationAssuranceStore broken = (AuthenticationAssuranceStore) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[]{AuthenticationAssuranceStore.class},
        (proxy, method, args) -> {
          throw new IllegalStateException("store down");
        });
    assertTrue(new RestAuthenticationAssurance(broken, sessions, TenantId.DEFAULT)
        .find(request(TOKEN), subject("alice")).isEmpty());
  }

  @Test
  @DisplayName("the AccessContext lookup sees only the request in scope, and the scope is restored")
  void accessContextLookup_needsTheRequestScope() {
    record(TenantId.DEFAULT, "alice");
    AccessContext context = new AccessContext(Optional.of(subject("alice")), "rest-endpoint",
        "/api/payments", "POST", Map.of());
    assertTrue(lookup.find(context).isEmpty(), "outside a request scope");
    assertTrue(RestAuthenticationAssurance.currentRequest().isEmpty());

    RestRequest outer = request(TOKEN);
    RestRequest inner = request("another-token");
    boolean seen = RestAuthenticationAssurance.withRequest(outer, () -> {
      boolean innerEmpty = RestAuthenticationAssurance.withRequest(inner,
          () -> lookup.find(context).isEmpty());
      assertSame(outer, RestAuthenticationAssurance.currentRequest().orElseThrow());
      return innerEmpty && lookup.find(context).isPresent();
    });
    assertTrue(seen, "the inner request has no assurance, the outer one has");
    assertTrue(RestAuthenticationAssurance.currentRequest().isEmpty());
    assertThrows(IllegalStateException.class, () -> RestAuthenticationAssurance.withRequest(outer,
        () -> {
          throw new IllegalStateException("evaluation failed");
        }));
    assertTrue(RestAuthenticationAssurance.currentRequest().isEmpty(), "restored after a throw");

    AccessContext anonymous = new AccessContext(Optional.empty(), "rest-endpoint",
        "/api/payments", "POST", Map.of());
    assertTrue(RestAuthenticationAssurance.withRequest(outer, () -> lookup.find(anonymous))
        .isEmpty());
  }

  @Test
  @DisplayName("install registers the lookup, uninstall removes only this one")
  void installAndUninstall() {
    lookup.install();
    assertSame(lookup, AuthenticationAssuranceLookups.current().orElseThrow());
    new RestAuthenticationAssurance(store, sessions, TenantId.DEFAULT).uninstall();
    assertSame(lookup, AuthenticationAssuranceLookups.current().orElseThrow());
    lookup.uninstall();
    assertTrue(AuthenticationAssuranceLookups.current().isEmpty());
  }

  @Test
  @DisplayName("RF03: install keeps another adapter's lookup and replaces only an earlier REST one")
  void install_keepsOtherAdaptersLookups() {
    AuthenticationAssuranceLookup otherAdapter = context -> Optional.empty();
    AuthenticationAssuranceLookups.add(otherAdapter);
    RestAuthenticationAssurance earlier =
        new RestAuthenticationAssurance(store, sessions, OTHER_TENANT);
    earlier.install();
    assertEquals(List.of(otherAdapter, earlier), AuthenticationAssuranceLookups.registered());

    lookup.install();
    assertEquals(List.of(otherAdapter, lookup), AuthenticationAssuranceLookups.registered(),
        "one REST lookup per JVM, the other adapter's lookup stays");
    lookup.install();
    assertEquals(List.of(otherAdapter, lookup), AuthenticationAssuranceLookups.registered());

    record(TenantId.DEFAULT, "alice");
    assertTrue(RestAuthenticationAssurance.forgetSessionOf(request(TOKEN)),
        "the REST lookup is found among several registered lookups");
    assertTrue(store.find(RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN))).isEmpty());

    lookup.uninstall();
    assertEquals(List.of(otherAdapter), AuthenticationAssuranceLookups.registered(),
        "uninstall removes only the REST lookup");
    assertFalse(RestAuthenticationAssurance.forgetSessionOf(request(TOKEN)));
  }

  @Test
  @DisplayName("through the filter: a fresh-proof policy asks for the step-up, and passes with a key proof")
  void freshProofPolicy_throughTheFilter() throws Exception {
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(JCustosPolicies.requireFreshProof("payments.approve",
        StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE)));
    JCustosServiceResolver.setPolicyRegistry(registry);
    lookup.install();
    RestAuthorizationFilter filter = new RestAuthorizationFilter(sessions);
    Method secured = Handlers.class.getDeclaredMethod("approve");

    RestPolicyIntegrationTest.RecordingResponse first = new RestPolicyIntegrationTest.RecordingResponse();
    AtomicBoolean handled = new AtomicBoolean();
    filter.authorizeAndHandle(request(TOKEN), first, (req, res) -> handled.set(true), secured);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), first.status);
    assertEquals("StepUp method=\"HARDWARE\"", first.headers.get(RestHeaders.WWW_AUTHENTICATE));
    assertFalse(handled.get());

    store.recordProof(RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN)), OTHER_TENANT,
        SubjectId.of("alice"), AuthenticationProof.deviceBoundKey(Instant.now(), true),
        Instant.now());
    RestPolicyIntegrationTest.RecordingResponse foreign = new RestPolicyIntegrationTest.RecordingResponse();
    filter.authorizeAndHandle(request(TOKEN), foreign, (req, res) -> handled.set(true), secured);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), foreign.status, "a proof of another tenant");
    assertFalse(handled.get());

    store.remove(RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN)));
    store.recordProof(RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN)),
        TenantId.DEFAULT, SubjectId.of("alice"),
        AuthenticationProof.deviceBoundKey(Instant.now(), true), Instant.now());
    RestPolicyIntegrationTest.RecordingResponse second = new RestPolicyIntegrationTest.RecordingResponse();
    filter.authorizeAndHandle(request(TOKEN), second, (req, res) -> {
      handled.set(true);
      res.status(HttpStatus.NO_CONTENT.code());
    }, secured);
    assertTrue(handled.get(), "the fresh key proof meets the requirement");
    assertEquals(HttpStatus.NO_CONTENT.code(), second.status);
    assertTrue(RestAuthenticationAssurance.currentRequest().isEmpty(),
        "the scope ends with the decision");
  }

  private void record(TenantId tenant, String subject) {
    store.recordProof(RestAuthenticationAssurance.sessionKey(SessionId.of(TOKEN)), tenant,
        SubjectId.of(subject), AuthenticationProof.password(Instant.now()), Instant.now());
  }

  private static JCustosSubject subject(String id) {
    return new JCustosSubject(id, id, Set.of(), Set.of());
  }

  private static RestRequest request(String bearer) {
    return new RestAuthorizationFilterTest.SimpleRestRequest("POST", "/api/payments",
        bearer == null ? Map.of() : Map.of("Authorization", "Bearer " + bearer), Map.of());
  }

  /** Bearer token = session; the token of alice is {@link #TOKEN}. */
  private static final class BearerSessions implements RestSubjectResolver {

    private final BearerTokenExtractor bearer = new BearerTokenExtractor();

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return bearer.extract(request).filter(TOKEN::equals).map(token -> subject("alice"));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return bearer.extract(request).map(SessionId::of);
    }
  }

  static final class Handlers {
    @RequiresPolicy("payments.approve")
    void approve() {
    }
  }
}
