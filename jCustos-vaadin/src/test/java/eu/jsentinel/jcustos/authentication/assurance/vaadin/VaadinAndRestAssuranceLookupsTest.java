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
package eu.jsentinel.jcustos.authentication.assurance.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exit review RF03: an application that serves a Vaadin UI and a REST API registers the
 * assurance lookup of both adapters in one JVM. Each request must find the assurance of its own
 * session through {@code PolicyContext.authenticationAssurance()}, and a
 * {@code requireFreshProof} policy must allow both after their step-up - whichever adapter was
 * wired last. Until RF03 the adapter registered last replaced the other's lookup, and the other
 * adapter's fresh-proof routes answered {@code StepUpRequired} for ever.
 *
 * <p>The Vaadin request runs on the test thread with a real browserless {@link VaadinSession};
 * the REST request runs on a thread of its own, as on a servlet container, with no Vaadin
 * session, inside {@link RestAuthenticationAssurance#withRequest}. Real in-memory stores, the
 * real adapters and the real fresh-proof policy; no mocks.
 *
 * <p>The test runs in a surefire execution of its own ({@code vaadin-and-rest-in-one-jvm} in the
 * module POM): only there is {@code jCustos-rest} on the classpath, because its second
 * {@code TokenCredentialStore} service would make the resolver refuse the store in the other
 * tests of this module. Run it alone with
 * {@code ./mvnw -pl jCustos-vaadin test-compile surefire:test@vaadin-and-rest-in-one-jvm};
 * {@code -Dtest=...} would also select it in the default execution, which lacks the REST jar.
 * The mutation run of this module leaves it out for the same reason (pitest-maven configuration
 * in the module POM).
 */
@DisplayName("RF03 - Vaadin and REST assurance lookups side by side")
class VaadinAndRestAssuranceLookupsTest extends BrowserlessTest {

  private static final String REST_TOKEN = "access-token-of-bob";

  private final InMemorySubjectStore subjects = new InMemorySubjectStore();
  private final InMemoryAuthenticationAssuranceStore vaadinStore =
      new InMemoryAuthenticationAssuranceStore();
  private final InMemoryAuthenticationAssuranceStore restStore =
      new InMemoryAuthenticationAssuranceStore();
  private final RestAuthenticationAssurance rest =
      new RestAuthenticationAssurance(restStore, new BearerSessions(), TenantId.DEFAULT);
  private final ExecutorService restThread = Executors.newSingleThreadExecutor();

  private final Instant now = Instant.now();
  private final Policy policy = JCustosPolicies.requireFreshProof("payments.approve",
      StepUpRequirement.securityKey(Duration.ofMinutes(5)), Clock.fixed(now, ZoneOffset.UTC),
      AssuranceVocabulary.standard());

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    SubjectStores.setSubjectStore(subjects);
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    subjects.setCurrentSubject("alice", String.class);
  }

  @AfterEach
  void cleanUp() {
    restThread.shutdownNow();
    rest.uninstall();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("Vaadin wired first, REST second: both requests find their own assurance")
  void vaadinFirst_thenRest() throws Exception {
    VaadinAuthenticationAssurance.useStore(vaadinStore);
    rest.install();

    assertEachAdapterFindsItsOwnAssurance();
  }

  @Test
  @DisplayName("REST wired first, Vaadin second: both requests find their own assurance")
  void restFirst_thenVaadin() throws Exception {
    rest.install();
    VaadinAuthenticationAssurance.useStore(vaadinStore);

    assertEachAdapterFindsItsOwnAssurance();
  }

  @Test
  @DisplayName("resetting one adapter leaves the other adapter's lookup in place")
  void resettingOneAdapter_keepsTheOther() throws Exception {
    VaadinAuthenticationAssurance.useStore(vaadinStore);
    rest.install();
    stepUpBothSessions();

    VaadinAuthenticationAssurance.reset();
    assertInstanceOf(PolicyDecision.Allowed.class, onRestThread(() -> evaluateRest()),
        "the REST lookup survives the reset of the Vaadin adapter");

    VaadinAuthenticationAssurance.useStore(vaadinStore);
    rest.uninstall();
    assertInstanceOf(PolicyDecision.Allowed.class, evaluateVaadin(),
        "the Vaadin lookup survives the uninstall of the REST adapter");
    assertInstanceOf(PolicyDecision.StepUpRequired.class, onRestThread(() -> evaluateRest()),
        "without its lookup the REST request holds no proof (fail closed)");
  }

  private void assertEachAdapterFindsItsOwnAssurance() throws Exception {
    assertEquals(2, AuthenticationAssuranceLookups.registered().size());

    // before the step-up only the sign-in proofs exist: both routes ask for the key
    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(now));
    restStore.recordProof(restKey(), TenantId.DEFAULT, SubjectId.of("bob"),
        AuthenticationProof.password(now), now);
    assertInstanceOf(PolicyDecision.StepUpRequired.class, evaluateVaadin());
    assertInstanceOf(PolicyDecision.StepUpRequired.class, onRestThread(() -> evaluateRest()));

    stepUpBothSessions();

    Optional<AuthenticationAssurance> vaadinSeen = vaadinContext().authenticationAssurance();
    assertEquals(SubjectId.of("alice"), vaadinSeen.orElseThrow().subject(),
        "the Vaadin request finds the assurance of its Vaadin session");
    Optional<AuthenticationAssurance> restSeen = onRestThread(
        () -> RestAuthenticationAssurance.withRequest(restRequest(),
            () -> restContext().authenticationAssurance()));
    assertEquals(SubjectId.of("bob"), restSeen.orElseThrow().subject(),
        "the REST request finds the assurance of its bearer session");

    assertInstanceOf(PolicyDecision.Allowed.class, evaluateVaadin(),
        "the Vaadin route passes after its step-up");
    assertInstanceOf(PolicyDecision.Allowed.class, onRestThread(() -> evaluateRest()),
        "the REST route passes after its step-up");
  }

  private void stepUpBothSessions() {
    assertTrue(VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.deviceBoundKey(now, true)).isSuccess());
    assertTrue(restStore.recordProof(restKey(), TenantId.DEFAULT, SubjectId.of("bob"),
        AuthenticationProof.deviceBoundKey(now, true), now).isSuccess());
  }

  private PolicyDecision evaluateVaadin() {
    return policy.evaluate(vaadinContext());
  }

  private PolicyDecision evaluateRest() {
    return RestAuthenticationAssurance.withRequest(restRequest(),
        () -> policy.evaluate(restContext()));
  }

  private static PolicyContext vaadinContext() {
    return new PolicyContext(new AccessContext(Optional.of(subject("alice")), "vaadin-view",
        "Payments", "navigate", Map.of()), "payments.approve");
  }

  private static PolicyContext restContext() {
    return new PolicyContext(new AccessContext(Optional.of(subject("bob")), "rest-endpoint",
        "/api/payments", "POST", Map.of()), "payments.approve");
  }

  /** Runs {@code work} on a thread without a Vaadin session, as a REST request runs. */
  private <T> T onRestThread(Supplier<T> work) throws Exception {
    return restThread.submit(() -> {
      assertNull(VaadinSession.getCurrent(), "a REST thread carries no Vaadin session");
      return work.get();
    }).get();
  }

  private static SessionId restKey() {
    return RestAuthenticationAssurance.sessionKey(SessionId.of(REST_TOKEN));
  }

  private static JCustosSubject subject(String id) {
    return new JCustosSubject(id, id, Set.of(), Set.of());
  }

  private static RestRequest restRequest() {
    return new BearerRequest(Map.of("Authorization", "Bearer " + REST_TOKEN));
  }

  private record BearerRequest(Map<String, String> headers) implements RestRequest {
    @Override
    public String method() {
      return "POST";
    }

    @Override
    public String path() {
      return "/api/payments";
    }

    @Override
    public Map<String, String> queryParameters() {
      return Map.of();
    }
  }

  /** Bearer token = session; the token of bob is {@link #REST_TOKEN}. */
  private static final class BearerSessions implements RestSubjectResolver {

    private final BearerTokenExtractor bearer = new BearerTokenExtractor();

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return bearer.extract(request).filter(REST_TOKEN::equals).map(token -> subject("bob"));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return bearer.extract(request).map(SessionId::of);
    }
  }
}
