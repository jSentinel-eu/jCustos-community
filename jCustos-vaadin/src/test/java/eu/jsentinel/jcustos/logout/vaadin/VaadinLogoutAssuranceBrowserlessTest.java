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
package eu.jsentinel.jcustos.logout.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF02 (exit review of 00.86.00, CWE-613): a logout ends the assurance of the session. A
 * {@link VaadinLogoutService} that keeps the Vaadin and the HTTP session open
 * ({@code closeVaadinSessionOnLogout=false}, {@code invalidateHttpSessionOnLogout=false}) used to
 * leave the proofs in place; the next password login of the same subject on that session moved
 * them to the rotated id, and a password alone passed a fresh security-key check.
 *
 * <p>Browserless with a real route, the real {@link LoginView} flow (rotation and password
 * proof), the real default logout gateway, the real in-memory assurance store and the real
 * {@link JCustosPolicies#requireFreshProof} policy on a {@code @RequiresPolicy} route, which the
 * real {@code AuthorizationListener} guards: a missing step-up reroutes to the step-up route. A
 * store that fails on {@code remove} is a JDK dynamic proxy over the real in-memory store. No
 * mocks.</p>
 */
@DisplayName("RF02 - a Vaadin logout ends the session's assurance")
class VaadinLogoutAssuranceBrowserlessTest extends BrowserlessTest {

  static final String PASSWORD = "correct horse battery";
  static final String DELETE_POLICY = "rf02.delete";
  static final String DELETE_ROUTE = "test/rf02-delete";
  static final String STEP_UP_ROUTE = "test/rf02-verify";

  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore();
  /** While set, {@code remove} of {@link #failingStore} throws: a store that fails at logout. */
  private final AtomicBoolean failRemove = new AtomicBoolean();
  /** The real store, with {@code remove} failing while {@link #failRemove} is set. */
  private final AuthenticationAssuranceStore failingStore = (AuthenticationAssuranceStore)
      Proxy.newProxyInstance(AuthenticationAssuranceStore.class.getClassLoader(),
          new Class<?>[] {AuthenticationAssuranceStore.class}, (proxy, method, args) -> {
            if ("remove".equals(method.getName()) && failRemove.get()) {
              throw new IllegalStateException("the store is unavailable");
            }
            try {
              return method.invoke(store, args);
            } catch (InvocationTargetException failure) {
              throw failure.getCause();
            }
          });

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(store);
    InMemoryPolicyRegistry policies = new InMemoryPolicyRegistry();
    policies.register(JCustosPolicies.requireFreshProof(DELETE_POLICY,
        StepUpRequirement.securityKey(Duration.ofMinutes(5))));
    JCustosServiceResolver.setPolicyRegistry(policies);
    JCustosServiceResolver.setStepUpRouteName(STEP_UP_ROUTE);
    DeleteView.INSTANCES.set(0);
  }

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain.get(0);
  }

  /** Navigates to the route guarded by the fresh security-key policy. */
  private static HasElement navigateToDelete() {
    UI.getCurrent().navigate(DELETE_ROUTE);
    return activeView();
  }

  private static Set<ProofMethod> currentProofMethods() {
    return VaadinAuthenticationAssurance.current().orElseThrow().proofs().stream()
        .map(AuthenticationProof::method).collect(java.util.stream.Collectors.toSet());
  }

  private static void logoutKeepingBothSessions() {
    new VaadinLogoutService<>(SubjectStores.subjectStore(), String.class,
        new DefaultVaadinLogoutGateway(), "test/rf02-login", false, false)
        .logout(SubjectId.of("alice"), LogoutScope.CurrentSession);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    AuthenticationAssuranceLookups.reset();
    JCustosServiceResolver.resetAll();
  }

  private void login(String username) {
    navigate(PasswordLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  private static Policy freshSecurityKey(Instant now) {
    return JCustosPolicies.requireFreshProof("delete",
        StepUpRequirement.securityKey(Duration.ofMinutes(5)),
        Clock.fixed(now, java.time.ZoneOffset.UTC), AssuranceVocabulary.standard());
  }

  private static PolicyContext deleteBy(String subject) {
    return new PolicyContext(new AccessContext(Optional.of(new JCustosSubject(
        subject, subject, Set.of(), Set.of())), "vaadin-view", "Delete", "navigate", Map.of()),
        "delete");
  }

  @Test
  @DisplayName("security-key proof, logout keeping both sessions, password login: only PASSWORD, the step-up is asked for")
  void logoutKeepingTheSessionEndsTheProofs() {
    login("alice");
    Instant now = Instant.now();
    VaadinAuthenticationAssurance.recordProof(AuthenticationProof.deviceBoundKey(now, true))
        .getOrThrow();
    Policy policy = freshSecurityKey(now);
    assertInstanceOf(PolicyDecision.Allowed.class, policy.evaluate(deleteBy("alice")),
        "the step-up of the first login counts while it lasts");
    assertInstanceOf(DeleteView.class, navigateToDelete(),
        "the guarded route opens while the security-key proof is fresh");
    assertEquals(1, DeleteView.INSTANCES.get());

    new VaadinLogoutService<>(SubjectStores.subjectStore(), String.class,
        new DefaultVaadinLogoutGateway(), "test/rf02-login", false, false)
        .logout(SubjectId.of("alice"), LogoutScope.CurrentSession);

    assertEquals(0, store.size(), "the logout removed the assurance of the session");
    assertEquals(Optional.empty(), SubjectStores.subjectStore().currentSubject(String.class));

    // somebody who knows only the password logs in on the same, still open session
    login("alice");

    AuthenticationAssurance current = VaadinAuthenticationAssurance.current().orElseThrow();
    assertEquals(Set.of(ProofMethod.PASSWORD), current.proofs().stream()
        .map(AuthenticationProof::method).collect(java.util.stream.Collectors.toSet()));
    assertEquals(Optional.of(current), store.find(SessionId.of(SessionRef.of(liveId()))));
    PolicyDecision.StepUpRequired stepUp = assertInstanceOf(PolicyDecision.StepUpRequired.class,
        policy.evaluate(deleteBy("alice")));
    assertEquals("HARDWARE", stepUp.methodToken());
    // the acceptance criterion literally: the requireFreshProof(securityKey) route asks for the
    // step-up - the navigation is rerouted to the step-up route, the view is not built
    assertInstanceOf(StepUpView.class, navigateToDelete());
    assertEquals(1, DeleteView.INSTANCES.get(), "the guarded view was not built again");
  }

  @Test
  @DisplayName("the store fails at logout: the next password login still does not inherit the security-key proof")
  void storeFailingAtLogoutStillEndsTheProofs() {
    VaadinAuthenticationAssurance.useStore(failingStore);
    login("alice");
    VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.deviceBoundKey(Instant.now(), true)).getOrThrow();
    assertInstanceOf(DeleteView.class, navigateToDelete());

    failRemove.set(true);
    logoutKeepingBothSessions();
    assertEquals(1, store.size(), "the failing store kept the assurance at logout");
    failRemove.set(false);

    // the logout mark: the rotation of the next login discards what is still stored
    login("alice");

    assertEquals(Set.of(ProofMethod.PASSWORD), currentProofMethods());
    assertEquals(1, store.size(), "only the assurance of the new login");
    assertInstanceOf(StepUpView.class, navigateToDelete());
  }

  @Test
  @DisplayName("the store fails at logout and at the next login: the proof is not moved (fail closed)")
  void storeFailingAtLogoutAndLoginDoesNotMoveTheProofs() {
    VaadinAuthenticationAssurance.useStore(failingStore);
    login("alice");
    String before = liveId();
    VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.deviceBoundKey(Instant.now(), true)).getOrThrow();

    failRemove.set(true);
    logoutKeepingBothSessions();
    login("alice");

    assertEquals(Set.of(ProofMethod.PASSWORD), currentProofMethods());
    assertTrue(store.find(SessionId.of(SessionRef.of(before))).isPresent(),
        "the old assurance is left under the retired id, where no session reaches it");
    assertInstanceOf(StepUpView.class, navigateToDelete());
  }

  @Test
  @DisplayName("without a logout, a new login of the same subject still carries the proofs (unchanged)")
  void loginWithoutLogoutStillMovesTheProofs() {
    login("alice");
    VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.deviceBoundKey(Instant.now(), true)).getOrThrow();

    login("alice");

    assertTrue(currentProofMethods().contains(ProofMethod.SECURITY_KEY),
        "the logout mark applies only across a logout");
    assertInstanceOf(DeleteView.class, navigateToDelete());
  }

  @Test
  @DisplayName("a logout without an assurance store logs out as before")
  void logoutWithoutStore() {
    VaadinAuthenticationAssurance.reset();
    login("alice");

    new VaadinLogoutService<>(SubjectStores.subjectStore(), String.class,
        new DefaultVaadinLogoutGateway(), "test/rf02-login", false, false)
        .logout(SubjectId.of("alice"), LogoutScope.CurrentSession);

    assertEquals(Optional.empty(), SubjectStores.subjectStore().currentSubject(String.class));
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty());
  }

  /** The route guarded by the fresh security-key policy. */
  @Route(DELETE_ROUTE)
  @RequiresPolicy(DELETE_POLICY)
  public static class DeleteView extends Div {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public DeleteView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** The step-up route a missing proof is rerouted to. */
  @Route(STEP_UP_ROUTE)
  public static class StepUpView extends Div {
  }

  /** A password login: the credential check binds the subject. */
  @Route("test/rf02-login")
  public static class PasswordLoginView extends LoginView {

    @Override
    public boolean checkCredentials() {
      boolean ok = PASSWORD.equals(password());
      if (ok) {
        SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      }
      return ok;
    }

    @Override
    public void navigateToApp() {
      // the test stays on the view
    }

    @Override
    public void reactOnFailedLogin() {
      // not counted here
    }
  }
}
