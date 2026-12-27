/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.starter.stepup.navigation;

import com.svenruppert.functional.result.Result;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.ViewPackages;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.router.RouterLayout;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.shared.Registration;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.ActionDenied;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.starter.routes.SecureRoute;
import eu.jsentinel.jcustos.starter.stepup.StepUpChallenger;
import eu.jsentinel.jcustos.starter.stepup.StepUpGuard;
import eu.jsentinel.jcustos.starter.ui.SecuredUi;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5b acceptance (00.86.00; Architecture-WebAuthn 5.4, 7.1): with a {@link StepUpGuard} a
 * {@code @SecureRoute} whose fresh-proof policy lacks the proof opens the step-up dialog instead
 * of refusing the navigation, and the navigation is repeated after the proof. Browserless,
 * through Vaadin's router, the real {@code AuthorizationListener}, the real
 * {@code SecureRouteEvaluator} and {@code requireFreshProof} policy, the session assurance of
 * {@link VaadinAuthenticationAssurance} and the {@link StoreBackedStepUpService}. The dialog is
 * {@link ConfirmDialogChallenger}, a real Vaadin dialog that records a verified TOTP proof
 * through the step-up service - the security-key dialog of jCustos-webauthn-vaadin is tested
 * there. No mocks.
 */
@DisplayName("S5b - StepUpGuard: dialog instead of refusal, navigation repeated")
@ViewPackages
class StepUpGuardBrowserlessTest extends BrowserlessTest {

  static final String FRESH = "s5b-nav.fresh";
  static final String LEGACY = "s5b-nav.legacy-mfa";
  static final String STEP_UP_ROUTE = "s5b-nav/verify";
  static final String TOTP_ONLY = "s5b-nav.totp-only";
  static final String KEY_ONLY = "s5b-nav.key-only";
  static final StepUpRequirement TOTP_REQUIREMENT = new StepUpRequirement(
      StepUpRequirement.DEFAULT_MAX_AGE, EnumSet.of(ProofMethod.TOTP), false, "TOTP required");
  static final StepUpRequirement KEY_REQUIREMENT = new StepUpRequirement(
      StepUpRequirement.DEFAULT_MAX_AGE, EnumSet.of(ProofMethod.SECURITY_KEY), false,
      "Security key required");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySubjectStore subjects = new InMemorySubjectStore();
  private final FakeAuthorizationService<String> authorization = new FakeAuthorizationService<>();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private StoreBackedStepUpService stepUps;
  private ConfirmDialogChallenger challenger;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    SubjectStores.setSubjectStore(subjects);
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    JCustosServiceResolver.setAuthorizationService(authorization);
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    JCustosServiceResolver.setStepUpRouteName(STEP_UP_ROUTE);
    VaadinAuthenticationAssurance.useStore(assurances);
    stepUps = new StoreBackedStepUpService(assurances);
    InMemoryPolicyRegistry policies = new InMemoryPolicyRegistry();
    policies.register(JCustosPolicies.requireFreshProof(FRESH,
        StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE)));
    policies.register(JCustosPolicies.requireMfa(LEGACY));
    policies.register(JCustosPolicies.requireFreshProof(TOTP_ONLY, TOTP_REQUIREMENT));
    policies.register(JCustosPolicies.requireFreshProof(KEY_ONLY, KEY_REQUIREMENT));
    JCustosServiceResolver.setPolicyRegistry(policies);
    authorization.putRoles("alice", Set.of(new RoleName("USER")));
    challenger = new ConfirmDialogChallenger(stepUps);
    SensitiveView.INSTANCES.set(0);
    AdminSensitiveView.INSTANCES.set(0);
    TwoProofsView.INSTANCES.set(0);
    InGuardedLayoutView.INSTANCES.set(0);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** alice signs in with her password: the session holds a password proof, no second factor. */
  private void signInWithPassword() {
    subjects.setCurrentSubject("alice", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()))
        .isSuccess());
  }

  private void openHome() {
    UI.getCurrent().navigate(HomeView.ROUTE);
    assertInstanceOf(HomeView.class, activeView());
  }

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active");
    return chain.getFirst();
  }

  /** Confirms in the open dialog; the round trip attaches it, as the browser would. */
  private void confirm() {
    roundTrip();
    test(challenger.confirm).click();
  }

  private void cancel() {
    roundTrip();
    test(challenger.cancel).click();
  }

  private StepUpGuard installGuard() {
    return StepUpGuard.install(UI.getCurrent(), challenger);
  }

  // ---------------------------------------------------------------------------------------

  @Test
  @DisplayName("without a guard the step-up still reroutes to the step-up route (unchanged)")
  void withoutGuard_reroutesAsBefore() {
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertInstanceOf(VerifyView.class, activeView());
    assertEquals(0, SensitiveView.INSTANCES.get());
    assertEquals("SensitiveView", audit.single(StepUpChallenged.class).route());
    assertNull(challenger.open, "no dialog without a guard");
  }

  @Test
  @DisplayName("with a guard: the dialog opens instead of the refusal, and the visitor stays")
  void withGuard_dialogInsteadOfRefusal() {
    installGuard();
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertInstanceOf(HomeView.class, activeView(), "the visitor stays on the current view");
    assertEquals(0, SensitiveView.INSTANCES.get(), "the protected view is never created");
    assertNotNull(challenger.open, "the step-up dialog is open");
    assertTrue(challenger.open.isOpened());
    assertEquals(StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE),
        challenger.lastRequirement, "the dialog asks for exactly the policy's requirement");
    StepUpChallenged challenged = audit.single(StepUpChallenged.class);
    assertEquals("SensitiveView", challenged.route());
    assertEquals(StepUpRequirement.METHOD_MFA, challenged.method());
    assertEquals("alice", challenged.subjectId());
    assertTrue(audit.all(AccessDenied.class).isEmpty(), "nothing was refused");
  }

  @Test
  @DisplayName("SL218: each navigation to a @SecureRoute(policy) writes exactly one PolicyEvaluated, the guard's look-ahead none")
  void eachNavigation_writesOnePolicyEvaluated() {
    installGuard();
    signInWithPassword();
    openHome();
    audit.clear();

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    PolicyEvaluated stepUp = audit.single(PolicyEvaluated.class);
    assertEquals(FRESH, stepUp.policyName());
    assertEquals("StepUpRequired", stepUp.decision());
    assertEquals("alice", stepUp.subjectId());

    audit.clear();
    confirm();

    PolicyEvaluated allowed = audit.single(PolicyEvaluated.class);
    assertEquals(FRESH, allowed.policyName());
    assertEquals("Allowed", allowed.decision(), "the repeated navigation is audited once as well");
  }

  @Test
  @DisplayName("SL218: without a guard the refused navigation writes one PolicyEvaluated as well")
  void withoutGuard_navigationWritesOnePolicyEvaluated() {
    signInWithPassword();
    openHome();
    audit.clear();

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertEquals(1, audit.all(PolicyEvaluated.class).stream()
        .filter(event -> FRESH.equals(event.policyName())).count(), audit.events().toString());
  }

  @Test
  @DisplayName("after the proof the navigation is repeated and granted by the AuthorizationListener")
  void afterProof_navigationIsRepeated() {
    installGuard();
    signInWithPassword();
    openHome();
    UI.getCurrent().navigate(SensitiveView.ROUTE);

    confirm();

    assertInstanceOf(SensitiveView.class, activeView(), "the navigation was repeated");
    assertEquals(1, SensitiveView.INSTANCES.get());
    assertFalse(challenger.open.isOpened(), "the dialog closed");
    assertEquals(1, audit.all(StepUpSatisfied.class).size());
    assertEquals("SensitiveView", audit.all(AccessGranted.class).getLast().route(),
        "the AuthorizationListener granted the repeated navigation");
    assertTrue(audit.all(AccessDenied.class).isEmpty());

    UI.getCurrent().navigate(HomeView.ROUTE);
    UI.getCurrent().navigate(SensitiveView.ROUTE);
    assertInstanceOf(SensitiveView.class, activeView(),
        "within the maximum age the proof is not asked for again");
    assertEquals(1, audit.all(StepUpChallenged.class).size());
  }

  @Test
  @DisplayName("a cancelled dialog leaves the visitor where they are; the next attempt asks again")
  void cancelled_staysAndAsksAgain() {
    installGuard();
    signInWithPassword();
    openHome();
    UI.getCurrent().navigate(SensitiveView.ROUTE);

    cancel();

    assertInstanceOf(HomeView.class, activeView());
    assertEquals(0, SensitiveView.INSTANCES.get());
    assertFalse(challenger.open.isOpened());

    UI.getCurrent().navigate(SensitiveView.ROUTE);
    assertEquals(2, audit.all(StepUpChallenged.class).size(), "asked again");
    assertInstanceOf(HomeView.class, activeView());
  }

  @Test
  @DisplayName("a dialog left open does not continue its navigation after a newer navigation")
  void staleDialog_doesNotContinue() {
    installGuard();
    signInWithPassword();
    openHome();
    UI.getCurrent().navigate(SensitiveView.ROUTE);
    Button staleConfirm = challenger.confirm;

    UI.getCurrent().navigate(OtherView.ROUTE);
    assertInstanceOf(OtherView.class, activeView());
    roundTrip();
    test(staleConfirm).click();

    assertInstanceOf(OtherView.class, activeView(), "the outdated navigation is not continued");
    assertEquals(0, SensitiveView.INSTANCES.get());
  }

  @Test
  @DisplayName("a missing role is refused as before - no dialog for a navigation that would fail anyway")
  void forbidden_noDialog() {
    installGuard();
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(AdminSensitiveView.ROUTE);

    assertNull(challenger.open);
    assertEquals(0, AdminSensitiveView.INSTANCES.get());
    assertFalse(activeView() instanceof AdminSensitiveView);
    assertTrue(audit.single(AccessDenied.class).reason().startsWith("Forbidden"));
    assertTrue(audit.all(StepUpChallenged.class).isEmpty());
  }

  @Test
  @DisplayName("a step-up policy without a requirement keeps the reroute to the step-up route")
  void legacyStepUp_keepsReroute() {
    installGuard();
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(LegacyView.ROUTE);

    assertNull(challenger.open, "nothing to ask a dialog for");
    assertInstanceOf(VerifyView.class, activeView());
  }

  @Test
  @DisplayName("an anonymous visitor is sent to the login route, never to a step-up dialog")
  void anonymous_noDialog() {
    installGuard();
    openHome();

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertNull(challenger.open);
    assertEquals(0, SensitiveView.INSTANCES.get());
    assertFalse(activeView() instanceof SensitiveView);
  }

  @Test
  @DisplayName("a challenger that reports success without a proof opens nothing")
  void lyingChallenger_opensNothing() {
    AtomicInteger asked = new AtomicInteger();
    StepUpGuard.install(UI.getCurrent(), (requirement, route, onSatisfied, onCancelled) -> {
      asked.incrementAndGet();
      onSatisfied.run();
    });
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertEquals(StepUpGuard.MAX_ROUNDS, asked.get(), "asked again after each claimed success");
    assertEquals(0, SensitiveView.INSTANCES.get(), "the AuthorizationListener still refuses");
    assertInstanceOf(VerifyView.class, activeView());
  }

  @Test
  @DisplayName("a challenger that fails leaves the navigation to the AuthorizationListener (fail closed)")
  void failingChallenger_failsClosed() {
    StepUpGuard.install(UI.getCurrent(), (requirement, route, onSatisfied, onCancelled) -> {
      throw new IllegalStateException("dialog broken");
    });
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertEquals(0, SensitiveView.INSTANCES.get());
    assertInstanceOf(VerifyView.class, activeView());
  }

  @Test
  @DisplayName("a first navigation is rerouted; the step-up view opens the dialog and the target follows")
  void firstNavigation_pendingIsChallengedOnTheStepUpRoute() {
    StepUpGuard guard = installGuard();
    signInWithPassword();
    assertTrue(UI.getCurrent().getInternals().getActiveRouterTargetsChain().isEmpty(),
        "precondition: a first navigation, no view to stay on");

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertInstanceOf(VerifyView.class, activeView());
    assertNotNull(challenger.open, "the step-up route's view shows the dialog");
    assertEquals("SensitiveView", audit.single(StepUpChallenged.class).route(),
        "one step-up, one StepUpChallenged: the reroute audited it, the guard does not again");
    assertTrue(guard.pending().isEmpty(), "taken once");
    confirm();

    assertInstanceOf(SensitiveView.class, activeView(), "the remembered navigation follows");
    assertEquals(1, SensitiveView.INSTANCES.get());
  }

  @Test
  @DisplayName("SecuredUi.action: with a guard the click asks for the step-up and runs after the proof")
  void action_stepUpThenClick() {
    installGuard();
    signInWithPassword();
    openHome();
    AtomicInteger deletions = new AtomicInteger();
    Button delete = SecuredUi.action(new Button("Delete"), click -> deletions.incrementAndGet())
        .requiresPolicy(FRESH)
        .bind();
    UI.getCurrent().add(delete);
    assertTrue(delete.isEnabled(), "usable: the click offers the step-up");

    test(delete).click();

    assertEquals(0, deletions.get(), "not before the proof");
    assertNotNull(challenger.open);
    assertEquals("requiresPolicy(" + FRESH + ")", audit.single(StepUpChallenged.class).route());
    assertTrue(audit.all(ActionDenied.class).isEmpty());

    confirm();

    assertEquals(1, deletions.get(), "the click is repeated after the proof");
  }

  @Test
  @DisplayName("SecuredUi.action: a cancelled step-up runs nothing")
  void action_cancelled() {
    installGuard();
    signInWithPassword();
    openHome();
    AtomicInteger deletions = new AtomicInteger();
    Button delete = SecuredUi.action(new Button("Delete"), click -> deletions.incrementAndGet())
        .requiresPolicy(FRESH)
        .bind();
    UI.getCurrent().add(delete);

    test(delete).click();
    cancel();

    assertEquals(0, deletions.get());
  }

  @Test
  @DisplayName("SecuredUi.action: without a guard the step-up is a denial, as before")
  void action_withoutGuard_disabled() {
    signInWithPassword();
    openHome();
    Button delete = SecuredUi.action(new Button("Delete"), click -> { })
        .requiresPolicy(FRESH)
        .bind();
    UI.getCurrent().add(delete);

    assertFalse(delete.isEnabled());
  }

  @Test
  @DisplayName("SecuredUi.button with a fresh-proof policy stays disabled even with a guard")
  void plainButton_staysDenied() {
    installGuard();
    signInWithPassword();
    openHome();
    Button plain = SecuredUi.button("Delete").requiresPolicy(FRESH).build();
    UI.getCurrent().add(plain);

    assertFalse(plain.isEnabled(), "its click listener is not guarded, so no step-up is offered");
  }

  @Test
  @DisplayName("install replaces the guard of the UI; remove restores the refusal")
  void installReplaces_removeRestores() {
    StepUpGuard first = installGuard();
    StepUpGuard second = installGuard();
    assertTrue(StepUpGuard.of(UI.getCurrent()).filter(second::equals).isPresent());
    assertFalse(StepUpGuard.of(UI.getCurrent()).filter(first::equals).isPresent());
    signInWithPassword();
    openHome();

    second.remove();
    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertTrue(StepUpGuard.current().isEmpty());
    assertInstanceOf(VerifyView.class, activeView());
    assertNull(challenger.open);
  }

  @Test
  @DisplayName("a @SecureRoute on the parent layout alone opens the dialog; the navigation follows the proof")
  void parentLayout_dialogThenNavigation() {
    installGuard();
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(InGuardedLayoutView.ROUTE);

    assertInstanceOf(HomeView.class, activeView(), "the visitor stays on the current view");
    assertEquals(0, InGuardedLayoutView.INSTANCES.get());
    assertEquals(TOTP_REQUIREMENT, challenger.lastRequirement,
        "the dialog asks for the layout's requirement");
    assertEquals("InGuardedLayoutView", audit.single(StepUpChallenged.class).route());

    confirm();

    assertInstanceOf(InGuardedLayoutView.class, activeView(), "the navigation was repeated");
    assertEquals(1, InGuardedLayoutView.INSTANCES.get());
    assertTrue(audit.all(AccessDenied.class).isEmpty());
  }

  @Test
  @DisplayName("a layout and its view asking for two different proofs open two dialogs, then the navigation follows")
  void layoutAndView_twoProofs_twoRounds() {
    installGuard();
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(TwoProofsView.ROUTE);
    StepUpRequirement firstAsked = challenger.lastRequirement;
    confirm();

    assertInstanceOf(HomeView.class, activeView(), "one proof of two: still waiting");
    assertEquals(0, TwoProofsView.INSTANCES.get());
    assertTrue(challenger.open.isOpened(), "the second dialog is open");
    assertEquals(Set.of(TOTP_REQUIREMENT, KEY_REQUIREMENT),
        Set.of(firstAsked, challenger.lastRequirement), "each requirement asked once");
    assertEquals(2, challenger.opened);

    confirm();

    assertInstanceOf(TwoProofsView.class, activeView(), "the navigation was repeated");
    assertEquals(1, TwoProofsView.INSTANCES.get());
    assertEquals(2, challenger.opened, "no third dialog");
    assertEquals(2, audit.all(StepUpChallenged.class).size());
    assertEquals(2, audit.all(StepUpSatisfied.class).size());
    assertTrue(audit.all(AccessDenied.class).isEmpty());
  }

  @Test
  @DisplayName("a dialog cancelled in the second round leaves the visitor where they are")
  void layoutAndView_secondRoundCancelled_stays() {
    installGuard();
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(TwoProofsView.ROUTE);
    confirm();
    cancel();

    assertInstanceOf(HomeView.class, activeView());
    assertEquals(0, TwoProofsView.INSTANCES.get());
    assertTrue(audit.all(AccessDenied.class).isEmpty());
  }

  @Test
  @DisplayName("a real dialog that records one of two proofs and claims success: MAX_ROUNDS dialogs, then the AuthorizationListener refuses")
  void layoutAndView_onlyOneProof_refusedAfterMaxRounds() {
    challenger.only = ProofMethod.TOTP;
    installGuard();
    signInWithPassword();
    openHome();

    UI.getCurrent().navigate(TwoProofsView.ROUTE);
    for (int round = 1; round <= StepUpGuard.MAX_ROUNDS; round++) {
      confirm();
    }

    assertEquals(StepUpGuard.MAX_ROUNDS, challenger.opened, "at most MAX_ROUNDS dialogs");
    assertEquals(0, TwoProofsView.INSTANCES.get(), "the missing key proof is not granted");
    assertInstanceOf(VerifyView.class, activeView(),
        "the AuthorizationListener decided the continued navigation as always");
  }

  @Test
  @DisplayName("a guard with a non-serialisable challenger survives session serialisation; installForEveryUi supplies the challenger again")
  void serialisation_challengerResolvedAgain() throws Exception {
    Object notSerialisable = new Object();
    AtomicInteger asked = new AtomicInteger();
    StepUpChallenger capturing = (requirement, route, onSatisfied, onCancelled) -> {
      asked.incrementAndGet();
      assertNotNull(notSerialisable);
      onCancelled.run();
    };
    // a UI of its own: the browserless UI also carries the AuthorizationListener, which is not
    // serialisable (reported separately, outside S5b)
    UI detached = new UI();
    detached.getInternals().setSession(VaadinSession.getCurrent());
    StepUpGuard guard = StepUpGuard.install(detached, capturing);

    StepUpGuard restored = roundTripThroughSerialisation(guard);
    AtomicInteger cancelled = new AtomicInteger();
    restored.challenge(TOTP_REQUIREMENT, "after-deserialisation", () -> { },
        cancelled::incrementAndGet);
    assertEquals(0, asked.get(), "without a registered challenger the guard opens nothing");
    assertEquals(1, cancelled.get(), "and reports the step-up as not met");

    Registration everyUi = StepUpGuard.installForEveryUi(VaadinService.getCurrent(), capturing);
    try {
      StepUpGuard again = roundTripThroughSerialisation(guard);
      again.challenge(TOTP_REQUIREMENT, "after-deserialisation", () -> { },
          cancelled::incrementAndGet);
      assertEquals(1, asked.get(), "the service's challenger is used after deserialisation");
    } finally {
      everyUi.remove();
    }
    roundTripThroughSerialisation(guard).challenge(TOTP_REQUIREMENT, "after-removal",
        () -> { }, cancelled::incrementAndGet);
    assertEquals(1, asked.get(), "the registration's removal withdrew the service's challenger");
    assertEquals(3, cancelled.get(), "every step-up reported as not met");
  }

  /**
   * Writes the guard as the container writes the session - the guard with its UI - and reads
   * it back.
   */
  private static StepUpGuard roundTripThroughSerialisation(StepUpGuard guard) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(guard);
    }
    try (ObjectInputStream in = new ObjectInputStream(
        new ByteArrayInputStream(bytes.toByteArray()))) {
      return (StepUpGuard) in.readObject();
    }
  }

  // ---------------------------------------------------------------------------------------
  // the dialog and the views of the test

  /**
   * A real step-up dialog: "confirm" stands for a verified TOTP code and records it through the
   * step-up service; "cancel" gives up.
   */
  static final class ConfirmDialogChallenger implements StepUpChallenger {

    private final transient StoreBackedStepUpService stepUps;
    Dialog open;
    Button confirm;
    Button cancel;
    StepUpRequirement lastRequirement;
    int opened;
    /**
     * When set, the dialog records only this method, whatever the requirement asks, and reports
     * success even when the requirement is still not met - a faulty dialog.
     */
    ProofMethod only;

    ConfirmDialogChallenger(StoreBackedStepUpService stepUps) {
      this.stepUps = stepUps;
    }

    @Override
    public void challenge(StepUpRequirement requirement, String route, Runnable onSatisfied,
                          Runnable onCancelled) {
      lastRequirement = requirement;
      opened++;
      Dialog dialog = new Dialog();
      AuthenticationProof proof = (only != null ? only
          : requirement.accepted().contains(ProofMethod.TOTP) ? ProofMethod.TOTP
          : ProofMethod.SECURITY_KEY) == ProofMethod.TOTP
          ? AuthenticationProof.totp(Instant.now())
          : AuthenticationProof.deviceBoundKey(Instant.now(), true);
      confirm = new Button("Confirm", click -> {
        VaadinAuthenticationAssurance.BoundSubject bound =
            VaadinAuthenticationAssurance.boundSubject().orElseThrow();
        SessionId session = VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent())
            .orElseThrow();
        Result<StepUpCheck, AssuranceStoreRefusal> done = stepUps.completeStepUp(session,
            bound.tenant(), bound.subject(), proof, requirement, route);
        dialog.close();
        if (only != null
            || done.isSuccess() && done.getOrThrow() instanceof StepUpCheck.Satisfied) {
          onSatisfied.run();
        } else {
          onCancelled.run();
        }
      });
      cancel = new Button("Cancel", click -> {
        dialog.close();
        onCancelled.run();
      });
      dialog.add(confirm, cancel);
      dialog.open();
      open = dialog;
    }
  }

  /** Public: the start page. */
  @Route(HomeView.ROUTE)
  public static class HomeView extends Div {
    static final String ROUTE = "s5b-nav/home";
  }

  /** Public: somewhere else. */
  @Route(OtherView.ROUTE)
  public static class OtherView extends Div {
    static final String ROUTE = "s5b-nav/other";
  }

  /** The step-up route of the application. */
  @Route(STEP_UP_ROUTE)
  public static class VerifyView extends Div {
  }

  /** Needs a fresh second factor. */
  @Route(SensitiveView.ROUTE)
  @SecureRoute(policy = FRESH)
  public static class SensitiveView extends Div {
    static final String ROUTE = "s5b-nav/sensitive";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public SensitiveView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** Needs the role ADMIN and a fresh second factor. */
  @Route(AdminSensitiveView.ROUTE)
  @SecureRoute(roles = "ADMIN", policy = FRESH)
  public static class AdminSensitiveView extends Div {
    static final String ROUTE = "s5b-nav/admin";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public AdminSensitiveView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** A layout that needs a fresh TOTP proof. */
  @SecureRoute(policy = TOTP_ONLY)
  public static class GuardedLayout extends Div implements RouterLayout {
  }

  /** Unrestricted itself, inside {@link GuardedLayout}. */
  @Route(value = InGuardedLayoutView.ROUTE, layout = GuardedLayout.class)
  public static class InGuardedLayoutView extends Div {
    static final String ROUTE = "s5b-nav/in-layout";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public InGuardedLayoutView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** Needs a fresh security-key proof, inside {@link GuardedLayout} that needs a TOTP proof. */
  @Route(value = TwoProofsView.ROUTE, layout = GuardedLayout.class)
  @SecureRoute(policy = KEY_ONLY)
  public static class TwoProofsView extends Div {
    static final String ROUTE = "s5b-nav/two-proofs";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public TwoProofsView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** A step-up policy of the old kind, without a requirement. */
  @Route(LegacyView.ROUTE)
  @SecureRoute(policy = LEGACY)
  public static class LegacyView extends Div {
    static final String ROUTE = "s5b-nav/legacy";
  }
}
