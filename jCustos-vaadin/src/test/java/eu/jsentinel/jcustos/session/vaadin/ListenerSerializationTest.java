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
package eu.jsentinel.jcustos.session.vaadin;

import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authorization.LoginListener;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.impl.AuthorizationListener;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.ObservableJCustosVersionStore;
import eu.jsentinel.jcustos.session.vaadin.SessionLifetimePipelineTest.LockRecordingSubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.AfterNavigationEvent;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.router.LocationChangeEvent;
import com.vaadin.flow.router.NavigationTrigger;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.router.internal.AfterNavigationHandler;
import com.vaadin.flow.router.internal.BeforeEnterHandler;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER42 (CWE-579): the navigation listeners of jCustos are registered on every UI and are
 * therefore serialised with the Vaadin session when the container persists or replicates it.
 * Until 00.87.00 a UI with {@link AuthorizationListener}, the application's {@link LoginListener},
 * the navigation check of {@link JCustosVersionEnforcerListener} or the UI tracking of
 * {@link VaadinJCustosVersionChangeBridge} could not be serialised at all
 * ({@code NotSerializableException}), and a deserialised {@link SessionLifetimeListener}
 * failed every check with a {@code NullPointerException}, because its clock was gone.
 *
 * <p>The UI is a real one of a real {@code VaadinServletService} ({@link RequestPipeline}),
 * with the listeners wired as an application wires them: the service loader for the
 * authorisation and lifetime listeners and for {@code ApplicationServiceInitListener}, which
 * attaches the installed login listener; {@link JCustosVersionEnforcerListener#register} and
 * {@link VaadinJCustosVersionChangeBridge#register} with an observable store, as the starter
 * wires them. The deserialised listeners are then run against real events of the live service.
 */
@DisplayName("ER42 - the Vaadin navigation listeners survive Java serialisation")
class ListenerSerializationTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final JCustosVersionKey ALICE_KEY = new JCustosVersionKey(TenantId.DEFAULT, ALICE);
  /** A fixed clock: its instant shows that the deserialised lifetime listener kept it. */
  private static final Instant FIXED = Instant.now().truncatedTo(ChronoUnit.SECONDS);

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final LockRecordingSubjectStore subjects = new LockRecordingSubjectStore();
  private ObservableJCustosVersionStore versionStore;
  private VaadinJCustosVersionChangeBridge bridge;

  private RequestPipeline pipeline;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    SubjectStores.setSubjectStore(subjects);
    // ApplicationServiceInitListener attaches it to every UI, as in an application
    LoginListeners.setLoginListener(new SerLoginListener());
    versionStore = new ObservableJCustosVersionStore(new InMemoryJCustosVersionStore());

    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(versionStore, audit);
    JCustosVersionEnforcerListener listener = new JCustosVersionEnforcerListener(enforcer, SerLoginView.class);
    bridge = new VaadinJCustosVersionChangeBridge(enforcer, SerLoginView.class);
    pipeline = RequestPipeline.start(Clock.fixed(FIXED, ZoneOffset.UTC),
        List.of(listener::register, event -> bridge.register(event, versionStore)),
        SerWorkView.class, SerRestrictedView.class, SerLoginView.class);
    session = pipeline.session();
    pipeline.navigate(SerWorkView.class);
  }

  @AfterEach
  void stop() {
    try {
      pipeline.close();
    } finally {
      JCustosServiceResolver.resetAll();
      LoginListeners.reset();
      SubjectStores.reset();
      VaadinSessionRevocation.reset();
    }
  }

  @Test
  @DisplayName("a real UI with every jCustos navigation listener and the bridge's tracker serialises and deserialises")
  void uiWithListeners_roundTrips() throws Exception {
    UI ui = pipeline.ui();
    List<BeforeEnterHandler> registered = ui.getInternals().getListeners(BeforeEnterHandler.class);
    assertTrue(registered.stream().anyMatch(SerLoginListener.class::isInstance),
        "precondition: the login listener is registered on the UI");
    assertTrue(ui.getInternals().getListeners(AfterNavigationHandler.class).stream()
            .anyMatch(VaadinJCustosVersionChangeBridge.Tracker.class::isInstance),
        "precondition: the change bridge tracks the UI");
    assertTrue(registered.stream().anyMatch(AuthorizationListener.class::isInstance),
        "precondition: the authorisation listener is registered on the UI");
    assertTrue(registered.stream().anyMatch(SessionLifetimeListener.class::isInstance),
        "precondition: the lifetime listener is registered on the UI");
    assertTrue(registered.stream().anyMatch(JCustosVersionEnforcerListener.NavigationCheck.class::isInstance),
        "precondition: the version check is registered on the UI");

    UI copy = roundTrip(ui);

    List<BeforeEnterHandler> restored = copy.getInternals().getListeners(BeforeEnterHandler.class);
    assertEquals(1, restored.stream().filter(AuthorizationListener.class::isInstance).count());
    assertEquals(1, restored.stream().filter(SessionLifetimeListener.class::isInstance).count());
    assertEquals(1, restored.stream()
        .filter(JCustosVersionEnforcerListener.NavigationCheck.class::isInstance).count());
    assertEquals(1, restored.stream().filter(SerLoginListener.class::isInstance).count());
    assertEquals(1, copy.getInternals().getListeners(AfterNavigationHandler.class).stream()
        .filter(VaadinJCustosVersionChangeBridge.Tracker.class::isInstance).count());
  }

  @Test
  @DisplayName("a deserialised LoginListener decides as the original: a restricted route without a subject goes to the login view")
  void loginListener_decidesAsTheOriginal() throws Exception {
    SerLoginListener original = listenerOf(pipeline.ui(), SerLoginListener.class);
    SerLoginListener copy = roundTrip(original);
    assertNotSame(original, copy);

    BeforeEnterEvent byOriginal = eventFor(SerRestrictedView.class);
    original.beforeEnter(byOriginal);
    BeforeEnterEvent byCopy = eventFor(SerRestrictedView.class);
    copy.beforeEnter(byCopy);

    assertEquals(SerLoginView.class, targetOf(byOriginal), "precondition: the original sends to the login view");
    assertEquals(targetOf(byOriginal), targetOf(byCopy), "the deserialised listener must decide the same");
  }

  @Test
  @DisplayName("a deserialised LoginListener lets a bound subject through to a restricted route")
  void loginListener_grantsWithSubject() throws Exception {
    subjects.setCurrentSubject("alice", String.class);
    SerLoginListener copy = roundTrip(listenerOf(pipeline.ui(), SerLoginListener.class));

    BeforeEnterEvent event = eventFor(SerRestrictedView.class);
    copy.beforeEnter(event);

    assertFalse(event.hasRerouteTarget());
    assertFalse(event.hasForwardTarget());
  }

  @Test
  @DisplayName("a deserialised UI is tracked again by the change bridge registered on its new node at its next navigation")
  void changeBridge_tracksTheDeserialisedUiAgain() throws Exception {
    // the version snapshot is not serialisable yet (ER42-D2), so the UI travels before login
    UI copy = roundTrip(pipeline.ui());
    // what the container does when it hands a deserialised session to Vaadin
    VaadinSession moved = copy.getSession();
    moved.refreshTransients(session.getSession(), pipeline.service());
    subjects.setCurrentSubject("alice", String.class);
    VaadinJCustosVersionContext.record(moved, ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid-er42");
    assertTrue(bridge.trackedKey(copy).isEmpty(), "precondition: the moved UI is not tracked yet");
    VaadinJCustosVersionChangeBridge.Tracker tracker =
        copy.getInternals().getListeners(AfterNavigationHandler.class).stream()
            .filter(VaadinJCustosVersionChangeBridge.Tracker.class::isInstance)
            .map(VaadinJCustosVersionChangeBridge.Tracker.class::cast)
            .findFirst()
            .orElseThrow();

    tracker.afterNavigation(new AfterNavigationEvent(new LocationChangeEvent(
        copy.getInternals().getRouter(), copy, NavigationTrigger.PROGRAMMATIC,
        new Location("er42-ser-work"), List.of())));

    assertEquals(ALICE_KEY, bridge.trackedKey(copy).orElse(null),
        "the deserialised tracker found the registered bridge and remembered the UI's subject key");
  }

  @Test
  @DisplayName("a deserialised AuthorizationListener decides as the original: deny for a restricted route without a subject")
  void authorizationListener_decidesAsTheOriginal() throws Exception {
    AuthorizationListener original = listenerOf(pipeline.ui(), AuthorizationListener.class);
    AuthorizationListener copy = roundTrip(original);
    assertNotSame(original, copy);
    assertSame(AuthorizationListener.class, copy.getClass());

    BeforeEnterEvent byOriginal = eventFor(SerRestrictedView.class);
    original.beforeEnter(byOriginal);
    BeforeEnterEvent byCopy = eventFor(SerRestrictedView.class);
    copy.beforeEnter(byCopy);

    assertTrue(byOriginal.hasRerouteTarget(), "precondition: the original denies");
    assertTrue(byCopy.hasRerouteTarget(), "the deserialised listener must deny as well");
    assertEquals(byOriginal.getRerouteTargetType(), byCopy.getRerouteTargetType());
    assertEquals(SerLoginView.class, byCopy.getRerouteTargetType());
  }

  @Test
  @DisplayName("a deserialised AuthorizationListener grants a restricted route to a bound subject")
  void authorizationListener_grantsWithSubject() throws Exception {
    subjects.setCurrentSubject("alice", String.class);
    AuthorizationListener copy = roundTrip(listenerOf(pipeline.ui(), AuthorizationListener.class));

    BeforeEnterEvent event = eventFor(SerRestrictedView.class);
    copy.beforeEnter(event);

    assertFalse(event.hasRerouteTarget());
    assertFalse(event.hasForwardTarget());
  }

  @Test
  @DisplayName("a deserialised SessionLifetimeListener keeps its fixed clock and checks without a NullPointerException")
  void sessionLifetimeListener_keepsItsClock() throws Exception {
    SessionLifetimeListener copy = roundTrip(listenerOf(pipeline.ui(), SessionLifetimeListener.class));
    subjects.setCurrentSubject("alice", String.class);
    session.setAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE, null);

    BeforeEnterEvent event = eventFor(SerWorkView.class);
    copy.beforeEnter(event);

    assertEquals(FIXED, session.getAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE),
        "the activity is stamped with the restored fixed clock");
    assertFalse(event.hasForwardTarget(), "an active session is not ended");
  }

  @Test
  @DisplayName("a clock that cannot be serialised is replaced by the system clock, never left null")
  void sessionLifetimeListener_unserialisableClock_fallsBackToSystemClock() throws Exception {
    Clock dayBehind = new DayBehindClock();
    SessionLifetimeListener copy = roundTrip(new SessionLifetimeListener(dayBehind));
    subjects.setCurrentSubject("alice", String.class);
    session.setAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE, null);

    Instant before = Instant.now();
    copy.beforeEnter(eventFor(SerWorkView.class));
    Instant after = Instant.now();

    Instant stamped = (Instant) session.getAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE);
    assertNotNull(stamped, "the check ran with a clock");
    assertFalse(stamped.isBefore(before) || stamped.isAfter(after),
        "the system clock stands in for the unserialisable one; got " + stamped);
  }

  @Test
  @DisplayName("a SessionLifetimeListener built with the default constructor round-trips with the system clock")
  void sessionLifetimeListener_defaultClock_roundTrips() throws Exception {
    SessionLifetimeListener copy = roundTrip(new SessionLifetimeListener());
    subjects.setCurrentSubject("alice", String.class);
    session.setAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE, null);

    Instant before = Instant.now();
    copy.beforeEnter(eventFor(SerWorkView.class));

    Instant stamped = (Instant) session.getAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE);
    assertNotNull(stamped);
    assertFalse(stamped.isBefore(before));
  }

  @Test
  @DisplayName("the version check of a deserialised UI finds the registered listener again and refuses a drifted session")
  void versionCheck_afterDeserialisation_refusesDrift() throws Exception {
    UI copy = roundTrip(pipeline.ui());
    BeforeEnterHandler check = copy.getInternals().getListeners(BeforeEnterHandler.class).stream()
        .filter(JCustosVersionEnforcerListener.NavigationCheck.class::isInstance)
        .findFirst()
        .orElseThrow();
    subjects.setCurrentSubject("alice", String.class);
    VaadinJCustosVersionContext.record(session, ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid-er42");
    versionStore.increment(ALICE_KEY);
    audit.clear();

    BeforeEnterEvent event = eventFor(SerWorkView.class);
    check.beforeEnter(event);

    assertTrue(event.hasRerouteTarget(), "a drifted session must be rerouted");
    assertEquals(SerLoginView.class, event.getRerouteTargetType());
    assertEquals("alice", audit.single(SessionStale.class).subjectId());
    assertTrue(subjects.currentSubject(String.class).isEmpty(), "the subject is dropped");
  }

  @Test
  @DisplayName("the version check carries the listener's priority, so it still runs ahead of the AuthorizationListener")
  void versionCheck_keepsThePriority() {
    var priority = JCustosVersionEnforcerListener.NavigationCheck.class
        .getAnnotation(com.vaadin.flow.router.ListenerPriority.class);
    assertNotNull(priority);
    assertEquals(Integer.MAX_VALUE, priority.value());
  }

  // ── helpers ──────────────────────────────────────────────────────

  private static <T> T listenerOf(UI ui, Class<T> type) {
    return ui.getInternals().getListeners(BeforeEnterHandler.class).stream()
        .filter(type::isInstance)
        .map(type::cast)
        .findFirst()
        .orElseThrow(() -> new AssertionError("no " + type.getSimpleName() + " on the UI"));
  }

  /** The class a navigation was sent to - rerouted or forwarded - or {@code null}. */
  private static Class<? extends Component> targetOf(BeforeEnterEvent event) {
    if (event.hasRerouteTarget()) {
      return event.getRerouteTargetType();
    }
    if (event.hasForwardTarget()) {
      return event.getForwardTargetType();
    }
    return null;
  }

  private BeforeEnterEvent eventFor(Class<? extends Div> target) {
    UI ui = pipeline.ui();
    // a navigation the browser starts: since SC018 only such a navigation is activity
    return new BeforeEnterEvent(
        ui.getInternals().getRouter(),
        NavigationTrigger.ROUTER_LINK,
        new Location(target.getAnnotation(Route.class).value()),
        target,
        ui,
        List.of());
  }

  @SuppressWarnings("unchecked")
  static <T> T roundTrip(T value) throws IOException, ClassNotFoundException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(value);
    }
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      Object read = in.readObject();
      assertInstanceOf(value.getClass(), read);
      return (T) read;
    }
  }

  // ── fixtures ─────────────────────────────────────────────────────

  /** A clock that is not serialisable: {@link Clock} itself does not implement it. */
  private static final class DayBehindClock extends Clock {
    @Override
    public ZoneOffset getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return Instant.now().minus(1, ChronoUnit.DAYS);
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(SubjectRequired.Evaluator.class)
  public @interface SubjectRequired {
    /** Denies without a bound subject by rerouting to the login view. */
    final class Evaluator implements AccessEvaluator<SubjectRequired> {
      @Override
      public AccessDecision evaluate(AccessContext context, SubjectRequired annotation) {
        return context.subject().isPresent()
            ? AccessDecision.granted()
            : AccessDecision.reroute("er42-ser-login", false);
      }
    }
  }

  /** The application's login listener; no fields of its own, as in the demos. */
  static final class SerLoginListener extends LoginListener<String> {
    @Override
    public void notARestrictedTarget(Class<?> navigationTarget) {
    }

    @Override
    public Class<? extends LoginView> loginNavigationTarget() {
      return SerLoginView.class;
    }

    @Override
    public Class<? extends Component> defaultNavigationTarget() {
      return SerWorkView.class;
    }
  }

  @Route("er42-ser-work")
  public static class SerWorkView extends Div {
  }

  @Route("er42-ser-restricted")
  @SubjectRequired
  public static class SerRestrictedView extends Div {
  }

  @Route("er42-ser-login")
  public static class SerLoginView extends LoginView {
    @Override
    public boolean checkCredentials() {
      return false;
    }

    @Override
    public void navigateToApp() {
    }

    @Override
    public void reactOnFailedLogin() {
    }
  }
}
