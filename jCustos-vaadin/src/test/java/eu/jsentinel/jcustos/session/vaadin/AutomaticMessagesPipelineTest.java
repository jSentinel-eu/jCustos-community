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

import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Exchange;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.PushOutcome;
import eu.jsentinel.jcustos.session.vaadin.SessionLifetimePipelineTest.LockRecordingSubjectStore;
import eu.jsentinel.jcustos.session.vaadin.SessionLifetimePipelineTest.MovableClock;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC018 (CWE-613): messages the client sends without a person - the {@code confirmUpdate}
 * acknowledgement of a {@code Grid} after every data refresh by poll or push - are checked but
 * do not advance the activity, nor does a navigation the server starts; only a navigation the
 * browser starts and user input do.
 *
 * <p>The real pipeline of {@link RequestPipeline}: {@code VaadinService.handleRequest} with
 * Vaadin's UIDL and RPC handlers on a thread without the session lock, the strict lock check,
 * the shipped {@link TimeoutSessionPolicy} (30 min idle, 12 h absolute) and a clock the test
 * moves. Until 00.86.00 every {@code confirmUpdate} stamped the activity, and a refreshing grid
 * kept the session alive until its absolute lifetime.
 */
@DisplayName("SC018 — automatic messages are no user activity")
class AutomaticMessagesPipelineTest {

  private static final Duration IDLE = Duration.ofMinutes(30);
  private static final Duration ABSOLUTE = Duration.ofHours(12);
  private static final Duration POLL_GAP = Duration.ofMinutes(6);
  private static final Pattern CONFIRM =
      Pattern.compile("(\\d+),\"return \\$0\\.\\$connector\\.confirm\\(\\$1\\)\"");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final MovableClock clock = new MovableClock(Instant.now());
  private final LockRecordingSubjectStore subjects = new LockRecordingSubjectStore();

  private RequestPipeline pipeline;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;
  private GridView view;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.<String>setSubjectIdResolver(s -> SubjectId.of("resolved-" + s));
    JCustosServiceResolver.setSessionPolicy(new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(IDLE, ABSOLUTE, true, "/login"), clock, audit));
    SubjectStores.setSubjectStore(subjects);
    GridView.REFRESHES.set(0);
    GridView.ACTIONS.set(0);
    KioskView.SHOWN.set(0);

    pipeline = RequestPipeline.start(clock, GridView.class, KioskView.class);
    session = pipeline.session();
    view = pipeline.navigate(GridView.class);
    pipeline.ui().setPollInterval(30_000);
    // the web component asks for its first page once, on attach
    assertFalse(pipeline.uidl(gridCall("setViewportRange", "0,50", 0)).sessionExpired());
    audit.clear();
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
  @DisplayName("(1) a grid refreshed by every poll, with the confirmUpdate the browser sends, runs into the idle timeout")
  void gridRefreshByPoll_doesNotKeepTheSessionAlive() {
    signInWithInput();

    for (int minute = 6; minute <= 30; minute += 6) {
      clock.advance(POLL_GAP);
      Exchange confirm = pollAndConfirm(minute);
      assertFalse(confirm.sessionExpired(), "minute " + minute + " is inside the idle timeout");
    }
    assertTrue(audit.events().isEmpty());

    clock.advance(POLL_GAP);
    Exchange late = pipeline.poll();

    assertTrue(late.sessionExpired(), "36 minutes without input are an idle session: " + late.body());
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(1) a kiosk view that rotates by UI.navigate from a poll listener runs into the idle timeout")
  void serverNavigationFromPoll_isNoActivity() {
    signInWithInput();
    AtomicInteger rotations = new AtomicInteger();
    pipeline.ui().addPollListener(event -> {
      Class<? extends Component> next =
          rotations.incrementAndGet() % 2 == 1 ? KioskView.class : GridView.class;
      event.getSource().navigate(next);
    });

    for (int minute = 6; minute <= 30; minute += 6) {
      clock.advance(POLL_GAP);
      Exchange poll = pipeline.poll();
      assertNull(poll.failure(), "minute " + minute);
      assertFalse(poll.sessionExpired(), "minute " + minute + " is inside the idle timeout");
    }
    assertEquals(5, rotations.get(), "every poll rotated the view");
    assertTrue(KioskView.SHOWN.get() >= 3, "the poll listener really navigated");
    assertTrue(audit.events().isEmpty());

    clock.advance(POLL_GAP);
    Exchange late = pipeline.poll();

    assertTrue(late.sessionExpired(),
        "36 minutes without input are an idle session, however often the server navigated: "
            + late.body());
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(1) the confirmUpdate is the first request after the timeout: it is answered with session-expired")
  void confirmUpdateAfterTheTimeout_isAnsweredWithSessionExpired() {
    signInWithInput();
    for (int minute = 6; minute <= 24; minute += 6) {
      clock.advance(POLL_GAP);
      assertFalse(pollAndConfirm(minute).sessionExpired());
    }
    // the poll at minute 30 is still inside the timeout; its acknowledgement arrives at minute 31
    clock.advance(POLL_GAP);
    Exchange poll = pipeline.poll();
    assertFalse(poll.sessionExpired(), poll.body());
    int id = confirmIdOf(poll);
    clock.advance(Duration.ofMinutes(1));

    Exchange confirm = pipeline.uidl(gridCall("confirmUpdate", String.valueOf(id), 1));

    assertTrue(confirm.sessionExpired(), "the acknowledgement is checked like any message: " + confirm.body());
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(2) a grid refreshed by push, acknowledged over XHR (WEBSOCKET_XHR), runs into the idle timeout")
  void gridRefreshByPush_acknowledgedOverXhr_doesNotKeepTheSessionAlive() {
    signInWithInput();

    for (int minute = 6; minute <= 30; minute += 6) {
      clock.advance(POLL_GAP);
      int id = pushRefresh();
      Exchange confirm = pipeline.uidl(gridCall("confirmUpdate", String.valueOf(id), 1));
      assertFalse(confirm.sessionExpired(), "minute " + minute + ": " + confirm.body());
    }
    assertTrue(audit.events().isEmpty());

    clock.advance(POLL_GAP);
    view.refresh();
    Exchange late = pipeline.uidl(gridCall("confirmUpdate", "0", 1));

    assertTrue(late.sessionExpired(), late.body());
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(2) a grid refreshed by push, acknowledged over the WebSocket (WEBSOCKET), runs into the idle timeout")
  void gridRefreshByPush_acknowledgedOverWebSocket_doesNotKeepTheSessionAlive() {
    signInWithInput();

    for (int minute = 6; minute <= 30; minute += 6) {
      clock.advance(POLL_GAP);
      int id = pushRefresh();
      PushOutcome confirm = pipeline.pushMessage(gridCall("confirmUpdate", String.valueOf(id), 1));
      assertNull(confirm.failure(), "minute " + minute);
      assertTrue(confirm.sessionFound(), "minute " + minute + " is inside the idle timeout");
    }
    assertTrue(audit.events().isEmpty());

    clock.advance(POLL_GAP);
    view.refresh();
    PushOutcome late = pipeline.pushMessage(gridCall("confirmUpdate", "0", 1));

    assertFalse(late.sessionFound(), "the push handler must find no session");
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(3) user input between the refreshes keeps the session alive, measured from the last input")
  void userInput_keepsTheSessionAlive() {
    signInWithInput();

    for (int minute = 6; minute <= 42; minute += 6) {
      clock.advance(POLL_GAP);
      assertFalse(pollAndConfirm(minute).sessionExpired(), "minute " + minute);
      if (minute == 12) {
        assertFalse(pipeline.input("pointerdown").sessionExpired());
      }
    }
    assertTrue(audit.events().isEmpty(), "30 minutes after the input at minute 12 the session still lives");
    assertEquals(Optional.of("alice"), subjects.currentSubject(String.class));

    clock.advance(POLL_GAP);
    Exchange late = pipeline.poll();

    assertTrue(late.sessionExpired(), "36 minutes after the last input: " + late.body());
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(3) keydown and input count like pointerdown; an event without the trusted flag does not")
  void everyInputKind_counts_untrustedDoesNot() {
    signInWithInput();
    clock.advance(Duration.ofMinutes(20));
    assertFalse(pipeline.input("keydown").sessionExpired());
    clock.advance(Duration.ofMinutes(20));
    assertFalse(pipeline.input("input").sessionExpired());
    clock.advance(Duration.ofMinutes(20));
    // a script-dispatched event: the filter did not match, the listener is not called
    assertFalse(pipeline.uidl(RequestPipeline.eventRpc(pipeline.ui(), "pointerdown")).sessionExpired());
    assertTrue(audit.events().isEmpty(), "60 minutes with an input every 20 minutes");

    clock.advance(Duration.ofMinutes(11));
    assertTrue(pipeline.poll().sessionExpired(), "the untrusted event at minute 60 was no activity");
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(4) input in a modal dialog counts: the listeners accept events of an inert UI")
  void inputInModalDialog_counts() {
    signInWithInput();
    Dialog dialog = new Dialog(new Div("confirm"));
    dialog.setModal(true);
    pipeline.ui().add(dialog);
    dialog.open();
    assertTrue(pipeline.ui().getElement().getNode().isInert(), "the modal dialog makes the UI inert");

    clock.advance(Duration.ofMinutes(20));
    assertFalse(pipeline.interact(view, "privileged").sessionExpired());
    assertEquals(0, GridView.ACTIONS.get(), "the view behind the dialog is inert and does not run");
    clock.advance(Duration.ofMinutes(20));

    Exchange later = pipeline.poll();

    assertFalse(later.sessionExpired(), "the input in the dialog 20 minutes ago counted: " + later.body());
    assertTrue(audit.events().isEmpty());
  }

  @Test
  @DisplayName("(5) recordUserActivity needs the session lock and extends a live session only")
  void recordUserActivity_requiresLockAndExtends() {
    pipeline.releaseLock();
    assertThrows(IllegalStateException.class, () -> SessionLifetimeListener.recordUserActivity(session),
        "without the session lock");
    pipeline.reacquireLock();

    assertFalse(SessionLifetimeListener.recordUserActivity(session), "no subject bound: nothing to extend");

    signInWithInput();
    clock.advance(Duration.ofMinutes(25));
    assertTrue(SessionLifetimeListener.recordUserActivity(session), "a live session is extended");
    clock.advance(Duration.ofMinutes(25));
    assertFalse(pipeline.poll().sessionExpired(), "25 minutes after the recorded activity");
    assertTrue(audit.events().isEmpty());

    clock.advance(IDLE.plusMinutes(1));
    assertFalse(SessionLifetimeListener.recordUserActivity(session),
        "an idle session is never revived by the hook");
    assertTrue(pipeline.poll().sessionExpired(), "the next request ends it");
    assertIdleTimeout();
  }

  @Test
  @DisplayName("(5) recordUserActivity rejects a null session")
  void recordUserActivity_rejectsNull() {
    assertThrows(IllegalArgumentException.class, () -> SessionLifetimeListener.recordUserActivity(null));
  }

  // ── helpers ────────────────────────────────────────────────────

  /** Binds the subject as a login RPC does, with the click on "Sign in" as the input. */
  private void signInWithInput() {
    subjects.setCurrentSubject("alice", String.class);
    assertFalse(pipeline.input("pointerdown").sessionExpired());
  }

  /** The poll, and the confirmUpdate the browser sends after applying the poll's response. */
  private Exchange pollAndConfirm(int minute) {
    Exchange poll = pipeline.poll();
    assertNull(poll.failure(), "minute " + minute);
    assertFalse(poll.sessionExpired(), "poll at minute " + minute + ": " + poll.body());
    int id = confirmIdOf(poll);
    return pipeline.uidl(gridCall("confirmUpdate", String.valueOf(id), 1));
  }

  /**
   * A push update from a background thread, as {@code ui.access(() -> grid.setItems(..))}
   * does, delivered to the client - the empty UIDL round trip stands in for the push channel
   * and is no activity either.
   */
  private int pushRefresh() {
    view.refresh();
    Exchange delivery = pipeline.uidl("");
    assertFalse(delivery.sessionExpired(), delivery.body());
    return confirmIdOf(delivery);
  }

  private static int confirmIdOf(Exchange exchange) {
    Matcher matcher = CONFIRM.matcher(exchange.body());
    assertTrue(matcher.find(), "the response must ask the client for confirmUpdate: " + exchange.body());
    return Integer.parseInt(matcher.group(1));
  }

  private String gridCall(String method, String args, int promise) {
    return "{\"type\":\"publishedEventHandler\",\"node\":" + view.grid.getElement().getNode().getId()
        + ",\"templateEventMethodName\":\"" + method + "\",\"templateEventMethodArgs\":[" + args
        + "],\"promise\":" + promise + "}";
  }

  private void assertIdleTimeout() {
    assertEquals(SessionExpired.REASON_IDLE_TIMEOUT, audit.single(SessionExpired.class).reason());
    assertTrue(subjects.currentSubject(String.class).isEmpty(), "the subject is dropped");
  }

  /** The second view of a kiosk dashboard that rotates between views. */
  @Route("sc018-kiosk")
  public static class KioskView extends Div {
    static final AtomicInteger SHOWN = new AtomicInteger();

    public KioskView() {
      SHOWN.incrementAndGet();
    }
  }

  /** The pattern {@code SessionManagementView} documents: a grid refreshed by every poll. */
  @Route("sc018-grid")
  public static class GridView extends Div {
    static final AtomicInteger REFRESHES = new AtomicInteger();
    static final AtomicInteger ACTIONS = new AtomicInteger();
    final Grid<String> grid = new Grid<>();

    public GridView() {
      grid.addColumn(s -> s).setHeader("session");
      grid.setItems(List.of("s-1", "s-2"));
      add(grid);
      getElement().addEventListener("privileged", event -> ACTIONS.incrementAndGet());
      UI.getCurrent().addPollListener(event -> refresh());
    }

    void refresh() {
      int n = REFRESHES.incrementAndGet();
      grid.setItems(List.of("s-1", "s-2", "s-" + (n + 2)));
    }
  }
}
