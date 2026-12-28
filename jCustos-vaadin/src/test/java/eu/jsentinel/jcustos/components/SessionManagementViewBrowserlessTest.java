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
package eu.jsentinel.jcustos.components;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.html.H1;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What an administrator sees in the session inventory: the layout of the view, the text of every
 * cell and the Revoke button of each row, driven through the rendered grid. No mocks: a real
 * {@link InMemorySessionStore}; the revoke callback is a plain lambda that records and edits the
 * store, as an application callback would. The translated texts come from Vaadin's own
 * {@code DefaultI18NProvider} over the test bundles under {@code vaadin-i18n/}.
 */
@DisplayName("SessionManagementView - rendered cells, headers, the Revoke button and translated texts")
class SessionManagementViewBrowserlessTest extends BrowserlessTest {

  private static final Instant CREATED = Instant.parse("2026-01-01T08:00:00Z");
  private static final Instant LAST_ACTIVE = Instant.parse("2026-01-01T09:30:15Z");
  private static final JCustosVersion VERSION = new JCustosVersion(7);

  /**
   * An English UI by default, so the English assertions do not depend on the JVM's default
   * locale; the translation tests set their own locale before they build the view.
   */
  @BeforeEach
  void englishUi() {
    UI.getCurrent().setLocale(Locale.ENGLISH);
    // SC019: the default scope is the signed-in administrator's tenant, here DEFAULT
    SubjectStores.subjectStore().setCurrentSubject("admin", String.class);
    // SC092: the two-argument constructor lists the sessions for a holder of admin:sessions only
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    FakeAuthorizationService<String> authz = new FakeAuthorizationService<>();
    authz.putPermissions("admin", Set.of(new PermissionName(SessionManagementView.PERMISSION)));
    JCustosServiceResolver.setAuthorizationService(authz);
  }

  @AfterEach
  void resetServices() {
    JCustosServiceResolver.resetAll();
  }

  private static SessionRecord record(String sid, String subject, SessionStatus status) {
    return new SessionRecord(new SessionId(sid), new SubjectId(subject), TenantId.DEFAULT,
        CREATED, LAST_ACTIVE, VERSION, status);
  }

  private static SessionManagementView attached(SessionManagementView view) {
    UI.getCurrent().add(view);
    return view;
  }

  private static VerticalLayout root(SessionManagementView view) {
    return assertInstanceOf(VerticalLayout.class, view.getChildren().findFirst().orElseThrow());
  }

  private static List<String> headers(
      com.vaadin.flow.component.grid.GridTester<Grid<SessionRecord>, SessionRecord> grid) {
    return IntStream.range(0, 8).mapToObj(grid::getHeaderCell).toList();
  }

  private static String title(SessionManagementView view) {
    return assertInstanceOf(H1.class, root(view).getChildren().toList().get(0)).getText();
  }

  private static String description(SessionManagementView view) {
    return assertInstanceOf(Paragraph.class, root(view).getChildren().toList().get(1)).getText();
  }

  private static int rowOf(com.vaadin.flow.component.grid.GridTester<Grid<SessionRecord>, SessionRecord> grid,
                           String sid) {
    return IntStream.range(0, grid.size())
        .filter(row -> grid.getRow(row).sessionId().value().equals(sid))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no row for " + sid));
  }

  @Test
  @DisplayName("the view shows the heading, the explanation and the grid, full size, under its CSS class")
  void layout() {
    SessionManagementView view = attached(
        new SessionManagementView(new InMemorySessionStore(), r -> { }));
    VerticalLayout root = root(view);

    assertTrue(root.hasClassName("session-management-view"));
    assertEquals("100%", root.getWidth());
    assertEquals("100%", root.getHeight());
    List<Component> children = root.getChildren().toList();
    assertEquals(4, children.size(), String.valueOf(children));
    assertEquals("Active Sessions", assertInstanceOf(H1.class, children.get(0)).getText());
    assertTrue(assertInstanceOf(Paragraph.class, children.get(1)).getText()
        .startsWith("Sessions of your tenant."));
    assertEquals(view.grid(), children.get(2));
    assertFalse(children.get(3).isVisible(), "the notice is shown only when needed (SC019)");
    assertEquals("100%", view.grid().getWidth());
    assertEquals("100%", view.grid().getHeight());
  }

  @Test
  @DisplayName("every cell shows the record: tenant, subject, the session reference (never the id), status, timestamps, version")
  void cellsShowTheRecord() {
    InMemorySessionStore store = new InMemorySessionStore();
    store.save(record("raw-session-id-1", "alice", SessionStatus.ACTIVE));
    SessionManagementView view = attached(new SessionManagementView(store, r -> { }));
    var grid = test(view.grid());

    assertEquals(1, grid.size());
    assertEquals(List.of("Tenant", "Subject", "Session id", "Status", "Created at",
            "Last activity", "Version", "Action"),
        IntStream.range(0, 8).mapToObj(grid::getHeaderCell).toList());
    assertEquals(TenantId.DEFAULT.value(), grid.getCellText(0, 0));
    assertEquals("alice", grid.getCellText(0, 1));
    String shown = grid.getCellText(0, 2);
    assertEquals(SessionRef.of("raw-session-id-1"), shown);
    assertNotEquals("raw-session-id-1", shown, "the raw session id must never be shown");
    assertEquals("ACTIVE", grid.getCellText(0, 3));
    assertEquals("2026-01-01T08:00:00Z", grid.getCellText(0, 4));
    assertEquals("2026-01-01T09:30:15Z", grid.getCellText(0, 5));
    assertEquals("7", grid.getCellText(0, 6));
  }

  @Test
  @DisplayName("Revoke: enabled and styled as a small error button on ACTIVE and EXPIRED rows, disabled on REVOKED rows")
  void revokeButtonPerStatus() {
    InMemorySessionStore store = new InMemorySessionStore();
    store.save(record("sid-active", "alice", SessionStatus.ACTIVE));
    store.save(record("sid-expired", "bob", SessionStatus.EXPIRED));
    store.save(record("sid-revoked", "carol", SessionStatus.REVOKED));
    SessionManagementView view = attached(new SessionManagementView(store, r -> { }));
    var grid = test(view.grid());

    Button active = (Button) grid.getCellComponent(rowOf(grid, "sid-active"), "action");
    Button expired = (Button) grid.getCellComponent(rowOf(grid, "sid-expired"), "action");
    Button revoked = (Button) grid.getCellComponent(rowOf(grid, "sid-revoked"), "action");

    assertEquals("Revoke", active.getText());
    assertTrue(active.isEnabled());
    assertTrue(expired.isEnabled(), "an EXPIRED row may still stand for a live session");
    assertFalse(revoked.isEnabled(), "a REVOKED row must not be revoked twice");
    assertTrue(active.getThemeNames().containsAll(List.of("error", "small")),
        String.valueOf(active.getThemeNames()));
  }

  @Test
  @DisplayName("clicking Revoke hands exactly that record to the callback and refreshes the grid")
  void clickRevokesAndRefreshes() {
    InMemorySessionStore store = new InMemorySessionStore();
    store.save(record("sid-1", "alice", SessionStatus.ACTIVE));
    store.save(record("sid-2", "bob", SessionStatus.ACTIVE));
    List<SessionRecord> revoked = new ArrayList<>();
    SessionManagementView view = attached(new SessionManagementView(store, r -> {
      revoked.add(r);
      store.delete(r.sessionId());
    }));
    var grid = test(view.grid());

    test((Button) grid.getCellComponent(rowOf(grid, "sid-2"), "action")).click();

    assertEquals(1, revoked.size());
    assertEquals("sid-2", revoked.getFirst().sessionId().value());
    assertEquals(1, grid.size(), "the grid re-read the store after the click");
    assertEquals("sid-1", grid.getRow(0).sessionId().value());
  }

  @Test
  @DisplayName("SB71: a session in use for more than an idle timeout stays ACTIVE in the inventory over a sweeping store, unaudited")
  void sweepingStoreShowsALiveSessionAsActive() {
    Instant login = Instant.parse("2026-12-01T08:00:00Z");
    MutableClock clock = new MutableClock(login);
    RingBufferAuditSink ring = new RingBufferAuditSink();
    CompositeAuditService audit = new CompositeAuditService(ring);
    InMemorySessionStore inner = new InMemorySessionStore();
    SweepingSessionStore store = new SweepingSessionStore(inner,
        new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults("/login"), clock, audit),
        Duration.ofDays(30), clock, audit);
    new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock)
        .register(new SubjectId("alice"), "sid-alice");
    SessionManagementView view = attached(new SessionManagementView(store, r -> { }));
    var grid = test(view.grid());

    // the administrator reloads the inventory every ten minutes while alice keeps working
    for (int minutes = 10; minutes <= 40; minutes += 10) {
      clock.now = login.plus(Duration.ofMinutes(minutes));
      view.refresh();
      assertEquals("ACTIVE", grid.getCellText(rowOf(grid, "sid-alice"), 3),
          "after " + minutes + " minutes the live session must not read EXPIRED");
    }
    assertEquals(SessionStatus.ACTIVE,
        inner.findById(new SessionId("sid-alice")).orElseThrow().status());
    assertTrue(ring.query(AuditQuery.ofType(SessionExpired.class)).isEmpty(),
        "no false SessionExpired(IdleTimeout) in the audit trail");
  }

  @Test
  @DisplayName("ER45: German UI - heading, explanation, column headers, status names and the Revoke caption come from the translations")
  void textsInGerman() {
    UI.getCurrent().setLocale(Locale.GERMAN);
    InMemorySessionStore store = new InMemorySessionStore();
    store.save(record("sid-active", "alice", SessionStatus.ACTIVE));
    store.save(record("sid-expired", "bob", SessionStatus.EXPIRED));
    store.save(record("sid-revoked", "carol", SessionStatus.REVOKED));
    SessionManagementView view = attached(new SessionManagementView(store, r -> { }));
    var grid = test(view.grid());

    assertEquals("Aktive Sitzungen", title(view));
    assertEquals("Sitzungen Ihres Mandanten.", description(view));
    assertEquals(List.of("Mandant", "Subjekt", "Sitzungsreferenz", "Status", "Erstellt am",
        "Letzte Aktivität", "Version", "Aktion"), headers(grid));
    assertEquals("Aktiv", grid.getCellText(rowOf(grid, "sid-active"), 3));
    assertEquals("Abgelaufen", grid.getCellText(rowOf(grid, "sid-expired"), 3));
    assertEquals("Widerrufen", grid.getCellText(rowOf(grid, "sid-revoked"), 3));
    Button revoke = (Button) grid.getCellComponent(rowOf(grid, "sid-active"), "action");
    assertEquals("Widerrufen", revoke.getText());
    assertEquals(SessionRef.of("sid-active"), grid.getCellText(rowOf(grid, "sid-active"), 2),
        "the translation changes the header, never the reference shown in place of the id");
  }

  @Test
  @DisplayName("ER45: a key without a translation keeps its English text while the translated keys are shown")
  void missingKeysFallBackToEnglish() {
    UI.getCurrent().setLocale(Locale.FRENCH);
    InMemorySessionStore store = new InMemorySessionStore();
    store.save(record("sid-active", "alice", SessionStatus.ACTIVE));
    SessionManagementView view = attached(new SessionManagementView(store, r -> { }));
    var grid = test(view.grid());

    assertEquals("Sessions actives", title(view));
    assertEquals("Révoquer",
        ((Button) grid.getCellComponent(rowOf(grid, "sid-active"), "action")).getText());
    assertTrue(description(view).startsWith("Sessions of your tenant."));
    assertEquals(List.of("Tenant", "Subject", "Session id", "Status", "Created at",
        "Last activity", "Version", "Action"), headers(grid));
    assertEquals("ACTIVE", grid.getCellText(0, 3));
  }

  @Test
  @DisplayName("ER45: the texts follow UI.setLocale after the view is shown")
  void textsFollowALocaleChange() {
    InMemorySessionStore store = new InMemorySessionStore();
    store.save(record("sid-active", "alice", SessionStatus.ACTIVE));
    SessionManagementView view = attached(new SessionManagementView(store, r -> { }));
    var grid = test(view.grid());
    assertEquals("Active Sessions", title(view));
    assertEquals("ACTIVE", grid.getCellText(0, 3));

    UI.getCurrent().setLocale(Locale.GERMAN);

    assertEquals("Aktive Sitzungen", title(view));
    assertEquals("Sitzungen Ihres Mandanten.", description(view));
    assertEquals("Mandant", grid.getHeaderCell(0));
    assertEquals("Aktion", grid.getHeaderCell(7));
    assertEquals("Aktiv", grid.getCellText(0, 3));
    assertEquals("Widerrufen", ((Button) grid.getCellComponent(0, "action")).getText());

    UI.getCurrent().setLocale(Locale.ENGLISH);

    assertEquals("Active Sessions", title(view));
    assertEquals("Tenant", grid.getHeaderCell(0));
    assertEquals("Revoke", ((Button) grid.getCellComponent(0, "action")).getText());
  }

  @Test
  @DisplayName("ER45: the translation keys are the documented jcustos.sessions.* names")
  void documentedKeys() {
    assertEquals("jcustos.sessions.title", SessionManagementView.KEY_TITLE);
    assertEquals("jcustos.sessions.description", SessionManagementView.KEY_DESCRIPTION);
    assertEquals("jcustos.sessions.column.tenant", SessionManagementView.KEY_COLUMN_TENANT);
    assertEquals("jcustos.sessions.column.subject", SessionManagementView.KEY_COLUMN_SUBJECT);
    assertEquals("jcustos.sessions.column.session-id", SessionManagementView.KEY_COLUMN_SESSION_ID);
    assertEquals("jcustos.sessions.column.status", SessionManagementView.KEY_COLUMN_STATUS);
    assertEquals("jcustos.sessions.column.created-at", SessionManagementView.KEY_COLUMN_CREATED_AT);
    assertEquals("jcustos.sessions.column.last-activity",
        SessionManagementView.KEY_COLUMN_LAST_ACTIVITY);
    assertEquals("jcustos.sessions.column.version", SessionManagementView.KEY_COLUMN_VERSION);
    assertEquals("jcustos.sessions.column.action", SessionManagementView.KEY_COLUMN_ACTION);
    assertEquals("jcustos.sessions.revoke", SessionManagementView.KEY_REVOKE);
    assertEquals("jcustos.sessions.status.", SessionManagementView.KEY_STATUS_PREFIX);
    assertEquals("jcustos.sessions.description.tenant", SessionManagementView.KEY_DESCRIPTION_TENANT);
    assertEquals("jcustos.sessions.tenant-unresolved", SessionManagementView.KEY_TENANT_UNRESOLVED);
    assertEquals("jcustos.sessions.truncated", SessionManagementView.KEY_TRUNCATED);
  }

  private static final class MutableClock extends Clock {
    Instant now;

    MutableClock(Instant now) {
      this.now = now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
