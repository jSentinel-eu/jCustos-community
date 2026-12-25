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

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.session.SessionRecord;
import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.html.H1;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;

import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Consumer;

import static java.util.Objects.requireNonNull;

/**
 * Reusable session-management UI for security administrators.
 * <p>
 * Renders every persisted {@link SessionRecord} from the supplied
 * {@link SessionStore} as a {@link Grid} row showing tenant,
 * subject, the {@link SessionRef reference} of the session id (never
 * the id itself, JS-SEC-117), status, created-at, last-activity-at, and
 * the security version snapshot. Each row carries a Revoke button;
 * clicking it invokes the supplied revoke callback.
 *
 * <p><strong>What Revoke does (JS-SEC-131, CWE-613).</strong> The view
 * only calls the callback; whether the session ends is the callback's
 * business. Use {@code VaadinSessionRevocation::revoke}: it marks the
 * record {@code REVOKED} in the store registered with
 * {@code VaadinSessionRevocation.useSessionStore(...)}, ends the live
 * session on this node at once and lets every other node refuse the
 * session on its next request - also on its first. The row stays in the
 * grid with the status {@code REVOKED} until the store's retention
 * removes it. A callback that only edits the store ends
 * nothing unless that store is registered there. Do <em>not</em> wire
 * {@code LogoutService.logout(subjectId, CurrentSession)}: "current
 * session" is the session of whoever clicks, so it logs the administrator
 * out and audits the logout under the target's subject id.
 *
 * <p>Apps integrate by subclassing, annotating with
 * {@code @Route(...)} and the desired permission annotation:
 * <pre>{@code
 *   @Route("admin/sessions")
 *   @RequiresPermission("admin:sessions")
 *   public class AdminSessionsView extends SessionManagementView {
 *     public AdminSessionsView() {
 *       super(MyServices.sessionStore(), VaadinSessionRevocation::revoke);
 *     }
 *   }
 * }</pre>
 *
 * <p>The view does not subscribe to live updates — the grid
 * snapshots the store on construction and on every
 * {@link #refresh()} call. Apps that want auto-refresh can wire a
 * polling timer via {@code UI.setPollInterval(...)} and call
 * {@code refresh()} from a {@code PollEvent} listener.
 *
 * <p><strong>Who may revoke (JS-SEC-068, CWE-306).</strong> A hidden
 * or disabled button is not a security boundary: the Revoke handler
 * runs on the server for whoever reached the view. The three-argument
 * constructor therefore takes a {@link Requirement}; when it is
 * non-empty the handler re-checks the current subject against it
 * before touching the store and audits a refused attempt as
 * {@code AccessDenied}. The two-argument constructor keeps the
 * requirement empty — use it only from a route that carries its own
 * security annotation, as in the example above.
 *
 * <p><strong>Texts (since 00.87.00).</strong> Every text of the view - the
 * heading, the explanation, the column headers, the caption of the Revoke
 * button and the status names - comes from the application's
 * {@code I18NProvider}, for example
 * {@code vaadin-i18n/translations_de.properties}, under the {@code KEY_*}
 * constants of this class; a key without a translation shows the English
 * text named in the constant's documentation, which is the text the view
 * showed before 00.87.00. The texts follow {@code UI.setLocale}. Cell
 * values other than the status - tenant, subject, session reference,
 * timestamps, version - are data and are not translated.
 */
@ExperimentalJCustosApi
public class SessionManagementView extends Composite<VerticalLayout> implements HasLogger {

  private static final DateTimeFormatter TIMESTAMP_FORMAT = DateTimeFormatter.ISO_INSTANT;

  /** Resource name the revoke guard audits under. */
  static final String AUDIT_ROUTE = "session-management";
  /** Audit reason when the revoke guard refuses. */
  static final String REASON_REQUIREMENT_NOT_MET = "session-management:requirement-not-met";

  /**
   * Translation key of the heading; fallback "Active Sessions".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_TITLE = "jcustos.sessions.title";
  /**
   * Translation key of the explanation below the heading; fallback the English paragraph that
   * begins "Inventory of every persisted session.".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_DESCRIPTION = "jcustos.sessions.description";
  /**
   * Translation key of the tenant column header; fallback "Tenant".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_TENANT = "jcustos.sessions.column.tenant";
  /**
   * Translation key of the subject column header; fallback "Subject".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_SUBJECT = "jcustos.sessions.column.subject";
  /**
   * Translation key of the session-reference column header; fallback "Session id". The column
   * shows the {@link SessionRef reference}, never the session id itself, whatever the header says.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_SESSION_ID = "jcustos.sessions.column.session-id";
  /**
   * Translation key of the status column header; fallback "Status".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_STATUS = "jcustos.sessions.column.status";
  /**
   * Translation key of the created-at column header; fallback "Created at".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_CREATED_AT = "jcustos.sessions.column.created-at";
  /**
   * Translation key of the last-activity column header; fallback "Last activity".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_LAST_ACTIVITY = "jcustos.sessions.column.last-activity";
  /**
   * Translation key of the security-version column header; fallback "Version".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_VERSION = "jcustos.sessions.column.version";
  /**
   * Translation key of the action column header; fallback "Action".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_COLUMN_ACTION = "jcustos.sessions.column.action";
  /**
   * Translation key of the caption of the Revoke button; fallback "Revoke".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_REVOKE = "jcustos.sessions.revoke";
  /**
   * Prefix of the translation keys of the status names in the status column, followed by the
   * lower-case name of the {@link SessionStatus}: {@code jcustos.sessions.status.active},
   * {@code .expired}, {@code .revoked}; fallbacks the constant names "ACTIVE", "EXPIRED" and
   * "REVOKED".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_STATUS_PREFIX = "jcustos.sessions.status.";

  private static final String FALLBACK_TITLE = "Active Sessions";
  // JS-SEC-131 (CWE-613): the text promises only what the view itself guarantees - it hands
  // the session to the revoke handler; the handler ends it.
  private static final String FALLBACK_DESCRIPTION =
      "Inventory of every persisted session. Revoke hands the selected session to the "
          + "configured revoke handler. The handler of the session-management route ends "
          + "the session at once on this server and on its next request on any other.";
  private static final String FALLBACK_COLUMN_TENANT = "Tenant";
  private static final String FALLBACK_COLUMN_SUBJECT = "Subject";
  private static final String FALLBACK_COLUMN_SESSION_ID = "Session id";
  private static final String FALLBACK_COLUMN_STATUS = "Status";
  private static final String FALLBACK_COLUMN_CREATED_AT = "Created at";
  private static final String FALLBACK_COLUMN_LAST_ACTIVITY = "Last activity";
  private static final String FALLBACK_COLUMN_VERSION = "Version";
  private static final String FALLBACK_COLUMN_ACTION = "Action";
  private static final String FALLBACK_REVOKE = "Revoke";

  private final SessionStore sessionStore;
  private final Consumer<SessionRecord> revoke;
  private final Requirement requirement;
  private final Grid<SessionRecord> grid;
  private final Title title = new Title();
  private final Paragraph description = new Paragraph();
  private Grid.Column<SessionRecord> tenantColumn;
  private Grid.Column<SessionRecord> subjectColumn;
  private Grid.Column<SessionRecord> sessionIdColumn;
  private Grid.Column<SessionRecord> statusColumn;
  private Grid.Column<SessionRecord> createdAtColumn;
  private Grid.Column<SessionRecord> lastActivityColumn;
  private Grid.Column<SessionRecord> versionColumn;
  private Grid.Column<SessionRecord> actionColumn;

  /**
   * Creates a view without a view-level revoke guard. Protect the
   * route with a security annotation.
   *
   * @param sessionStore source of session records; non-null
   * @param revoke       callback invoked when an admin clicks
   *                     Revoke on a row; non-null. Use
   *                     {@code VaadinSessionRevocation::revoke} to end
   *                     the session; a callback that only deletes the
   *                     record leaves the live session running
   *                     (JS-SEC-131)
   */
  public SessionManagementView(SessionStore sessionStore,
                               Consumer<SessionRecord> revoke) {
    this(sessionStore, revoke, Requirement.none());
  }

  /**
   * Creates a view whose Revoke handler re-checks {@code requirement}
   * against the current subject before it revokes (JS-SEC-068).
   *
   * @param sessionStore source of session records; non-null
   * @param revoke       callback invoked when an admitted admin clicks
   *                     Revoke on a row; non-null
   * @param requirement  roles and permissions a subject must hold to
   *                     revoke; non-null, {@link Requirement#none()}
   *                     disables the guard
   * @since 00.84.00
   */
  public SessionManagementView(SessionStore sessionStore,
                               Consumer<SessionRecord> revoke,
                               Requirement requirement) {
    this.sessionStore = requireNonNull(sessionStore, "sessionStore must not be null");
    this.revoke = requireNonNull(revoke, "revoke must not be null");
    this.requirement = requireNonNull(requirement, "requirement must not be null");
    this.grid = buildGrid();

    VerticalLayout root = getContent();
    root.addClassName("session-management-view");
    root.setSizeFull();
    root.add(title, description);
    root.add(grid);
    applyTexts();

    refresh();
  }

  /**
   * Sets the heading, the explanation and the column headers from the application's
   * translations, with the English fallback where there is none. Runs at construction and
   * whenever the heading learns of a locale - on attach and on {@code UI.setLocale}.
   */
  private void applyTexts() {
    title.setText(tr(KEY_TITLE, FALLBACK_TITLE));
    description.setText(tr(KEY_DESCRIPTION, FALLBACK_DESCRIPTION));
    tenantColumn.setHeader(tr(KEY_COLUMN_TENANT, FALLBACK_COLUMN_TENANT));
    subjectColumn.setHeader(tr(KEY_COLUMN_SUBJECT, FALLBACK_COLUMN_SUBJECT));
    sessionIdColumn.setHeader(tr(KEY_COLUMN_SESSION_ID, FALLBACK_COLUMN_SESSION_ID));
    statusColumn.setHeader(tr(KEY_COLUMN_STATUS, FALLBACK_COLUMN_STATUS));
    createdAtColumn.setHeader(tr(KEY_COLUMN_CREATED_AT, FALLBACK_COLUMN_CREATED_AT));
    lastActivityColumn.setHeader(tr(KEY_COLUMN_LAST_ACTIVITY, FALLBACK_COLUMN_LAST_ACTIVITY));
    versionColumn.setHeader(tr(KEY_COLUMN_VERSION, FALLBACK_COLUMN_VERSION));
    actionColumn.setHeader(tr(KEY_COLUMN_ACTION, FALLBACK_COLUMN_ACTION));
  }

  private String tr(String key, String fallback) {
    return VaadinTranslations.tr(this, key, fallback);
  }

  /**
   * The heading. It carries the locale hook, so that the public view type does not gain
   * {@link LocaleChangeObserver} - a subclass that implements it keeps its own. Besides the
   * headers it re-sends the rows, so the status names and the Revoke captions follow the
   * locale too.
   */
  private final class Title extends H1 implements LocaleChangeObserver {
    @Override
    public void localeChange(LocaleChangeEvent event) {
      applyTexts();
      grid.getDataCommunicator().reset();
    }
  }

  /**
   * @param status a session status
   * @return its name in the UI's language; the constant name where there is no translation
   */
  final String statusName(SessionStatus status) {
    requireNonNull(status, "status must not be null");
    return tr(KEY_STATUS_PREFIX + status.name().toLowerCase(Locale.ROOT), status.name());
  }

  private Grid<SessionRecord> buildGrid() {
    Grid<SessionRecord> g = new Grid<>(SessionRecord.class, false);
    g.setSizeFull();
    tenantColumn = g.addColumn(r -> r.tenant().value()).setWidth("8em").setFlexGrow(0);
    subjectColumn = g.addColumn(r -> r.subjectId().value()).setAutoWidth(true);
    // JS-SEC-117 (CWE-522): the reference, never the session cookie - also for a store that
    // holds raw ids. SessionRef.of returns a reference unchanged.
    sessionIdColumn = g.addColumn(r -> SessionRef.of(r.sessionId().value())).setAutoWidth(true);
    statusColumn = g.addColumn(r -> statusName(r.status())).setWidth("8em").setFlexGrow(0);
    createdAtColumn = g.addColumn(r -> TIMESTAMP_FORMAT.format(r.createdAt()))
        .setAutoWidth(true);
    lastActivityColumn = g.addColumn(r -> TIMESTAMP_FORMAT.format(r.lastActivityAt()))
        .setAutoWidth(true);
    versionColumn = g.addColumn(r -> Long.toString(r.securityVersionAtLogin().value()))
        .setWidth("6em").setFlexGrow(0);
    actionColumn = g.addComponentColumn(record -> {
      Button revokeBtn = new Button(tr(KEY_REVOKE, FALLBACK_REVOKE), e -> {
        revokeIfAllowed(record);
        refresh();
      });
      revokeBtn.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_SMALL);
      // already-revoked rows: keep the button but disable it so the admin sees what
      // happened to the record without being able to double-revoke. JS-SEC-131: an
      // EXPIRED row stays revocable - a store with the idle opt-in derives that status
      // from the record's own lastActivityAt (SB71), so the session behind it may still
      // be live.
      if (record.status() == SessionStatus.REVOKED) {
        revokeBtn.setEnabled(false);
      }
      return revokeBtn;
    }).setKey("action").setWidth("9em").setFlexGrow(0);
    return g;
  }

  /**
   * Revokes {@code record} if the current subject satisfies the
   * requirement this view was constructed with. An empty requirement
   * admits every caller — the route's own security annotation is then
   * the boundary. A refused attempt is audited as {@code AccessDenied}
   * and leaves the store untouched (JS-SEC-068, CWE-306).
   *
   * @param record the session to revoke
   * @return {@code true} when the revoke callback ran
   */
  final boolean revokeIfAllowed(SessionRecord record) {
    requireNonNull(record, "record must not be null");
    if (!requirement.isEmpty()) {
      Optional<SecuredVisibility.JCustosView> view = SecuredVisibility.currentJCustosView();
      boolean allowed = view
          .map(v -> SecuredVisibility.isAllowed(requirement, v.roles(), v.permissions()))
          .orElse(false);
      if (!allowed) {
        auditRefusedRevoke();
        return false;
      }
    }
    revoke.accept(record);
    return true;
  }

  private void auditRefusedRevoke() {
    try {
      JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
      sink.publish(new AccessDenied(
          Instant.now(Clock.systemUTC()), null, AUDIT_ROUTE, REASON_REQUIREMENT_NOT_MET));
    } catch (RuntimeException auditFailure) {
      logger().warn("session-management: AccessDenied audit for a refused revoke failed: {}",
          auditFailure.toString());
    }
  }

  /** @return the requirement the Revoke guard enforces; empty when none */
  public final Requirement requirement() {
    return requirement;
  }

  /**
   * Re-reads {@link SessionStore#findAll()} and rebinds the grid.
   * Apps call this after a known mutation (e.g. from an external
   * audit event) to keep the view current.
   */
  public final void refresh() {
    grid.setItems(sessionStore.findAll());
  }

  /** @return the grid the view renders — exposed for tests */
  public final Grid<SessionRecord> grid() {
    return grid;
  }

  /** @return the SessionStore the view was constructed with */
  public final SessionStore sessionStore() {
    return sessionStore;
  }
}
