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
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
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
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Consumer;

import static java.util.Objects.requireNonNull;

/**
 * Reusable session-management UI for security administrators.
 * <p>
 * Renders the persisted {@link SessionRecord}s of its
 * {@link SessionManagementScope scope} from the supplied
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
 * <p><strong>Whose sessions (SC019, CWE-639, since 00.87.00).</strong> Every
 * constructor without a {@link SessionManagementScope} limits the view to
 * {@link SessionManagementScope#currentTenant()}: the grid lists
 * {@link SessionStore#findByTenant(TenantId)} of the signed-in
 * administrator's tenant, and {@link #revokeIfAllowed(SessionRecord)}
 * re-reads the record from the store and refuses one of another tenant. When
 * no tenant can be resolved the grid stays empty, a notice says so and every
 * revoke is refused. An operator view that manages every tenant passes
 * {@link SessionManagementScope#allTenants()} to the four-argument
 * constructor. Until 00.86.00 every view listed and revoked the sessions of
 * every tenant. The grid lists the {@code ACTIVE} records first, then the
 * {@code EXPIRED} and last the {@code REVOKED} ones, each group newest first
 * ({@link #LISTING_ORDER}), and at most {@link #MAX_LISTED_SESSIONS} of them; a
 * notice says when more exist. The live sessions an administrator has to revoke
 * during an incident therefore stay listed when terminal records within the
 * store's retention fill the rest.
 *
 * <p>Apps integrate by subclassing, annotating with
 * {@code @Route(...)} and the desired permission annotation:
 * <pre>{@code
 *   @Route("admin/sessions")
 *   @RequiresPermission(SessionManagementView.PERMISSION)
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
 * {@code refresh()} from a {@code PollEvent} listener. Such a refresh does
 * not extend the administrator's session (SC018, CWE-613, since 00.87.00):
 * neither the poll nor the {@code confirmUpdate} acknowledgement the grid
 * sends after every refresh counts as activity, so an unattended view still
 * runs into the idle timeout of the {@code SessionPolicy}. Until 00.86.00
 * the acknowledgement did count, and a self-refreshing view kept the session
 * alive until its absolute lifetime.
 *
 * <p><strong>Who may see and revoke (JS-SEC-068, CWE-306; since 00.87.00
 * SC092, CWE-862, CWE-1188).</strong> A hidden or disabled button is not a
 * security boundary: the Revoke handler runs on the server for whoever
 * reached the view. The view therefore checks a {@link Requirement}
 * itself, before it lists the sessions and before every revoke, and
 * audits a refusal as {@code AccessDenied}; a refused listing leaves the
 * grid empty, shows a notice and is audited once per view
 * ({@code session-management:requirement-not-met target=listing}). The
 * two-argument constructor uses {@link #DEFAULT_REQUIREMENT}, the
 * permission {@value #PERMISSION}, so that a subclass whose route lacks
 * its own security annotation still shows nothing and revokes nothing
 * for a visitor without the permission. The class itself carries
 * {@code @RequiresPermission(SessionManagementView.PERMISSION)}, which a
 * subclass without a restriction of its own inherits for the navigation;
 * a subclass that declares its own restriction - such as
 * {@code SessionManagementRoute} with {@code @ProtectedBy} - keeps it.
 * Until 00.86.00 the two-argument constructor kept the requirement empty
 * and the listing was never checked. Passing {@link Requirement#none()}
 * to a constructor with a requirement switches the view's own check off;
 * do that only behind a route whose own security annotation is the
 * boundary.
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
@RequiresPermission(SessionManagementView.PERMISSION)
public class SessionManagementView extends Composite<VerticalLayout> implements HasLogger {

  /**
   * The permission the two-argument constructor requires (SC092), {@value}: the permission the
   * demos, the {@code jcustos-vaadin} skill template and the class annotation use.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String PERMISSION = "admin:sessions";

  /**
   * The requirement of the two-argument constructor (SC092): the permission {@value #PERMISSION},
   * checked for the listing and for every revoke.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Requirement DEFAULT_REQUIREMENT =
      Requirement.permission(new PermissionName(PERMISSION));

  /** SC092: the target a refused listing is audited with, {@code <reason> target=listing}. */
  static final String LISTING_TARGET = "listing";

  private static final DateTimeFormatter TIMESTAMP_FORMAT = DateTimeFormatter.ISO_INSTANT;

  /** Resource name the revoke guard audits under. */
  static final String AUDIT_ROUTE = "session-management";

  /**
   * Publishes the {@code AccessDenied} of a refused revocation (SC088, since 00.87.00): a failing
   * audit sink is reported as {@code audit/sink-failure}, never propagated. Static, as the view
   * is serialisable and the publisher is not.
   */
  private static final SafeAuditPublisher AUDIT =
      new SafeAuditPublisher(SessionManagementView.class);

  /** Audit reason when the revoke guard refuses. */
  static final String REASON_REQUIREMENT_NOT_MET = "session-management:requirement-not-met";

  /**
   * Audit reason when a revoke is refused because the stored record is missing, belongs to
   * another tenant than the administrator's, or no tenant can be resolved (SC019).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_TENANT_MISMATCH = "session-management:tenant-mismatch";

  /**
   * Reason a tenant-scoped view or route is refused when the administrator's tenant cannot be
   * resolved (SC019); the {@code /session-management} route of {@code jCustos-dx-vaadin}
   * forbids the navigation with it.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_TENANT_UNRESOLVED = "session-management:tenant-unresolved";

  /**
   * The most records the grid lists (SC019), in {@link #LISTING_ORDER}; as
   * {@code LockoutManagementView} limits its list.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_LISTED_SESSIONS = 500;

  /**
   * The order of the grid (SC019), applied before {@link #MAX_LISTED_SESSIONS} cuts the list:
   * {@code ACTIVE} first, then {@code EXPIRED} (still revocable, the session behind it may be
   * live), then {@code REVOKED}; within each status the newest {@code createdAt} first, the
   * session id as tie-breaker. A store lists in insertion order - the oldest first - and keeps
   * terminal records for its retention, so cutting that order would hide the newest live
   * sessions once a tenant holds more than {@link #MAX_LISTED_SESSIONS} records.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Comparator<SessionRecord> LISTING_ORDER =
      Comparator.comparingInt((SessionRecord r) -> statusRank(r.status()))
          .thenComparing(SessionRecord::createdAt, Comparator.reverseOrder())
          .thenComparing(r -> r.sessionId().value());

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
   * Translation key of the explanation below the heading of a view limited to the
   * administrator's tenant (SC019) - the default scope; fallback the English paragraph that
   * begins "Sessions of your tenant.". {@link #KEY_DESCRIPTION} is the explanation of a view
   * over every tenant.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_DESCRIPTION_TENANT = "jcustos.sessions.description.tenant";
  /**
   * Translation key of the notice of a tenant-scoped view whose tenant cannot be resolved
   * (SC019); fallback "Your tenant could not be determined, so no sessions are listed.".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_TENANT_UNRESOLVED = "jcustos.sessions.tenant-unresolved";
  /**
   * Translation key of the notice of a view whose requirement the current subject does not meet
   * (SC092), in place of the grid's rows; fallback "You lack the permission to see the
   * sessions.".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_LISTING_REFUSED = "jcustos.sessions.listing-refused";
  /**
   * Translation key of the notice shown when more records exist than the grid lists (SC019);
   * one parameter, {@link #MAX_LISTED_SESSIONS}; fallback "Only {0} sessions are listed: the
   * active ones first, the newest first.".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_TRUNCATED = "jcustos.sessions.truncated";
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
  private static final String REVOKE_EXPLANATION = " Revoke hands the selected session to the "
      + "configured revoke handler. The handler of the session-management route ends "
      + "the session at once on this server and on its next request on any other.";
  private static final String FALLBACK_DESCRIPTION =
      "Inventory of every persisted session of every tenant." + REVOKE_EXPLANATION;
  private static final String FALLBACK_DESCRIPTION_TENANT =
      "Sessions of your tenant." + REVOKE_EXPLANATION;
  private static final String FALLBACK_TENANT_UNRESOLVED =
      "Your tenant could not be determined, so no sessions are listed.";
  private static final String FALLBACK_LISTING_REFUSED =
      "You lack the permission to see the sessions.";
  private static final String FALLBACK_TRUNCATED =
      "Only {0} sessions are listed: the active ones first, the newest first.";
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
  private final SessionManagementScope scope;
  private final Grid<SessionRecord> grid;
  private final Title title = new Title();
  private final Paragraph description = new Paragraph();
  private final Paragraph notice = new Paragraph();
  private Notice shownNotice = Notice.NONE;
  /** SC092: the refused listing of this view has been audited; once per view. */
  private boolean listingRefusalAudited;
  private Grid.Column<SessionRecord> tenantColumn;
  private Grid.Column<SessionRecord> subjectColumn;
  private Grid.Column<SessionRecord> sessionIdColumn;
  private Grid.Column<SessionRecord> statusColumn;
  private Grid.Column<SessionRecord> createdAtColumn;
  private Grid.Column<SessionRecord> lastActivityColumn;
  private Grid.Column<SessionRecord> versionColumn;
  private Grid.Column<SessionRecord> actionColumn;

  /**
   * Creates a view whose listing and revokes need the permission
   * {@value #PERMISSION} of the current subject ({@link #DEFAULT_REQUIREMENT},
   * SC092; until 00.86.00 no view-level check), limited to the
   * administrator's tenant ({@link SessionManagementScope#currentTenant()},
   * since 00.87.00). Protect the route with
   * {@code @RequiresPermission(SessionManagementView.PERMISSION)} all the same.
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
    this(sessionStore, revoke, DEFAULT_REQUIREMENT);
  }

  /**
   * Creates a view that checks {@code requirement} against the current
   * subject before it lists the sessions (SC092) and before every revoke
   * (JS-SEC-068), limited to
   * the administrator's tenant ({@link SessionManagementScope#currentTenant()},
   * since 00.87.00).
   *
   * @param sessionStore source of session records; non-null
   * @param revoke       callback invoked when an admitted admin clicks
   *                     Revoke on a row; non-null
   * @param requirement  roles and permissions a subject must hold to
   *                     see and revoke the sessions; non-null.
   *                     {@link Requirement#none()} disables the view's own
   *                     check - allowed only behind a route whose own
   *                     security annotation is the boundary
   * @since 00.84.00
   */
  public SessionManagementView(SessionStore sessionStore,
                               Consumer<SessionRecord> revoke,
                               Requirement requirement) {
    this(sessionStore, revoke, requirement, SessionManagementScope.currentTenant());
  }

  /**
   * Creates a view over the sessions of {@code scope} that checks
   * {@code requirement} before it lists them (SC092) and
   * {@code requirement} and the tenant of the stored record before it
   * revokes (JS-SEC-068, SC019).
   *
   * @param sessionStore source of session records; non-null
   * @param revoke       callback invoked when an admitted admin clicks
   *                     Revoke on a row of the scope; non-null. In a tenant
   *                     scope it receives the record as stored, not the
   *                     grid's copy
   * @param requirement  roles and permissions a subject must hold to
   *                     see and revoke the sessions; non-null,
   *                     {@link Requirement#none()} disables the view's own
   *                     role check - allowed only behind a route whose own
   *                     security annotation is the boundary - never the
   *                     tenant check
   * @param scope        whose sessions the view lists and may revoke;
   *                     non-null
   * @since 00.87.00 (experimental, as the view)
   */
  public SessionManagementView(SessionStore sessionStore,
                               Consumer<SessionRecord> revoke,
                               Requirement requirement,
                               SessionManagementScope scope) {
    this.sessionStore = requireNonNull(sessionStore, "sessionStore must not be null");
    this.revoke = requireNonNull(revoke, "revoke must not be null");
    this.requirement = requireNonNull(requirement, "requirement must not be null");
    this.scope = requireNonNull(scope, "scope must not be null");
    this.grid = buildGrid();

    VerticalLayout root = getContent();
    root.addClassName("session-management-view");
    root.setSizeFull();
    root.add(title, description);
    root.add(grid);
    notice.addClassName("session-management-notice");
    notice.setVisible(false);
    root.add(notice);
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
    description.setText(scope.isAllTenants()
        ? tr(KEY_DESCRIPTION, FALLBACK_DESCRIPTION)
        : tr(KEY_DESCRIPTION_TENANT, FALLBACK_DESCRIPTION_TENANT));
    applyNotice();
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

  /** The notice below the grid, if any. */
  private enum Notice { NONE, LISTING_REFUSED, TENANT_UNRESOLVED, TRUNCATED }

  private void applyNotice() {
    notice.setText(switch (shownNotice) {
      case NONE -> "";
      case LISTING_REFUSED -> tr(KEY_LISTING_REFUSED, FALLBACK_LISTING_REFUSED);
      case TENANT_UNRESOLVED -> tr(KEY_TENANT_UNRESOLVED, FALLBACK_TENANT_UNRESOLVED);
      case TRUNCATED -> VaadinTranslations.tr(this, KEY_TRUNCATED, FALLBACK_TRUNCATED,
          MAX_LISTED_SESSIONS);
    });
    notice.setVisible(shownNotice != Notice.NONE);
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
   * requirement this view was constructed with ({@link #DEFAULT_REQUIREMENT}
   * for the two-argument constructor). An empty requirement admits every
   * caller — the route's own security annotation is then the boundary. A refused attempt is audited as {@code AccessDenied}
   * and leaves the store untouched (JS-SEC-068, CWE-306). Since 00.87.00
   * (SL216) the event names the acting subject, as far as it can be
   * resolved, and its reason carries the reference of the target session:
   * {@code session-management:requirement-not-met target=<SessionRef>} or
   * {@code session-management:tenant-mismatch target=<SessionRef>}.
   *
   * @param record the session to revoke
   * @return {@code true} when the revoke callback ran
   */
  final boolean revokeIfAllowed(SessionRecord record) {
    requireNonNull(record, "record must not be null");
    if (!permitted()) {
      auditRefusedRevoke(REASON_REQUIREMENT_NOT_MET, record);
      return false;
    }
    if (scope.isAllTenants()) {
      revoke.accept(record);
      return true;
    }
    // SC019 (CWE-639): the tenant of the record as stored decides, not the grid's copy
    Optional<TenantId> tenant = scope.tenant();
    Optional<SessionRecord> stored = tenant.isEmpty()
        ? Optional.empty()
        : sessionStore.findById(record.sessionId());
    if (stored.isEmpty() || !stored.get().tenant().equals(tenant.get())) {
      auditRefusedRevoke(REASON_TENANT_MISMATCH, record);
      return false;
    }
    revoke.accept(stored.get());
    return true;
  }

  /**
   * Whether the current subject meets the requirement (SC092): an empty requirement admits every
   * caller, otherwise the roles and permissions of the current subject decide; a subject that
   * cannot be resolved, or a lookup that fails, is refused (fail closed).
   */
  private boolean permitted() {
    if (requirement.isEmpty()) {
      return true;
    }
    try {
      return SecuredVisibility.currentJCustosView()
          .map(v -> SecuredVisibility.isAllowed(requirement, v.roles(), v.permissions()))
          .orElse(false);
    } catch (RuntimeException lookupFailure) {
      logger().warn("session-management: the roles and permissions of the current subject could "
          + "not be resolved ({}); access is refused", lookupFailure.getClass().getName());
      return false;
    }
  }

  /** SC092: audits the first refused listing of this view. */
  private void auditRefusedListing() {
    if (listingRefusalAudited) {
      return;
    }
    listingRefusalAudited = true;
    String actor = SecuredVisibility.actingSubjectId().orElse(null);
    AUDIT.publish(null, () -> new AccessDenied(Instant.now(Clock.systemUTC()), actor, AUDIT_ROUTE,
        SecuredVisibility.reasonWithTarget(REASON_REQUIREMENT_NOT_MET, LISTING_TARGET)));
  }

  /**
   * Audits a refused revoke (SL216, CWE-778, since 00.87.00): under the acting subject
   * ({@link SecuredVisibility#actingSubjectId()}; {@code null} when nobody is signed in or no id
   * can be resolved), with the reference of the target session appended to the reason -
   * {@code <reason> target=<SessionRef>}, never the raw session id. The route stays
   * {@code session-management}.
   */
  private void auditRefusedRevoke(String reason, SessionRecord target) {
    String actor = SecuredVisibility.actingSubjectId().orElse(null);
    String targetRef = SessionRef.of(target.sessionId().value());
    logger().warn("session-management: revoke of session {} refused: {}", targetRef, reason);
    // SC088 (CWE-778, CWE-532): the shared audit guard - a lost event is reported as
    // audit/sink-failure with the exception class only, never its message
    AUDIT.publish(null, () -> new AccessDenied(Instant.now(Clock.systemUTC()), actor, AUDIT_ROUTE,
        SecuredVisibility.reasonWithTarget(reason, targetRef)));
  }

  /** Test seam (SC088): the publisher of the refused revocation's {@code AccessDenied}. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }

  /** @return whose sessions the view lists and may revoke */
  @ExperimentalJCustosApi
  public final SessionManagementScope scope() {
    return scope;
  }

  /** @return the requirement the Revoke guard enforces; empty when none */
  public final Requirement requirement() {
    return requirement;
  }

  /**
   * Re-reads the sessions of the scope and rebinds the grid:
   * {@link SessionStore#findByTenant(TenantId)} of the administrator's
   * tenant, or {@link SessionStore#findAll()} for
   * {@link SessionManagementScope#allTenants()}; sorted by
   * {@link #LISTING_ORDER} and cut to at most
   * {@link #MAX_LISTED_SESSIONS} records. A tenant scope whose tenant
   * cannot be resolved shows an empty grid and a notice (SC019). A current
   * subject that does not meet the requirement sees an empty grid and a
   * notice; the store is not read, and the first such refusal of the view
   * is audited (SC092).
   * Apps call this after a known mutation (e.g. from an external
   * audit event) to keep the view current.
   */
  public final void refresh() {
    List<SessionRecord> records;
    if (!permitted()) {
      records = List.of();
      shownNotice = Notice.LISTING_REFUSED;
      auditRefusedListing();
    } else if (scope.isAllTenants()) {
      records = sessionStore.findAll();
      shownNotice = Notice.NONE;
    } else {
      Optional<TenantId> tenant = scope.tenant();
      if (tenant.isEmpty()) {
        logger().warn("session-management: the administrator's tenant cannot be resolved;"
            + " no sessions are listed");
        records = List.of();
        shownNotice = Notice.TENANT_UNRESOLVED;
      } else {
        records = sessionStore.findByTenant(tenant.get());
        shownNotice = Notice.NONE;
      }
    }
    // SC019 (CWE-639): sort before the cut - the store lists the oldest first, and the newest
    // ACTIVE sessions must stay visible and revocable when terminal records fill the store
    records = records.stream().sorted(LISTING_ORDER).toList();
    if (records.size() > MAX_LISTED_SESSIONS) {
      records = records.subList(0, MAX_LISTED_SESSIONS);
      shownNotice = Notice.TRUNCATED;
    }
    grid.setItems(records);
    applyNotice();
  }

  /** The position of {@code status} in {@link #LISTING_ORDER}. */
  private static int statusRank(SessionStatus status) {
    return switch (status) {
      case ACTIVE -> 0;
      case EXPIRED -> 1;
      case REVOKED -> 2;
    };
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
