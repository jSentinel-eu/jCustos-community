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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.html.H1;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.UnlockError;
import eu.jsentinel.jcustos.bruteforce.UnlockOutcome;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;

import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Reusable "locked accounts" UI for security administrators (SB07, CWE-645).
 *
 * <p>Whoever knows a user name can lock that account through the login throttle, from any
 * address, and keep it locked with a handful of requests; a successful login never lifts a
 * lockout in force. This view lists the lockouts of a {@link LoginAttemptAdministration} - the
 * account, (account, address) and address counters that are locked right now - and offers an
 * Unlock button per row. An account row is lifted with
 * {@link LoginAttemptAdministration#unlock}, which resets every counter of that account; an
 * address row with {@link LoginAttemptAdministration#unlockAddress}. The unlock is audited by the
 * policy, with the subject id of the administrator who clicked as the actor.
 *
 * <p>Apps integrate by subclassing, annotating with {@code @Route(...)} and the permission
 * {@link LoginAttemptAdministration#PERMISSION}:
 * <pre>{@code
 *   @Route("admin/lockouts")
 *   @RequiresPermission(LoginAttemptAdministration.PERMISSION)
 *   public class AdminLockoutsView extends LockoutManagementView {
 *     public AdminLockoutsView() {
 *       super(LoginAttemptAdministration.of(JCustosServiceResolver.loginAttemptPolicy())
 *           .orElseThrow());
 *     }
 *   }
 * }</pre>
 *
 * <p><strong>Who may see and unlock (since 00.87.00, SC092, CWE-862, CWE-1188).</strong> As with
 * {@link SessionManagementView}, a hidden or disabled button is not a security boundary. The view
 * checks a {@link Requirement} itself, for the listing and for every unlock: the one-argument
 * constructor uses {@link #DEFAULT_REQUIREMENT}, the permission
 * {@value LoginAttemptAdministration#PERMISSION}, so that a subclass whose route lacks its own
 * security annotation still shows nothing and lifts nothing for a visitor without the
 * permission. A refused listing leaves the grid empty, shows a notice and is audited once per view
 * as {@code AccessDenied} ({@code lockout-management:requirement-not-met target=listing}); a refused
 * unlock is audited as well. The class itself carries
 * {@code @RequiresPermission(LoginAttemptAdministration.PERMISSION)}, which a subclass without a
 * restriction of its own inherits for the navigation; a subclass that declares its own restriction
 * keeps it. Until 00.86.00 the one-argument constructor used {@link Requirement#none()} and the
 * listing was never checked. Passing {@link Requirement#none()} to a constructor with a
 * requirement switches the view's own check off; do that only behind a route whose own security
 * annotation is the boundary. An unlock is always attributed: without a resolvable current subject
 * the policy refuses it with {@link UnlockError.MissingActor}.
 *
 * <p><strong>Tenant scope (since 00.87.00, SC013, CWE-639, CWE-668).</strong> The permission
 * names no tenant, so the view keeps the administrator to a tenant itself, with the
 * {@link SessionManagementScope} the {@link SessionManagementView} uses as well. Every
 * constructor without a scope limits the view to {@link SessionManagementScope#currentTenant()},
 * the tenant the registered {@code SubjectIdResolver} names for the signed-in administrator: the
 * grid lists {@link LoginAttemptAdministration#lockouts(eu.jsentinel.jcustos.authorization.api.tenant.TenantId, int)}
 * of that tenant, and the Unlock handler refuses a row of another tenant - nothing lifted,
 * {@code AccessDenied} with {@link #REASON_TENANT_MISMATCH}. When no tenant can be resolved, and
 * when the administrator resolves to {@link TenantId#DEFAULT} - the tenant of a user the
 * resolver does not map, which counts as unknown as in {@code JCustosPolicies.sameTenant}
 * (SB69) - the grid stays empty, a notice says so and every unlock is refused (fail closed).
 * Without that rule an unmapped administrator would reach the default tenant and, over a policy
 * that keeps one counter for all tenants, the address lockouts of every tenant. An
 * administration that does not {@link LoginAttemptAdministration#separatesTenants() separate the
 * tenants} is therefore shown in {@link SessionManagementScope#currentTenantAllowingDefault()}
 * only, to an administrator of the default tenant. A single-tenant application, where every
 * lockout and every administrator carry the default tenant, passes
 * {@link SessionManagementScope#currentTenantAllowingDefault()} explicitly; with a constructor
 * without a scope its view stays empty. {@link SessionManagementScope#allTenants()} is the
 * explicit choice of an operator view over every tenant, as every view was until 00.86.00.
 *
 * <p><strong>Sign-in paths (since 00.86.00, WebAuthn-6).</strong> Hand the view the combined
 * administration of {@code SignInPathPolicies.administration()} and it lists the lockouts of
 * every path - password, security key, TOTP, recovery code, enrolment link - with a column
 * "Sign-in path" after the scope, and the Unlock button of a row lifts that row's path only
 * ({@link LoginAttemptAdministration#unlock(SignInPath, eu.jsentinel.jcustos.authorization.api.tenant.TenantId, String, String)}):
 * lifting a password lockout leaves a TOTP lockout of the same account in force. With the
 * administration of one policy that counts the password path, as before 00.86.00, the view has
 * no such column and looks as it did.
 *
 * <p>The grid snapshots the lockouts on construction, after every unlock and on
 * {@link #refresh()}; it lists at most {@link #MAX_LISTED_LOCKOUTS} of them.
 *
 * <p><strong>Texts.</strong> Every text of the view comes from the application's
 * {@code I18NProvider} - for example {@code vaadin-i18n/translations_de.properties} - under the
 * {@code KEY_*} constants of this class; a key without a translation shows the English text
 * named in the constant's documentation. The texts follow {@code UI.setLocale}.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
@RequiresPermission(LoginAttemptAdministration.PERMISSION)
public class LockoutManagementView extends Composite<VerticalLayout> implements HasLogger {

  /** The most lockouts the grid lists: {@value}. */
  public static final int MAX_LISTED_LOCKOUTS = 500;

  /**
   * The requirement of the one-argument constructor (SC092): the permission
   * {@value LoginAttemptAdministration#PERMISSION}, checked for the listing and for every unlock.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Requirement DEFAULT_REQUIREMENT =
      Requirement.permission(new PermissionName(LoginAttemptAdministration.PERMISSION));

  /** SC092: the target a refused listing is audited with, {@code <reason> target=listing}. */
  static final String LISTING_TARGET = "listing";

  /** Resource name the unlock guard audits under. */
  static final String AUDIT_ROUTE = "lockout-management";

  /**
   * Publishes the {@code AccessDenied} of a refused unlock (SC088, since 00.87.00): a failing
   * audit sink is reported as {@code audit/sink-failure}, never propagated. Static, as the view
   * is serialisable and the publisher is not.
   */
  private static final SafeAuditPublisher AUDIT =
      new SafeAuditPublisher(LockoutManagementView.class);

  /** Audit reason when the unlock guard refuses. */
  static final String REASON_REQUIREMENT_NOT_MET = "lockout-management:requirement-not-met";
  /**
   * Audit reason when an unlock is refused because the lockout belongs to another tenant than
   * the administrator's, or no tenant can be resolved (SC013).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_TENANT_MISMATCH = "lockout-management:tenant-mismatch";

  /** Translation key of the heading; fallback "Locked Accounts". */
  public static final String KEY_TITLE = "jcustos.lockout.title";
  /**
   * Translation key of the explanation below the heading; fallback the English paragraph that
   * begins "Login lockouts in force.".
   */
  public static final String KEY_DESCRIPTION = "jcustos.lockout.description";
  /**
   * Translation key of the explanation below the heading of a view limited to the
   * administrator's tenant (SC013) - the default scope; fallback the English paragraph that
   * begins "Login lockouts in force in your tenant.". {@link #KEY_DESCRIPTION} is the explanation
   * of a view over every tenant.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_DESCRIPTION_TENANT = "jcustos.lockout.description.tenant";
  /**
   * Translation key of the notice of a tenant-scoped view whose tenant cannot be resolved, or
   * whose administration keeps one counter for all tenants (SC013); fallback "Your tenant could
   * not be determined, or the lockouts are not kept per tenant, so no lockouts are listed.".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_TENANT_UNRESOLVED = "jcustos.lockout.tenant-unresolved";
  /**
   * Translation key of the status after an unlock refused for the tenant (SC013); fallback
   * "Unlock refused: the lockout does not belong to your tenant.".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_STATUS_REFUSED_TENANT = "jcustos.lockout.status.refused-tenant";
  /**
   * Translation key of the notice of a view whose requirement the current subject does not meet
   * (SC092), in place of the grid's rows; fallback "You lack the permission to see the
   * lockouts.".
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String KEY_LISTING_REFUSED = "jcustos.lockout.listing-refused";
  /** Translation key of the scope column header; fallback "Scope". */
  public static final String KEY_COLUMN_SCOPE = "jcustos.lockout.column.scope";
  /** Translation key of the tenant column header; fallback "Tenant". */
  public static final String KEY_COLUMN_TENANT = "jcustos.lockout.column.tenant";
  /** Translation key of the user column header; fallback "User". */
  public static final String KEY_COLUMN_USER = "jcustos.lockout.column.user";
  /** Translation key of the address column header; fallback "Address". */
  public static final String KEY_COLUMN_ADDRESS = "jcustos.lockout.column.address";
  /** Translation key of the failures column header; fallback "Failures". */
  public static final String KEY_COLUMN_FAILURES = "jcustos.lockout.column.failures";
  /** Translation key of the locked-until column header; fallback "Locked until". */
  public static final String KEY_COLUMN_LOCKED_UNTIL = "jcustos.lockout.column.locked-until";
  /** Translation key of the escalation-level column header; fallback "Level". */
  public static final String KEY_COLUMN_LEVEL = "jcustos.lockout.column.level";
  /**
   * Translation key of the sign-in-path column header; fallback "Sign-in path". The column is
   * shown only for an administration of more paths than the password.
   *
   * @since 00.86.00
   */
  public static final String KEY_COLUMN_PATH = "jcustos.lockout.column.path";
  /**
   * Prefix of the translation keys of the sign-in paths in the path column, followed by
   * {@link SignInPath#code()}: {@code jcustos.lockout.path.password}, {@code .security-key},
   * {@code .totp}, {@code .recovery-code}, {@code .enrolment-link}; fallbacks "Password",
   * "Security key", "TOTP", "Recovery code" and "Enrolment link".
   *
   * @since 00.86.00
   */
  public static final String KEY_PATH_PREFIX = "jcustos.lockout.path.";
  /** Translation key of the action column header; fallback "Action". */
  public static final String KEY_COLUMN_ACTION = "jcustos.lockout.column.action";
  /** Translation key of the caption of the Unlock button; fallback "Unlock". */
  public static final String KEY_UNLOCK = "jcustos.lockout.unlock";
  /**
   * Translation key of the status after a refused unlock; fallback
   * "Unlock refused: missing permission.".
   */
  public static final String KEY_STATUS_REFUSED = "jcustos.lockout.status.refused";
  /**
   * Translation key of the status after an unlock; parameter {@code {0}} is the number of
   * counters reset; fallback "Unlocked; {0} counter(s) reset.".
   */
  public static final String KEY_STATUS_UNLOCKED = "jcustos.lockout.status.unlocked";
  /**
   * Translation key of the status after a failed unlock; parameter {@code {0}} is the reason;
   * fallback "Unlock failed: {0}".
   */
  public static final String KEY_STATUS_FAILED = "jcustos.lockout.status.failed";

  private static final String FALLBACK_TITLE = "Locked Accounts";
  private static final String UNLOCK_EXPLANATION =
      " Unlock resets the failures, the lockout and its escalation "
          + "level of the account - from every address - or of the address. Attempts that are "
          + "being checked at that moment keep their slot. Every unlock is audited.";
  private static final String FALLBACK_DESCRIPTION = "Login lockouts in force." + UNLOCK_EXPLANATION;
  private static final String FALLBACK_DESCRIPTION_TENANT =
      "Login lockouts in force in your tenant." + UNLOCK_EXPLANATION;
  private static final String FALLBACK_TENANT_UNRESOLVED = "Your tenant could not be determined, "
      + "or the lockouts are not kept per tenant, so no lockouts are listed.";
  private static final String FALLBACK_STATUS_REFUSED_TENANT =
      "Unlock refused: the lockout does not belong to your tenant.";
  private static final String FALLBACK_LISTING_REFUSED =
      "You lack the permission to see the lockouts.";
  private static final String FALLBACK_COLUMN_SCOPE = "Scope";
  private static final String FALLBACK_COLUMN_TENANT = "Tenant";
  private static final String FALLBACK_COLUMN_USER = "User";
  private static final String FALLBACK_COLUMN_ADDRESS = "Address";
  private static final String FALLBACK_COLUMN_FAILURES = "Failures";
  private static final String FALLBACK_COLUMN_LOCKED_UNTIL = "Locked until";
  private static final String FALLBACK_COLUMN_LEVEL = "Level";
  private static final String FALLBACK_COLUMN_ACTION = "Action";
  private static final String FALLBACK_COLUMN_PATH = "Sign-in path";
  private static final String FALLBACK_UNLOCK = "Unlock";
  private static final String FALLBACK_STATUS_REFUSED = "Unlock refused: missing permission.";
  private static final String FALLBACK_STATUS_UNLOCKED = "Unlocked; {0} counter(s) reset.";
  private static final String FALLBACK_STATUS_FAILED = "Unlock failed: {0}";

  private static final DateTimeFormatter TIMESTAMP_FORMAT = DateTimeFormatter.ISO_INSTANT;

  private final LoginAttemptAdministration administration;
  private final Requirement requirement;
  private final SessionManagementScope scope;
  private final Grid<LockoutInfo> grid;
  private final Span status = new Span();
  private final Span notice = new Span();
  private boolean tenantUnresolved;
  /** SC092: the current subject did not meet the requirement at the last refresh. */
  private boolean listingRefused;
  /** SC092: the refused listing of this view has been audited; once per view. */
  private boolean listingRefusalAudited;
  private final Title title = new Title();
  private final Paragraph description = new Paragraph();
  private Grid.Column<LockoutInfo> scopeColumn;
  /** {@code null} for an administration of the password path alone. */
  private Grid.Column<LockoutInfo> pathColumn;
  private Grid.Column<LockoutInfo> tenantColumn;
  private Grid.Column<LockoutInfo> userColumn;
  private Grid.Column<LockoutInfo> addressColumn;
  private Grid.Column<LockoutInfo> failuresColumn;
  private Grid.Column<LockoutInfo> lockedUntilColumn;
  private Grid.Column<LockoutInfo> levelColumn;
  private Grid.Column<LockoutInfo> actionColumn;

  /**
   * Creates a view whose listing and unlocks need the permission
   * {@value LoginAttemptAdministration#PERMISSION} of the current subject
   * ({@link #DEFAULT_REQUIREMENT}, SC092; until 00.86.00 no view-level check), limited to the
   * administrator's tenant ({@link SessionManagementScope#currentTenant()}, SC013; until 00.86.00
   * every tenant), which refuses an administrator of the default tenant; a single-tenant
   * application uses the constructor with
   * {@link SessionManagementScope#currentTenantAllowingDefault()}. Protect the route with
   * {@code @RequiresPermission(LoginAttemptAdministration.PERMISSION)} all the same.
   *
   * @param administration the administration of the resolved login-attempt policy; non-null
   */
  public LockoutManagementView(LoginAttemptAdministration administration) {
    this(administration, DEFAULT_REQUIREMENT);
  }

  /**
   * Creates a view that checks {@code requirement} against the current subject before it lists
   * the lockouts (SC092) and before every unlock, limited to the administrator's tenant
   * ({@link SessionManagementScope#currentTenant()}, SC013; until 00.86.00 every tenant), which
   * refuses an administrator of the default tenant; a single-tenant application uses the
   * constructor with {@link SessionManagementScope#currentTenantAllowingDefault()}.
   *
   * @param administration the administration of the resolved login-attempt policy; non-null
   * @param requirement    roles and permissions a subject must hold to see and lift the
   *                       lockouts; non-null. {@link Requirement#none()} disables the view's own
   *                       check - allowed only behind a route whose own security annotation is
   *                       the boundary
   */
  public LockoutManagementView(LoginAttemptAdministration administration,
                               Requirement requirement) {
    this(administration, requirement, SessionManagementScope.currentTenant());
  }

  /**
   * Creates a view over the lockouts of {@code scope} that checks {@code requirement} before it
   * lists them (SC092) and {@code requirement} and the tenant of the row before it unlocks (SC013).
   *
   * @param administration the administration of the resolved login-attempt policy; non-null
   * @param requirement    roles and permissions a subject must hold to see and lift the
   *                       lockouts; non-null, {@link Requirement#none()} disables the view's own
   *                       role check - allowed only behind a route whose own security annotation
   *                       is the boundary - never the tenant check
   * @param scope          whose lockouts the view lists and may lift; non-null
   * @since 00.87.00 (experimental, as the view)
   */
  public LockoutManagementView(LoginAttemptAdministration administration,
                               Requirement requirement,
                               SessionManagementScope scope) {
    this.administration = requireNonNull(administration, "administration must not be null");
    this.requirement = requireNonNull(requirement, "requirement must not be null");
    this.scope = requireNonNull(scope, "scope must not be null");
    this.grid = buildGrid();

    VerticalLayout root = getContent();
    root.addClassName("lockout-management-view");
    root.setSizeFull();
    root.add(title, description);
    root.add(status, grid);
    notice.addClassName("lockout-management-notice");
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
    scopeColumn.setHeader(tr(KEY_COLUMN_SCOPE, FALLBACK_COLUMN_SCOPE));
    if (pathColumn != null) {
      pathColumn.setHeader(tr(KEY_COLUMN_PATH, FALLBACK_COLUMN_PATH));
    }
    tenantColumn.setHeader(tr(KEY_COLUMN_TENANT, FALLBACK_COLUMN_TENANT));
    userColumn.setHeader(tr(KEY_COLUMN_USER, FALLBACK_COLUMN_USER));
    addressColumn.setHeader(tr(KEY_COLUMN_ADDRESS, FALLBACK_COLUMN_ADDRESS));
    failuresColumn.setHeader(tr(KEY_COLUMN_FAILURES, FALLBACK_COLUMN_FAILURES));
    lockedUntilColumn.setHeader(tr(KEY_COLUMN_LOCKED_UNTIL, FALLBACK_COLUMN_LOCKED_UNTIL));
    levelColumn.setHeader(tr(KEY_COLUMN_LEVEL, FALLBACK_COLUMN_LEVEL));
    actionColumn.setHeader(tr(KEY_COLUMN_ACTION, FALLBACK_COLUMN_ACTION));
  }

  private void applyNotice() {
    if (listingRefused) {
      notice.setText(tr(KEY_LISTING_REFUSED, FALLBACK_LISTING_REFUSED));
    } else {
      notice.setText(tenantUnresolved ? tr(KEY_TENANT_UNRESOLVED, FALLBACK_TENANT_UNRESOLVED) : "");
    }
    notice.setVisible(listingRefused || tenantUnresolved);
  }

  private String tr(String key, String fallback, Object... params) {
    return VaadinTranslations.tr(this, key, fallback, params);
  }

  /**
   * The heading. It carries the locale hook, so that the public view type does not gain
   * {@link LocaleChangeObserver} - a subclass that implements it keeps its own.
   */
  private final class Title extends H1 implements LocaleChangeObserver {
    @Override
    public void localeChange(LocaleChangeEvent event) {
      applyTexts();
    }
  }

  private Grid<LockoutInfo> buildGrid() {
    Grid<LockoutInfo> g = new Grid<>(LockoutInfo.class, false);
    g.setSizeFull();
    scopeColumn = g.addColumn(info -> info.scope().name()).setAutoWidth(true);
    if (!Set.of(SignInPath.PASSWORD).equals(administration.signInPaths())) {
      pathColumn = g.addColumn(info -> pathName(info.path())).setKey("path").setAutoWidth(true);
    }
    tenantColumn = g.addColumn(info -> info.tenant().value()).setWidth("8em").setFlexGrow(0);
    userColumn = g.addColumn(LockoutInfo::userName).setAutoWidth(true);
    addressColumn = g.addColumn(LockoutInfo::address).setAutoWidth(true);
    failuresColumn = g.addColumn(info -> Integer.toString(info.failedAttempts()))
        .setWidth("7em").setFlexGrow(0);
    lockedUntilColumn = g.addColumn(info -> TIMESTAMP_FORMAT.format(info.lockedUntil()))
        .setAutoWidth(true);
    levelColumn = g.addColumn(info -> Integer.toString(info.lockoutLevel()))
        .setWidth("6em").setFlexGrow(0);
    actionColumn = g.addComponentColumn(info -> {
      Button unlock = new Button(tr(KEY_UNLOCK, FALLBACK_UNLOCK), e -> {
        unlockIfAllowed(info);
        refresh();
      });
      unlock.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_SMALL);
      return unlock;
    }).setKey("action").setWidth("9em").setFlexGrow(0);
    return g;
  }

  /**
   * @param path a sign-in path
   * @return its name in the UI's language, English where there is no translation
   */
  final String pathName(SignInPath path) {
    String fallback = switch (path) {
      case PASSWORD -> "Password";
      case SECURITY_KEY -> "Security key";
      case TOTP -> "TOTP";
      case RECOVERY_CODE -> "Recovery code";
      case ENROLMENT_LINK -> "Enrolment link";
    };
    return tr(KEY_PATH_PREFIX + path.code(), fallback);
  }

  /**
   * Lifts the lockout of {@code info} - on the sign-in path of {@code info} only - if the
   * current subject satisfies the requirement this view
   * was constructed with ({@link #DEFAULT_REQUIREMENT} for the one-argument constructor) and, in
   * a tenant scope, {@code info} belongs to the administrator's
   * tenant (SC013), attributing the unlock to that subject. A refused attempt is audited as
   * {@code AccessDenied} and changes nothing; since 00.87.00 (SL216) the event names the acting
   * subject, as far as it can be resolved, and its reason carries the lockout:
   * {@code lockout-management:requirement-not-met target=<path>/<tenant>/account:<user name>}
   * (or {@code address:<address>}), likewise for {@code lockout-management:tenant-mismatch}.
   *
   * @param info the lockout to lift
   * @return the outcome of the unlock; empty when the guard refused it
   */
  final Optional<Result<UnlockOutcome, UnlockError>> unlockIfAllowed(LockoutInfo info) {
    requireNonNull(info, "info must not be null");
    if (!permitted()) {
      auditRefusedUnlock(REASON_REQUIREMENT_NOT_MET, info);
      status.setText(tr(KEY_STATUS_REFUSED, FALLBACK_STATUS_REFUSED));
      return Optional.empty();
    }
    String actor = CurrentSubject.currentJCustosSubject()
        .map(JCustosSubject::subjectId)
        .orElse(null);
    if (!scope.isAllTenants()) {
      // SC013 (CWE-639): the administrator's tenant, resolved now, decides - not the grid
      Optional<TenantId> tenant = servedTenant();
      if (tenant.isEmpty() || !tenant.get().equals(info.tenant())) {
        auditRefusedUnlock(REASON_TENANT_MISMATCH, info);
        status.setText(tr(KEY_STATUS_REFUSED_TENANT, FALLBACK_STATUS_REFUSED_TENANT));
        return Optional.empty();
      }
    }
    Result<UnlockOutcome, UnlockError> result = info.scope() == LockoutInfo.Scope.ADDRESS
        ? administration.unlockAddress(info.path(), info.tenant(), info.address(), actor)
        : administration.unlock(info.path(), info.tenant(), info.userName(), actor);
    status.setText(result.fold(
        outcome -> tr(KEY_STATUS_UNLOCKED, FALLBACK_STATUS_UNLOCKED,
            String.valueOf(outcome.keysReset())),
        error -> tr(KEY_STATUS_FAILED, FALLBACK_STATUS_FAILED, error.message())));
    return Optional.of(result);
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
      logger().warn("lockout-management: the roles and permissions of the current subject could "
          + "not be resolved ({}); access is refused", lookupFailure.getClass().getName());
      return false;
    }
  }

  /**
   * The tenant a tenant-scoped view serves: the administrator's, when it can be resolved, is not
   * the default tenant - unless the scope {@link SessionManagementScope#allowsDefaultTenant()
   * allows it} (SB69) - and the administration keeps its counters per tenant, or the tenant is
   * the default tenant; empty otherwise (SC013, fail closed).
   */
  private Optional<TenantId> servedTenant() {
    return scope.tenant()
        .filter(tenant -> scope.allowsDefaultTenant() || !TenantId.DEFAULT.equals(tenant))
        .filter(tenant -> administration.separatesTenants() || TenantId.DEFAULT.equals(tenant));
  }

  /**
   * Audits a refused unlock (SL216, CWE-778, since 00.87.00): under the acting subject
   * ({@link SecuredVisibility#actingSubjectId()}; {@code null} when nobody is signed in or no id
   * can be resolved), with the lockout appended to the reason - {@link #targetOf(LockoutInfo)}.
   */
  private void auditRefusedUnlock(String reason, LockoutInfo target) {
    auditRefusal(reason, targetOf(target));
  }

  private void auditRefusal(String reason, String target) {
    String actor = SecuredVisibility.actingSubjectId().orElse(null);
    // SC088 (CWE-778, CWE-532): the shared audit guard - a lost event is reported as
    // audit/sink-failure with the exception class only, never its message, which may name the
    // account (SL210)
    AUDIT.publish(null, () -> new AccessDenied(Instant.now(Clock.systemUTC()), actor, AUDIT_ROUTE,
        SecuredVisibility.reasonWithTarget(reason, target)));
  }

  /** Test seam (SC088): the publisher of the refused unlock's {@code AccessDenied}. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }

  /**
   * SL216: the lockout a refused unlock aimed at, in the form of the unlock audit -
   * {@code <path>/<tenant>/account:<user name>} or {@code <path>/<tenant>/address:<address>}, the
   * user name or address scrubbed and bounded like every audit field.
   */
  static String targetOf(LockoutInfo info) {
    boolean address = info.scope() == LockoutInfo.Scope.ADDRESS;
    String key = address ? info.address() : info.userName();
    return info.path().code() + "/" + info.tenant().value() + "/"
        + (address ? "address:" : "account:")
        + LogFieldScrubber.scrubAndBound(key == null ? "" : key);
  }

  /** @return the requirement the Unlock guard enforces; empty when none */
  public final Requirement requirement() {
    return requirement;
  }

  /**
   * @return whose lockouts the view lists and may lift
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public final SessionManagementScope scope() {
    return scope;
  }

  /**
   * Re-reads the lockouts of the scope and rebinds the grid: the lockouts of the
   * administrator's tenant, or of every tenant for {@link SessionManagementScope#allTenants()}. A
   * tenant scope whose tenant cannot be resolved shows an empty grid and a notice (SC013). A
   * current subject that does not meet the requirement sees an empty grid and a notice; the
   * administration is not asked, and the first such refusal of the view is audited (SC092).
   */
  public final void refresh() {
    listingRefused = !permitted();
    if (listingRefused) {
      tenantUnresolved = false;
      grid.setItems(List.of());
      if (!listingRefusalAudited) {
        listingRefusalAudited = true;
        auditRefusal(REASON_REQUIREMENT_NOT_MET, LISTING_TARGET);
      }
    } else if (scope.isAllTenants()) {
      tenantUnresolved = false;
      grid.setItems(administration.lockouts(MAX_LISTED_LOCKOUTS));
    } else {
      Optional<TenantId> tenant = servedTenant();
      tenantUnresolved = tenant.isEmpty();
      if (tenantUnresolved) {
        logger().warn("lockout-management: the administrator's tenant cannot be resolved, or the"
            + " administration does not keep its lockouts per tenant; no lockouts are listed");
        grid.setItems(List.of());
      } else {
        grid.setItems(administration.lockouts(tenant.get(), MAX_LISTED_LOCKOUTS));
      }
    }
    applyNotice();
  }

  /** @return the grid the view renders - exposed for tests */
  public final Grid<LockoutInfo> grid() {
    return grid;
  }

  /** @return the text of the last unlock's outcome - exposed for tests */
  public final String statusText() {
    return status.getText();
  }
}
