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
package eu.jsentinel.jcustos.demo.app.views;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.audit.ActionDenied;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.demo.app.security.model.DemoPasswordPreflight;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectory;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.security.services.DemoJCustosVersionBumper;
import eu.jsentinel.jcustos.demo.app.security.services.DemoSubjectIdResolver;
import eu.jsentinel.jcustos.demo.app.security.services.MyAuthorizationService;
import eu.jsentinel.jcustos.logout.SubjectId;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.combobox.ComboBox;
import com.vaadin.flow.component.confirmdialog.ConfirmDialog;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.formlayout.FormLayout;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.html.H1;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.icon.VaadinIcon;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationVariant;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Admin-only role-management UI. Lists every demo user with their current
 * roles and lets an admin add or revoke a role. Restricted by
 * {@code @RequiresPermission("admin:roles")}; the
 * {@link eu.jsentinel.jcustos.demo.app.security.model.InMemoryDemoUserDirectory}
 * emits {@code RoleAssigned} / {@code RoleRevoked} audit events for each
 * mutation, so changes are visible in the {@code /audit}-route.
 * <p>
 * The directory never replaces an account and never loses its last
 * administrator (SB38-B, CWE-694, CWE-754). New accounts get their id from
 * {@link DemoUserDirectory#createUser}, one above every id the directory has
 * issued, and a taken username is reported as such instead of replacing the
 * account. Deleting the last account with the {@code ADMIN} role or revoking
 * that role from it is refused with a warning. A refused change writes
 * nothing and bumps no version.
 * <p>
 * Every change names the signed-in administrator (SL063, CWE-778): the view resolves the
 * {@link SubjectId} of the current subject through {@link DemoSubjectIdResolver} and passes it
 * to the directory, which records it as {@code createdBy}, {@code deletedBy},
 * {@code assignedBy} or {@code revokedBy}. Without a signed-in subject the view changes
 * nothing.
 * <p>
 * A new account's password runs through {@link DemoPasswordPreflight} (SL064, CWE-521), the
 * chain the first-administrator setup applies: a refused password creates no account, the
 * dialog stays open and says why, and the password field is cleared after every attempt.
 * <p>
 * An administrator acts only within the own rights (SL098, CWE-269). A role is grantable
 * when its permissions are a subset of the administrator's permissions, read from the
 * directory's current record of the administrator: a {@code Q_ADMIN} lacks
 * {@code audit:purge} and therefore can neither grant nor revoke {@code ADMIN}, nor create
 * an account with it. An account is changeable when its permissions lie within the
 * administrator's as well, judged by the directory's current record of the account and not
 * by the grid row's copy, so a {@code Q_ADMIN} neither revokes roles from nor deletes an
 * {@code ADMIN} - also not one promoted in another session after the grid was rendered. The
 * administrator's own row is never changeable - no role is granted to, revoked from or
 * deleted with the own account; another administrator does that. The checks
 * run in the click handlers, not only in the choice of the {@code ComboBox} items, which
 * list the grantable roles for convenience. A refusal shows a warning, writes nothing, bumps
 * no version and audits an {@link ActionDenied} event naming the administrator.
 * <p>
 * Demo-only — production deployments replace the in-memory directory with a real backend
 * and keep the rule: nobody hands out rights beyond the own.
 */
@Route(AdminRolesView.NAV)
@RequiresPermission("admin:roles")
public class AdminRolesView extends Composite<VerticalLayout> {

  public static final String NAV = "admin/roles";

  /** SL063: maps the signed-in administrator to the actor id the audit events carry. */
  private static final DemoSubjectIdResolver ACTOR_RESOLVER = new DemoSubjectIdResolver();

  /**
   * SL098: action of a refused role grant in the {@link ActionDenied} event, plus the role.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ACTION_ASSIGN_ROLE = "admin:roles:assign";

  /**
   * SL098: action of a refused role revocation in the {@link ActionDenied} event, plus the role.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ACTION_REVOKE_ROLE = "admin:roles:revoke";

  /**
   * SL098: action of a refused account creation in the {@link ActionDenied} event, plus the role.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ACTION_CREATE_USER = "admin:users:create";

  /**
   * SL098: action of a refused account deletion in the {@link ActionDenied} event.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ACTION_DELETE_USER = "admin:users:delete";

  /** SL098: reports a failing audit sink instead of dropping the refusal without a trace. */
  private static final SafeAuditPublisher AUDIT = new SafeAuditPublisher(AdminRolesView.class);

  private final Grid<MyUser> grid = new Grid<>(MyUser.class, false);

  /**
   * SL098: the roles the administrator who opened the view may grant, read once at
   * construction - the grid builds its cells lazily, when the subject may already have changed.
   * The {@code ComboBox} items only; every click handler checks the fresh record again.
   */
  private final Set<AuthorizationRole> grantable = selectableRoles();

  public AdminRolesView() {
    VerticalLayout root = getContent();
    root.addClassName("admin-roles-view");
    root.setSizeFull();
    root.setSpacing(false);
    root.getThemeList().add("spacing-s");

    root.add(new H1("Role administration"));
    root.add(new Paragraph(
        "Admin-only view (protected by @RequiresPermission(\"admin:roles\")). "
            + "Lists every demo user and lets you grant or revoke roles within your own "
            + "rights: only roles whose permissions you hold yourself, only on accounts "
            + "whose rights do not exceed yours, and never on your own account. "
            + "Each change emits a RoleAssigned / RoleRevoked audit event, each refusal "
            + "an ActionDenied event, visible in the /audit grid."));

    grid.setSizeFull();
    grid.setPageSize(50);
    grid.addColumn(MyUser::id).setHeader("Id").setWidth("4em").setFlexGrow(0);
    grid.addColumn(MyUser::name).setHeader("Name").setWidth("12em").setFlexGrow(0);
    grid.addColumn(user -> user.roles().stream()
            .map(Enum::name)
            .sorted()
            .toList()
            .toString())
        .setHeader("Roles").setFlexGrow(1);
    grid.addComponentColumn(this::buildRoleEditor).setHeader("Modify").setWidth("28em").setFlexGrow(0);
    grid.addComponentColumn(this::buildDeleteButton).setHeader("Delete").setWidth("7em").setFlexGrow(0);

    Button newUser = new Button("New user", VaadinIcon.PLUS_CIRCLE.create(), e -> openCreateUserDialog());
    newUser.addThemeVariants(ButtonVariant.LUMO_PRIMARY);

    Button back = new Button("Back to home", VaadinIcon.HOME.create(),
        e -> UI.getCurrent().navigate(MainView.class));
    back.addThemeVariants(ButtonVariant.LUMO_TERTIARY);

    HorizontalLayout toolbar = new HorizontalLayout(newUser, back);
    toolbar.setSpacing(true);

    root.add(toolbar);
    root.add(grid);
    root.setFlexGrow(1, grid);

    refresh();
  }

  private Button buildDeleteButton(MyUser user) {
    Button delete = new Button(VaadinIcon.TRASH.create(), e -> confirmDelete(user));
    delete.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_TERTIARY,
        ButtonVariant.LUMO_SMALL);
    return delete;
  }

  private void confirmDelete(MyUser user) {
    ConfirmDialog dialog = new ConfirmDialog();
    dialog.setHeader("Delete user");
    dialog.setText("Permanently remove '" + user.name() + "' (id=" + user.id() + ")?");
    dialog.setCancelable(true);
    dialog.setConfirmText("Delete");
    dialog.setConfirmButtonTheme("error primary");
    dialog.addConfirmListener(e -> {
      Optional<SubjectId> actor = currentActor();
      if (actor.isEmpty()) {
        return;
      }
      // SL098: never the own account, never an account with rights beyond the actor's
      if (refusedByAuthority(user, null, ACTION_DELETE_USER)) {
        return;
      }
      Optional<UserDirectoryError> refused =
          refusalOf(DemoUserDirectoryProvider.directory().deleteUser(user.id(), actor.get()));
      if (refused.isPresent()) {
        reportRefusal(refused.get(), user);
        return;
      }
      DemoJCustosVersionBumper.bump(user);
      success("Deleted user " + user.name() + ".");
      refresh();
    });
    dialog.open();
  }

  private void openCreateUserDialog() {
    Dialog dialog = new Dialog();
    dialog.setHeaderTitle("Create user");

    TextField username = new TextField("Username");
    username.setRequiredIndicatorVisible(true);
    PasswordField password = new PasswordField("Password");
    password.setRequiredIndicatorVisible(true);
    TextField displayName = new TextField("Display name");
    displayName.setPlaceholder("(defaults to username)");
    ComboBox<AuthorizationRole> role = new ComboBox<>("Initial role");
    // SL098: only the roles within the administrator's rights; the Create handler checks again
    role.setItems(grantable);
    role.setItemLabelGenerator(Enum::name);
    role.setRequiredIndicatorVisible(true);
    if (grantable.contains(AuthorizationRole.USER)) {
      role.setValue(AuthorizationRole.USER);
    }

    FormLayout form = new FormLayout(username, password, displayName, role);
    dialog.add(new H3("New demo user"), form);

    Button save = new Button("Create", VaadinIcon.CHECK.create(), e -> {
      String u = username.getValue() == null ? "" : username.getValue().trim();
      String p = password.getValue() == null ? "" : password.getValue();
      AuthorizationRole r = role.getValue();
      if (u.isEmpty() || p.isEmpty() || r == null) {
        warn("Username, password and initial role are required.");
        return;
      }
      String display = displayName.getValue() == null || displayName.getValue().isBlank()
          ? u
          : displayName.getValue();
      // SL064: the password is never kept in the form after an attempt
      password.clear();
      Optional<SubjectId> actor = currentActor();
      if (actor.isEmpty()) {
        return;
      }
      // SL098 (CWE-269): the initial role - and USER, which every account gets - within the
      // administrator's rights; the ComboBox items are no enforcement
      if (refusedByAuthority(null, r, ACTION_CREATE_USER)
          || refusedByAuthority(null, AuthorizationRole.USER, ACTION_CREATE_USER)) {
        return;
      }
      // SL064 (CWE-521): the setup's password chain, before anything is created
      Optional<String> passwordRefusal = DemoPasswordPreflight.check(u, null, display, p)
          .fold(accepted -> Optional.empty(), rejection -> Optional.of(rejection.message()));
      if (passwordRefusal.isPresent()) {
        warn("Could not create user. " + passwordRefusal.get());
        return;
      }
      try {
        // SB38-B: the directory issues the id and refuses a taken username
        Optional<UserDirectoryError> refused = refusalOf(DemoUserDirectoryProvider.directory()
            .createUser(u, p, display, EnumSet.of(AuthorizationRole.USER, r), actor.get()));
        if (refused.isPresent()) {
          warn(refused.get() == UserDirectoryError.PASSWORD_REJECTED
              ? "Could not create user: the password was rejected."
              : "Could not create user: the username is already taken.");
          return;
        }
        success("Created user " + u + ".");
        dialog.close();
        refresh();
      } catch (RuntimeException failure) {
        warn("Could not create user: " + failure.getMessage());
      }
    });
    save.addThemeVariants(ButtonVariant.LUMO_PRIMARY);

    Button cancel = new Button("Cancel", e -> dialog.close());
    cancel.addThemeVariants(ButtonVariant.LUMO_TERTIARY);

    dialog.getFooter().add(cancel, save);
    dialog.open();
  }

  private HorizontalLayout buildRoleEditor(MyUser user) {
    ComboBox<AuthorizationRole> roleSelect = new ComboBox<>();
    // SL098: only the roles within the administrator's rights; Assign and Revoke check again
    roleSelect.setItems(grantable);
    roleSelect.setItemLabelGenerator(Enum::name);
    roleSelect.setPlaceholder("role");

    Button assign = new Button("Assign", VaadinIcon.PLUS.create(), e -> {
      AuthorizationRole role = roleSelect.getValue();
      if (role == null) {
        warn("Pick a role first.");
        return;
      }
      if (user.roles().contains(role)) {
        warn("User already has " + role.name() + ".");
        return;
      }
      Optional<SubjectId> actor = currentActor();
      if (actor.isEmpty()) {
        return;
      }
      if (refusedByAuthority(user, role, ACTION_ASSIGN_ROLE)) {
        return;
      }
      Optional<UserDirectoryError> refused = refusalOf(
          DemoUserDirectoryProvider.directory().assignRole(user.id(), role, actor.get()));
      if (refused.isPresent()) {
        reportRefusal(refused.get(), user);
        return;
      }
      DemoJCustosVersionBumper.bump(user);
      success("Granted " + role.name() + " to " + user.name()
          + " — their session will be re-authenticated on next navigation.");
      refresh();
    });
    assign.addThemeVariants(ButtonVariant.LUMO_PRIMARY, ButtonVariant.LUMO_SMALL);

    Button revoke = new Button("Revoke", VaadinIcon.MINUS.create(), e -> {
      AuthorizationRole role = roleSelect.getValue();
      if (role == null) {
        warn("Pick a role first.");
        return;
      }
      if (!user.roles().contains(role)) {
        warn("User does not have " + role.name() + ".");
        return;
      }
      Optional<SubjectId> actor = currentActor();
      if (actor.isEmpty()) {
        return;
      }
      if (refusedByAuthority(user, role, ACTION_REVOKE_ROLE)) {
        return;
      }
      Optional<UserDirectoryError> refused = refusalOf(
          DemoUserDirectoryProvider.directory().revokeRole(user.id(), role, actor.get()));
      if (refused.isPresent()) {
        reportRefusal(refused.get(), user);
        return;
      }
      DemoJCustosVersionBumper.bump(user);
      success("Revoked " + role.name() + " from " + user.name()
          + " — their session will be re-authenticated on next navigation.");
      refresh();
    });
    revoke.addThemeVariants(ButtonVariant.LUMO_TERTIARY, ButtonVariant.LUMO_SMALL);

    HorizontalLayout row = new HorizontalLayout(roleSelect, assign, revoke);
    row.setSpacing(true);
    return row;
  }

  /**
   * SL063: the {@link SubjectId} of the signed-in administrator, the actor of every change;
   * empty - with a warning, and no change is made - when no subject is signed in.
   */
  private static Optional<SubjectId> currentActor() {
    Optional<SubjectId> actor = SubjectStores.subjectStore().currentSubject(MyUser.class)
        .map(ACTOR_RESOLVER::resolve);
    if (actor.isEmpty()) {
      warn("No signed-in administrator - nothing was changed.");
    }
    return actor;
  }

  /**
   * SL098 (CWE-269): checks that the signed-in administrator may make the change, and on a
   * refusal warns, audits an {@link ActionDenied} event and reports {@code true}; nothing is
   * written and no version is bumped. The administrator's rights come from the directory's
   * current record, not from the copy in the session, so a role revoked meanwhile no longer
   * counts; an administrator whose account is gone may change nothing. The target, too, is
   * read afresh from the directory instead of trusting the grid row's copy from the last
   * refresh: an account promoted in another session meanwhile is judged by its current roles,
   * and an account that is gone is not changed.
   *
   * @param target the account to change as the grid row shows it, or {@code null} when an
   *               account is created
   * @param role   the role to grant or revoke, or {@code null} when an account is deleted
   * @param action the action named in the {@link ActionDenied} event
   * @return {@code true} if the change is refused
   */
  private boolean refusedByAuthority(MyUser target, AuthorizationRole role, String action) {
    Optional<MyUser> actor = currentAdministrator();
    // SL098: never the stale row copy - the directory's current record of the target
    Optional<MyUser> current = target == null
        ? Optional.empty()
        : DemoUserDirectoryProvider.directory().findById(target.id());
    Optional<String> refusal;
    if (actor.isEmpty()) {
      refusal = Optional.of("Your account no longer exists - nothing was changed.");
    } else if (target != null && current.isEmpty()) {
      refusal = Optional.of(target.name() + " no longer exists - nothing was changed.");
    } else {
      refusal = refusalFor(actor.get(), current.orElse(null), role);
    }
    if (refusal.isEmpty()) {
      return false;
    }
    String deniedAction = role == null ? action : action + ":" + role.name();
    String actorId = SubjectStores.subjectStore().currentSubject(MyUser.class)
        .map(subject -> ACTOR_RESOLVER.resolve(subject).value())
        .orElse(null);
    AUDIT.publish(null, () -> new ActionDenied(Instant.now(Clock.systemUTC()), actorId, deniedAction));
    warn(refusal.get());
    refresh();
    return true;
  }

  /** SL098: why {@code actor} may not make the change, or empty when it may. */
  private static Optional<String> refusalFor(MyUser actor, MyUser target, AuthorizationRole role) {
    Set<PermissionName> own = MyAuthorizationService.permissionsOf(actor.roles());
    if (target != null && target.id().equals(actor.id())) {
      return Optional.of("You cannot change your own account - another administrator does that.");
    }
    if (target != null && !own.containsAll(MyAuthorizationService.permissionsOf(target.roles()))) {
      return Optional.of(target.name() + " holds rights beyond your own - only an administrator"
          + " with at least those rights may change the account.");
    }
    if (role != null && !own.containsAll(MyAuthorizationService.permissionsOf(EnumSet.of(role)))) {
      return Optional.of(role.name() + " carries rights beyond your own - you may only grant or"
          + " revoke roles within your own rights.");
    }
    return Optional.empty();
  }

  /**
   * SL098: the directory's current record of the signed-in administrator; empty without a
   * signed-in subject or when the account no longer exists.
   */
  private static Optional<MyUser> currentAdministrator() {
    return SubjectStores.subjectStore().currentSubject(MyUser.class)
        .flatMap(subject -> DemoUserDirectoryProvider.directory().findById(subject.id()));
  }

  /** The directory's refusal, or empty when it made the change. */
  private static Optional<UserDirectoryError> refusalOf(Result<MyUser, UserDirectoryError> result) {
    return result.fold(changed -> Optional.empty(), Optional::of);
  }

  /**
   * SB38-B: tells the administrator why the directory refused a change. Nothing was written,
   * so no version changes.
   */
  private void reportRefusal(UserDirectoryError error, MyUser user) {
    warn(switch (error) {
      case LAST_ADMINISTRATOR -> user.name() + " is the last administrator and keeps the ADMIN"
          + " role - grant it to another account first.";
      case UNKNOWN_USER -> user.name() + " no longer exists.";
      case USERNAME_TAKEN -> "The username is already taken.";
      case PASSWORD_REJECTED -> "The password was rejected.";
    });
    refresh();
  }

  private void refresh() {
    DemoUserDirectory directory = DemoUserDirectoryProvider.directory();
    List<MyUser> users = directory.all()
        .sorted(Comparator.comparing(MyUser::id))
        .toList();
    grid.setItems(users);
  }

  private static void success(String message) {
    Notification notification = Notification.show(
        message, 2500, Notification.Position.BOTTOM_END);
    notification.addThemeVariants(NotificationVariant.LUMO_SUCCESS);
  }

  private static void warn(String message) {
    Notification notification = Notification.show(
        message, 3000, Notification.Position.BOTTOM_END);
    notification.addThemeVariants(NotificationVariant.LUMO_WARNING);
  }

  /**
   * The roles the signed-in administrator may grant - the {@code ComboBox} items (SL098): every
   * role whose permissions lie within the administrator's own. Empty without a signed-in
   * administrator. Convenience only; the click handlers enforce the rule.
   */
  static Set<AuthorizationRole> selectableRoles() {
    EnumSet<AuthorizationRole> grantable = EnumSet.noneOf(AuthorizationRole.class);
    currentAdministrator().ifPresent(actor -> {
      Set<PermissionName> own = MyAuthorizationService.permissionsOf(actor.roles());
      Arrays.stream(AuthorizationRole.values())
          .filter(role -> own.containsAll(MyAuthorizationService.permissionsOf(EnumSet.of(role))))
          .forEach(grantable::add);
    });
    return grantable;
  }
}
