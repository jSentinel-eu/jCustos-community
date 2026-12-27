package eu.jsentinel.jcustos.demo.skill.vaadin.views.admin;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import com.vaadin.flow.component.Composite;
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
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.PreflightPasswordPolicy;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.VersionBumper;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.HomeButton;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MainLayout;

import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * Hardening-skill replacement: same UI, but every mutation now calls
 * {@link VersionBumper#bump(Object)} so the affected user's open
 * sessions reroute to login on the next navigation, and new passwords
 * pass through {@link PasswordPreflight} - as part of the directory's
 * account policy, which {@code UserDirectory.createUser} applies together
 * with the minimum length (SL066). Until 00.86.00 the dialog called the
 * preflight itself and applied no minimum length. New accounts get their id from
 * the directory ({@code UserDirectory.createUser}), never the id of a
 * deleted account (RF10), so a session the version bump missed cannot
 * pick up the roles of an account created later. A change the directory
 * cannot store is not applied (SB77); a deletion that fails that way still
 * bumps the version, because the administrator meant to remove the account.
 * The directory never replaces an account and never loses its last
 * administrator (SB38-B, CWE-694, CWE-754): a taken username is reported as
 * such, and deleting the last account with the {@code ADMIN} role or
 * revoking that role from it is refused with a warning. A refused change
 * writes nothing and bumps no version.
 *
 * <p>Every change names the administrator who made it (SL114, CWE-778): the
 * view reads the signed-in administrator once per action and hands the
 * subject id to the directory, which audits it as {@code createdBy},
 * {@code deletedBy}, {@code assignedBy} or {@code revokedBy}. Without a
 * signed-in subject - the session ended while the view was open - the
 * change is refused instead of being audited as "anonymous or system".
 */
@Route(value = AdminRolesView.NAV, layout = MainLayout.class)
@RequiresPermission("admin:roles")
public class AdminRolesView extends Composite<VerticalLayout> {

  public static final String NAV = "admin/roles";

  /**
   * SL114: the notice of a change refused because the session has no signed-in administrator.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String NO_ACTING_ADMINISTRATOR =
      "Your session has no signed-in administrator any more - sign in again. Nothing was changed.";

  private final Grid<User> grid = new Grid<>(User.class, false);

  public AdminRolesView() {
    VerticalLayout root = getContent();
    root.setSizeFull();
    root.setSpacing(false);
    root.getThemeList().add("spacing-s");

    root.add(new H1("Role administration"));
    root.add(new Paragraph(
        "Admin-only. Mutations emit RoleAssigned / RoleRevoked / UserCreated "
            + "/ UserDeleted audit events and bump the per-subject JCustosVersion — "
            + "the affected user is forced back to login on their next navigation."));

    grid.setSizeFull();
    grid.setPageSize(50);
    grid.addColumn(User::id).setHeader("Id").setWidth("4em").setFlexGrow(0);
    grid.addColumn(User::name).setHeader("Name").setWidth("14em").setFlexGrow(0);
    grid.addColumn(u -> u.roles().stream().map(Enum::name).sorted().toList().toString())
        .setHeader("Roles").setFlexGrow(1);
    grid.addComponentColumn(this::buildRoleEditor).setHeader("Modify").setWidth("28em").setFlexGrow(0);
    grid.addComponentColumn(this::buildDeleteButton).setHeader("Delete").setWidth("7em").setFlexGrow(0);

    Button newUser = new Button("New user", VaadinIcon.PLUS_CIRCLE.create(), e -> openCreateUserDialog());
    newUser.addThemeVariants(ButtonVariant.LUMO_PRIMARY);

    HorizontalLayout toolbar = new HorizontalLayout(newUser);
    HomeButton.forStandalone(getClass()).ifPresent(toolbar::add);
    toolbar.setSpacing(true);
    root.add(toolbar);
    root.add(grid);
    root.setFlexGrow(1, grid);
    refresh();
  }

  private HorizontalLayout buildRoleEditor(User user) {
    ComboBox<AuthorizationRole> select = new ComboBox<>();
    select.setItems(AuthorizationRole.values());
    select.setItemLabelGenerator(Enum::name);
    select.setPlaceholder("role");

    Button assign = new Button("Assign", VaadinIcon.PLUS.create(), e -> {
      AuthorizationRole role = select.getValue();
      if (role == null) {
        warn("Pick a role first.");
        return;
      }
      if (user.roles().contains(role)) {
        warn("Already assigned.");
        return;
      }
      Optional<String> actor = actingAdministrator();
      if (actor.isEmpty()) {
        warn(NO_ACTING_ADMINISTRATOR);
        return;
      }
      Optional<UserDirectoryError> refused =
          refusalOf(UserDirectoryProvider.directory().assignRole(user.id(), role, actor.get()));
      if (refused.isPresent()) {
        reportRefusal(refused.get(), user);
        return;
      }
      VersionBumper.bump(user);
      success("Granted " + role.name() + " to " + user.name()
          + " — their session will reroute to login on the next click.");
      refresh();
    });
    assign.addThemeVariants(ButtonVariant.LUMO_PRIMARY, ButtonVariant.LUMO_SMALL);

    Button revoke = new Button("Revoke", VaadinIcon.MINUS.create(), e -> {
      AuthorizationRole role = select.getValue();
      if (role == null) {
        warn("Pick a role first.");
        return;
      }
      if (!user.roles().contains(role)) {
        warn("Not assigned.");
        return;
      }
      Optional<String> actor = actingAdministrator();
      if (actor.isEmpty()) {
        warn(NO_ACTING_ADMINISTRATOR);
        return;
      }
      Optional<UserDirectoryError> refused =
          refusalOf(UserDirectoryProvider.directory().revokeRole(user.id(), role, actor.get()));
      if (refused.isPresent()) {
        reportRefusal(refused.get(), user);
        return;
      }
      VersionBumper.bump(user);
      success("Revoked " + role.name() + " from " + user.name()
          + " — their session will reroute to login on the next click.");
      refresh();
    });
    revoke.addThemeVariants(ButtonVariant.LUMO_TERTIARY, ButtonVariant.LUMO_SMALL);

    HorizontalLayout row = new HorizontalLayout(select, assign, revoke);
    row.setSpacing(true);
    return row;
  }

  private Button buildDeleteButton(User user) {
    Button delete = new Button(VaadinIcon.TRASH.create(), e -> confirmDelete(user));
    delete.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_TERTIARY,
        ButtonVariant.LUMO_SMALL);
    return delete;
  }

  private void confirmDelete(User user) {
    ConfirmDialog dialog = new ConfirmDialog();
    dialog.setHeader("Delete user");
    dialog.setText("Permanently remove '" + user.name() + "' (id=" + user.id() + ")?");
    dialog.setCancelable(true);
    dialog.setConfirmText("Delete");
    dialog.setConfirmButtonTheme("error primary");
    dialog.addConfirmListener(e -> {
      Optional<String> actor = actingAdministrator();
      if (actor.isEmpty()) {
        warn(NO_ACTING_ADMINISTRATOR);
        return;
      }
      Optional<UserDirectoryError> refused;
      try {
        refused = refusalOf(UserDirectoryProvider.directory().deleteUser(user.id(), actor.get()));
      } catch (RuntimeException | Error failure) {
        // SB77: the account stays when its deletion cannot be stored, but the
        // administrator meant to remove it - its sessions end all the same
        VersionBumper.bump(user);
        warn("The deletion of " + user.name() + " could not be stored; the account stays,"
            + " its sessions end on the next navigation.");
        throw failure;
      }
      if (refused.isPresent()) {
        reportRefusal(refused.get(), user);
        return;
      }
      VersionBumper.bump(user);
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
    // SL066: a hint only - the directory's policy decides
    UserDirectoryProvider.directory().passwordPolicy().minLength().ifPresent(min ->
        password.setHelperText("At least " + min + " characters."));
    TextField displayName = new TextField("Display name");
    displayName.setPlaceholder("(defaults to username)");
    ComboBox<AuthorizationRole> role = new ComboBox<>("Initial role");
    role.setItems(AuthorizationRole.values());
    role.setItemLabelGenerator(Enum::name);
    role.setRequiredIndicatorVisible(true);
    role.setValue(AuthorizationRole.USER);

    FormLayout form = new FormLayout(username, password, displayName, role);
    dialog.add(new H3("New user"), form);

    Button save = new Button("Create", VaadinIcon.CHECK.create(), e -> {
      String u = username.getValue() == null ? "" : username.getValue().trim();
      String p = password.getValue() == null ? "" : password.getValue();
      AuthorizationRole r = role.getValue();
      if (u.isEmpty() || p.isEmpty() || r == null) {
        warn("Username, password and initial role are required.");
        return;
      }
      String display = displayName.getValue() == null || displayName.getValue().isBlank()
          ? u : displayName.getValue();
      Optional<String> actor = actingAdministrator();
      if (actor.isEmpty()) {
        warn(NO_ACTING_ADMINISTRATOR);
        return;
      }
      try {
        // RF10: the directory issues the id - never one a deleted account held
        // SL066: the directory applies its password policy before it hashes anything
        UserDirectory directory = UserDirectoryProvider.directory();
        Optional<UserDirectoryError> refused = directory
            .createUser(u, p, display, EnumSet.of(AuthorizationRole.USER, r), actor.get())
            .fold(created -> Optional.empty(), Optional::of);
        if (refused.isPresent()) {
          warn(refused.get() == UserDirectoryError.PASSWORD_POLICY_VIOLATION
              ? passwordRefusal(directory, p)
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

  /**
   * SL114 (CWE-778): the subject id of the signed-in administrator, the actor every change
   * of this view is audited with. Empty when the session has no subject any more; the caller
   * refuses the change then.
   */
  private static Optional<String> actingAdministrator() {
    return SubjectStores.subjectStore().currentSubject(User.class)
        .map(administrator -> String.valueOf(administrator.id()));
  }

  /** The directory's refusal, or empty when it made the change. */
  private static Optional<UserDirectoryError> refusalOf(Result<User, UserDirectoryError> result) {
    return result.fold(changed -> Optional.empty(), Optional::of);
  }

  /**
   * SB38-B: tells the administrator why the directory refused a change. Nothing was written,
   * so no session ends and no version changes.
   */
  private void reportRefusal(UserDirectoryError error, User user) {
    warn(switch (error) {
      case LAST_ADMINISTRATOR -> user.name() + " is the last administrator and keeps the ADMIN"
          + " role - grant it to another account first.";
      case UNKNOWN_USER -> user.name() + " no longer exists.";
      case USERNAME_TAKEN -> "The username is already taken.";
      case PASSWORD_POLICY_VIOLATION -> "The password does not pass the password policy.";
    });
    refresh();
  }

  /**
   * SL066: why the directory's password policy refused {@code password}. A password shorter
   * than the policy's minimum length is told the length; any other refusal gets one general
   * text that never names the list that matched (CWE-209). The text is derived from the
   * policy's length hint, so the policy - and the breach check - runs only once.
   */
  private static String passwordRefusal(UserDirectory directory, String password) {
    OptionalInt min = directory.passwordPolicy().minLength();
    if (min.isPresent() && password.codePointCount(0, password.length()) < min.getAsInt()) {
      return "Password must be at least " + min.getAsInt() + " characters long.";
    }
    return PreflightPasswordPolicy.REJECTED;
  }

  private void refresh() {
    UserDirectory directory = UserDirectoryProvider.directory();
    List<User> users = directory.all()
        .sorted(Comparator.comparing(User::id))
        .toList();
    grid.setItems(users);
  }

  private static void success(String message) {
    Notification n = Notification.show(message, 2500, Notification.Position.BOTTOM_END);
    n.addThemeVariants(NotificationVariant.LUMO_SUCCESS);
  }

  private static void warn(String message) {
    Notification n = Notification.show(message, 3000, Notification.Position.BOTTOM_END);
    n.addThemeVariants(NotificationVariant.LUMO_WARNING);
  }
}
