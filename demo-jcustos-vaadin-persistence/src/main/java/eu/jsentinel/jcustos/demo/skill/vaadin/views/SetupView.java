package eu.jsentinel.jcustos.demo.skill.vaadin.views;

import eu.jsentinel.jcustos.bootstrap.CreateInitialAdminCommand;
import eu.jsentinel.jcustos.bootstrap.InitialAdminCreationResult;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationVariant;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapWiring;

/**
 * One-time setup form. Reachable on first start (before any admin
 * exists); on subsequent visits {@link #beforeEnter} forwards to
 * {@code MyLoginView}.
 *
 * <p>The bootstrap token is written to {@link BootstrapWiring#DEFAULT_TOKEN_FILE} (owner-only)
 * by {@link BootstrapWiring} at JVM start; the console shows only the path of that file, never
 * the token (SL081). The operator pastes it here together with a chosen admin
 * username + password.
 *
 * <p>The view is intentionally NOT embedded in {@code MainLayout}:
 * the layout's drawer assumes a working user / session model, which
 * doesn't yet exist before the first admin is created. Standalone
 * {@code @Route} keeps the setup surface minimal. {@code @PublicRoute}
 * keeps it reachable under {@code denyByDefault(true)} (JS-SEC-085).
 */
@PublicRoute
@Route(SetupView.NAV)
public class SetupView extends Composite<Div> implements BeforeEnterObserver {

  public static final String NAV = "setup";

  private final PasswordField tokenField = new PasswordField("Bootstrap token");
  private final TextField usernameField = new TextField("Admin username");
  private final PasswordField passwordField = new PasswordField("New password");
  private final PasswordField confirmField = new PasswordField("Repeat password");
  private final TextField displayNameField = new TextField("Display name (optional)");
  private final TextField emailField = new TextField("Email (optional)");

  public SetupView() {
    H2 heading = new H2("Initial administrator setup");
    Paragraph hint = new Paragraph(
        "The bootstrap token was written at startup to "
            + BootstrapWiring.DEFAULT_TOKEN_FILE.toAbsolutePath()
            + "; read it from that file. It authorises the one-time creation of the first administrator. "
            + "Paste it together with a chosen username and password.");

    tokenField.setWidthFull();
    usernameField.setWidthFull();
    usernameField.setValue("admin");
    passwordField.setWidthFull();
    confirmField.setWidthFull();
    displayNameField.setWidthFull();
    emailField.setWidthFull();

    Button submit = new Button("Create administrator", e -> submit());
    submit.addThemeVariants(ButtonVariant.LUMO_PRIMARY);

    VerticalLayout form = new VerticalLayout(
        heading, hint,
        tokenField, usernameField,
        passwordField, confirmField,
        displayNameField, emailField,
        submit);
    form.setMaxWidth("520px");
    getContent().add(form);
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    if (!BootstrapWiring.instance().stateService().bootstrapRequired()) {
      event.forwardTo(MyLoginView.class);
    }
  }

  private void submit() {
    String token = tokenField.getValue();
    String username = usernameField.getValue();
    String password = passwordField.getValue();
    String confirm = confirmField.getValue();
    if (token == null || token.isBlank()
        || username == null || username.isBlank()
        || password == null || password.isEmpty()) {
      error("Token, username and password are required.");
      return;
    }
    if (!password.equals(confirm)) {
      error("Passwords do not match.");
      return;
    }

    InitialAdminCreationResult result = BootstrapWiring.instance().bootstrapService()
        .createInitialAdmin(new CreateInitialAdminCommand(
            token, username, password.toCharArray(),
            blankToNull(displayNameField.getValue()),
            blankToNull(emailField.getValue()),
            // SL001 (CWE-778): the request address reaches the bootstrap audit events
            VaadinClientAddress.current().orElse(null)));
    tokenField.clear();
    passwordField.clear();
    confirmField.clear();

    switch (result) {
      case InitialAdminCreationResult.Created created -> {
        success("Administrator '" + created.username() + "' created. You can now log in.");
        UI.getCurrent().navigate(MyLoginView.class);
      }
      case InitialAdminCreationResult.AlreadyInitialized ignored -> {
        info("System already initialised — redirecting to login.");
        UI.getCurrent().navigate(MyLoginView.class);
      }
      case InitialAdminCreationResult.InvalidBootstrapToken ignored ->
          error("Bootstrap token rejected.");
      case InitialAdminCreationResult.PasswordPolicyViolation policy ->
          error(policy.reason() == null ? "Password rejected by policy." : policy.reason());
      case InitialAdminCreationResult.InvalidUsername invalid ->
          error(invalid.reason() == null ? "Invalid username." : invalid.reason());
      case InitialAdminCreationResult.InternalError ignored ->
          error("Internal error during setup. Please retry.");
    }
  }

  private static String blankToNull(String value) {
    return value == null || value.isBlank() ? null : value;
  }

  private static void success(String message) {
    Notification n = Notification.show(message, 3000, Notification.Position.BOTTOM_END);
    n.addThemeVariants(NotificationVariant.LUMO_SUCCESS);
  }

  private static void info(String message) {
    Notification.show(message, 3000, Notification.Position.BOTTOM_END);
  }

  private static void error(String message) {
    Notification n = Notification.show(message, 4000, Notification.Position.BOTTOM_END);
    n.addThemeVariants(NotificationVariant.LUMO_ERROR);
  }
}
