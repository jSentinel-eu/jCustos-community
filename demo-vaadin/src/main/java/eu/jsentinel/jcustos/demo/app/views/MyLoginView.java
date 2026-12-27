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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.app.security.services.DemoSessionStoreProvider;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationVariant;
import com.vaadin.flow.component.select.Select;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.demo.app.security.model.Credentials;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.demo.app.security.services.MyAuthenticationService;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import static eu.jsentinel.jcustos.demo.app.views.MyLoginView.NAV;

@PublicRoute
@Route(NAV)
public class MyLoginView
    extends LoginView
    implements HasLogger, BeforeEnterObserver {

  public static final String NAV = "login";

  /**
   * Audit reason of a login whose account was deleted while the login was in progress
   * (SB40).
   */
  public static final String REASON_SUBJECT_REMOVED = "subject-removed-during-login";

  /**
   * Audit reason of a login whose session could not be recorded in the session inventory
   * (SL106): an unrecorded session cannot be revoked, so the login is undone.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_SESSION_NOT_RECORDED = "session-not-recorded";

  public static final String DEMO_GROUPS_ID = "my-login-view-demo-groups";

  //TODO demo for customizing the LoginView
  private final Select<String> select = new Select<>() {{
    setId(DEMO_GROUPS_ID);
    setItems("Option one", "Option two");
    setPlaceholder("select group");
//    setLabel("GroupSelector");
    addValueChangeListener(event -> Notification.show("finally you made a choice.. " + event.getValue()));
  }};


  private final AuthenticationService<Credentials, MyUser> authenticationService
      = JCustosServiceResolver.authenticationService();

  /** SL106: set by {@link #onSessionRotated} when the session could not be recorded. */
  private boolean sessionNotRecorded;

  public MyLoginView() {
    super();
    //adding custom element to LoginView
    setCustomElements(select);
  }

  @Override
  public void reactOnFailedLogin() {
    logger().info("Ohhh no, Wrong Credentials..");
    LoginAttemptDecision decision = currentLockoutDecision(username());
    if (decision instanceof LoginAttemptDecision.LockedOut lockout) {
      showLockoutBanner(lockout);
      return;
    }
    Notification.show("Credentials not accepted..");
  }

  /**
   * Asks the configured {@link LoginAttemptPolicy} whether the username
   * is currently throttled. The library {@link LoginView} has recorded the
   * failure before it calls {@link #reactOnFailedLogin()} (JS-SEC-124), so
   * the decision reflects the state <em>after</em> the just-rejected
   * attempt — a lockout that attempt produced surfaces here.
   */
  private static LoginAttemptDecision currentLockoutDecision(String username) {
    if (username == null || username.isBlank()) {
      return LoginAttemptDecision.allowed();
    }
    try {
      LoginAttemptPolicy policy = JCustosServiceResolver.loginAttemptPolicy();
      // JS-SEC-123: peek, not beforeAttempt - since 00.84.00 beforeAttempt reserves
      // the attempt it allows, and a mere look must not hold a slot.
      return policy.peek(
          LoginAttemptContext.now(username, currentClientAddress(), null));
    } catch (RuntimeException ignored) {
      return LoginAttemptDecision.allowed();
    }
  }

  /** JS-SEC-061: resolved through the registered ClientAddressResolver, never getRemoteAddr() directly. */
  private static String currentClientAddress() {
    return VaadinClientAddress.current().orElse(null);
  }

  /**
   * JS-SEC-124: the library {@link LoginView} asks the {@link LoginAttemptPolicy} before
   * it checks the credentials and calls this method when the attempt is refused - the
   * decision arrives here, there is nothing to look up.
   */
  @Override
  protected void reactOnLockedOut(LoginAttemptDecision.LockedOut lockout) {
    // SL089 (CWE-117, CWE-532): the event type only. The user name is unfiltered client input -
    // a line break in it forges log lines, and a password typed into the wrong field would
    // land in the log; the library's audit events record the name filtered.
    logger().info("Login throttled");
    showLockoutBanner(lockout);
  }

  private static void showLockoutBanner(LoginAttemptDecision.LockedOut lockout) {
    long seconds = Math.max(1L, lockout.remaining().toSeconds());
    String message = "Account locked — " + lockout.failedAttempts()
        + " failed attempts. Try again in " + formatDuration(seconds) + ".";
    Notification notification = Notification.show(
        message, 6000, Notification.Position.TOP_CENTER);
    notification.addThemeVariants(NotificationVariant.LUMO_ERROR);
  }

  private static String formatDuration(long seconds) {
    if (seconds < 60) {
      return seconds + " s";
    }
    long minutes = seconds / 60;
    long rest = seconds % 60;
    if (minutes < 60) {
      return rest == 0 ? minutes + " min" : minutes + " min " + rest + " s";
    }
    long hours = minutes / 60;
    long restMin = minutes % 60;
    return restMin == 0 ? hours + " h" : hours + " h " + restMin + " min";
  }

  /**
   * Runs after {@code LoginSessionRotation.afterLogin} has recorded the session and captured
   * the security-version snapshot. The bound user is read again first (SB40, CWE-367): see
   * {@link #refreshBoundSubject()}.
   */
  @Override
  public void navigateToApp() {
    if (sessionNotRecorded) {
      // SL106: onSessionRotated has ended the session - the login is refused
      reactOnUndoneLogin();
      return;
    }
    if (!refreshBoundSubject()) {
      return;
    }
    //TODO redundant definition - see MyLoginListener
    UI.getCurrent()
      .navigate(MainView.class);
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    if (BootstrapWiring.instance().stateService().bootstrapRequired()) {
      event.forwardTo(SetupView.class);
    }
  }

  /**
   * Checks the credentials once and binds the user that check returned (SB40, CWE-367): one
   * directory read and one key derivation per login, so the checked and the bound user are
   * the same. Returns {@code true} only when a user was bound.
   */
  @Override
  public boolean checkCredentials() {
    final String username = username();
    final String password = password();
    // SL089 (CWE-117, CWE-532): no log line with the user name here - before the check it is
    // not even certain that the value is a user name and not a mistyped password
    final Credentials credentials = new Credentials(username, password);
    final Optional<MyUser> user = authenticate(credentials);
    user.ifPresent(u -> SubjectStores.subjectStore().setCurrentSubject(u, MyUser.class));
    return user.isPresent();
  }

  /**
   * The user the registered authentication service accepts for {@code credentials}. With
   * {@link MyAuthenticationService} that is one call: the check returns the user it verified
   * (SB40). Another registered service is asked the classic way, check first, then the
   * subject.
   */
  private Optional<MyUser> authenticate(Credentials credentials) {
    if (authenticationService instanceof MyAuthenticationService mine) {
      return mine.authenticate(credentials);
    }
    return authenticationService.checkCredentials(credentials)
        ? Optional.ofNullable(authenticationService.loadSubject(credentials))
        : Optional.empty();
  }

  /**
   * Reads the bound user from the directory again, now that the session is recorded and its
   * security-version snapshot is taken (SB40, CWE-367). A role revoked or an account deleted
   * between the password check and the snapshot raised the version <em>before</em> the
   * snapshot, so the drift detection would never call this session stale, and the session
   * record did not exist yet when the role administration looked for the user's sessions.
   * This read sees every such change; a change after it ends the session through the
   * snapshot or the session record.
   * <ul>
   *   <li>The account is gone (or no user is bound): the session ends with
   *       {@value #REASON_SUBJECT_REMOVED} and the login fails.</li>
   *   <li>The account changed: the current record is bound instead.</li>
   * </ul>
   *
   * @return {@code true} when the login may go on
   */
  private boolean refreshBoundSubject() {
    Optional<MyUser> bound = SubjectStores.subjectStore().currentSubject(MyUser.class);
    Optional<MyUser> fresh =
        bound.flatMap(user -> DemoUserDirectoryProvider.directory().findById(user.id()));
    if (fresh.isEmpty()) {
      logger().warn("Login refused: the account was removed while the login was in progress.");
      VaadinSessionRevocation.endCurrentSession(REASON_SUBJECT_REMOVED);
      reactOnUndoneLogin();
      return false;
    }
    if (!fresh.get().equals(bound.get())) {
      SubjectStores.subjectStore().setCurrentSubject(fresh.get(), MyUser.class);
    }
    return true;
  }

  /** Tells the user that the login failed, after the session of the login has been ended. */
  private void reactOnUndoneLogin() {
    try {
      reactOnFailedLogin();
    } catch (RuntimeException reactionFailure) {
      // the session of this UI has just been ended; a reaction that cannot render in it
      // must not turn the refusal into an error page
      logger().warn("reactOnFailedLogin failed after the login was undone: {}",
          reactionFailure.getClass().getName());
    }
  }

  /**
   * JS-SEC-060 (CWE-384): the session is recorded only after the HTTP session
   * id rotated, so the inventory row carries the id that lives on. Recording
   * inside {@link #checkCredentials()} would persist the retired id.
   * <p>
   * SL106 (CWE-390, CWE-613): a session that cannot be recorded cannot be revoked by an
   * administrator either, so it does not stay signed in. The session ends with
   * {@value #REASON_SESSION_NOT_RECORDED} and {@link #navigateToApp()} refuses the login.
   */
  @Override
  protected void onSessionRotated(String previousSessionId, String currentSessionId) {
    sessionNotRecorded = false;
    SubjectStores.subjectStore().currentSubject(MyUser.class)
        .filter(user -> !recordSession(user, currentSessionId))
        .ifPresent(user -> {
          sessionNotRecorded = true;
          VaadinSessionRevocation.endCurrentSession(REASON_SESSION_NOT_RECORDED);
        });
  }

  /**
   * Persists a {@link SessionRecord} for {@code user} into the demo's
   * {@link DemoSessionStoreProvider#sessionStore() SessionStore} so the
   * Phase-8a {@code SessionManagementView} renders a real inventory
   * row. The record is keyed by the reference of the session id, never by
   * the id itself: the id is the session cookie, and whoever reads the
   * inventory must not be able to take the session over (JS-SEC-117,
   * CWE-522). The per-request revocation check and
   * {@code VaadinSessionRevocation.revoke} look the live session up by
   * the same reference.
   * <p>
   * SL106 (CWE-390): a failure is no longer swallowed. It is logged at WARN with the class of
   * the exception only - neither the message nor the session id, which is the session cookie -
   * and reported as {@code false}, so {@link #onSessionRotated(String, String)} ends the
   * session. A Vaadin session without an HTTP session id has nothing to record.
   *
   * @return {@code false} if the store refused the record
   */
  private boolean recordSession(MyUser user, String sessionId) {
    if (sessionId == null || sessionId.isBlank()) {
      return true;
    }
    try {
      Instant now = Instant.now(Clock.systemUTC());
      SessionId recordId = DemoSessionStoreProvider.recordIdOf(sessionId);
      DemoSessionStoreProvider.sessionStore().save(new SessionRecord(
          recordId,
          SubjectId.of(user.id().toString()),
          TenantId.DEFAULT,
          now,
          now,
          JCustosVersion.INITIAL,
          SessionStatus.ACTIVE));
      // SL106: noted in the session, so sign-out and the session-destroy listener remove it
      DemoSessionStoreProvider.remember(VaadinSession.getCurrent(), recordId);
      return true;
    } catch (RuntimeException failure) {
      logger().warn("The session could not be recorded in the session inventory ({}); the "
          + "login is undone, because an unrecorded session cannot be revoked",
          failure.getClass().getName());
      return false;
    }
  }
}
