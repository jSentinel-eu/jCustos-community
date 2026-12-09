package eu.jsentinel.jcustos.demo.skill.vaadin.views;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.MyAuthenticationService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import static eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView.NAV;

/**
 * Replacement for the {@code vaadin-jcustos} login view —
 * additionally forwards to {@link SetupView} when no administrator
 * exists yet ({@link BootstrapWiring#stateService bootstrapRequired}).
 */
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

  private final AuthenticationService<Credentials, User> authenticationService
      = JCustosServiceResolver.authenticationService();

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
    Credentials credentials = new Credentials(username(), password());
    Optional<User> user = authenticate(credentials);
    user.ifPresent(u -> SubjectStores.subjectStore().setCurrentSubject(u, User.class));
    return user.isPresent();
  }

  @Override
  public void reactOnFailedLogin() {
    logger().info("Login rejected — invalid credentials");
    Notification.show("Credentials not accepted.");
  }

  /**
   * Runs after {@code LoginSessionRotation.afterLogin} has recorded the session and captured
   * the security-version snapshot. The bound user is read again first (SB40, CWE-367): see
   * {@link #refreshBoundSubject()}.
   */
  @Override
  public void navigateToApp() {
    if (!refreshBoundSubject()) {
      return;
    }
    UI.getCurrent().navigate(DashboardView.class);
  }

  /**
   * The user the registered authentication service accepts for {@code credentials}. With
   * {@link MyAuthenticationService} that is one call: the check returns the user it verified
   * (SB40). Another registered service is asked the classic way, check first, then the
   * subject.
   */
  private Optional<User> authenticate(Credentials credentials) {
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
    Optional<User> bound = SubjectStores.subjectStore().currentSubject(User.class);
    Optional<User> fresh =
        bound.flatMap(user -> UserDirectoryProvider.directory().findById(user.id()));
    if (fresh.isEmpty()) {
      logger().warn("Login refused: the account was removed while the login was in progress.");
      VaadinSessionRevocation.endCurrentSession(REASON_SUBJECT_REMOVED);
      try {
        reactOnFailedLogin();
      } catch (RuntimeException reactionFailure) {
        // the session of this UI has just been ended; a reaction that cannot render in it
        // must not turn the refusal into an error page
        logger().warn("reactOnFailedLogin failed after the login was undone: {}",
            reactionFailure.getClass().getName());
      }
      return false;
    }
    if (!fresh.get().equals(bound.get())) {
      SubjectStores.subjectStore().setCurrentSubject(fresh.get(), User.class);
    }
    return true;
  }

  /**
   * JS-SEC-060 (CWE-384): the session is recorded only after the HTTP session
   * id rotated, so the inventory row carries the id that lives on. Recording
   * inside {@link #checkCredentials()} would persist the retired id.
   */
  @Override
  protected void onSessionRotated(String previousSessionId, String currentSessionId) {
    SubjectStores.subjectStore().currentSubject(User.class)
        .ifPresent(user -> recordSession(user, currentSessionId));
  }

  /**
   * Records a {@link SessionRecord} so the {@code /admin/sessions} view
   * has something to render. The record is keyed by the reference of the
   * session id, never by the id itself: the id is the session cookie, and
   * whoever reads the inventory must not be able to take the session over
   * (JS-SEC-117, CWE-522). The per-request revocation check and
   * {@code VaadinSessionRevocation.revoke} look the live session up by the
   * same reference. Best-effort: any failure is swallowed — session
   * bookkeeping must not block login.
   */
  private static void recordSession(User user, String sessionId) {
    if (sessionId == null || sessionId.isBlank()) return;
    try {
      Instant now = Instant.now(Clock.systemUTC());
      SessionStoreProvider.sessionStore().save(new SessionRecord(
          SessionId.of(SessionRef.of(sessionId)),
          SubjectId.of(user.id().toString()),
          TenantId.DEFAULT,
          now, now,
          JCustosVersion.INITIAL,
          SessionStatus.ACTIVE));
    } catch (RuntimeException ignored) {
      // session bookkeeping must not block login
    }
  }
}
