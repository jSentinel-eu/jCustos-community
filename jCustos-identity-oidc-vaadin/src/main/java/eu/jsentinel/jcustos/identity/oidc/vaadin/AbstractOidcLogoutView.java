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
package eu.jsentinel.jcustos.identity.oidc.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.identity.oidc.RpInitiatedLogoutInitiator;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.vaadin.VaadinLoginRoute;
import eu.jsentinel.jcustos.oidc.api.LogoutInitiator;
import eu.jsentinel.jcustos.oidc.api.LogoutRequest;
import eu.jsentinel.jcustos.oidc.api.PostLogoutRedirectRefusedException;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.router.RouteConfiguration;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;

import java.io.Serial;
import java.io.Serializable;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reusable base for the Vaadin OIDC RP-initiated-logout route (V00.78). The
 * consumer maps it to a {@code @Route} (e.g. {@code "logout"}) and supplies the
 * {@code end_session_endpoint} + {@link LogoutRequest}.
 *
 * <p><strong>What a logout does (JS-SEC-147, CWE-613, CWE-460).</strong> The view builds the
 * end-session redirect while the subject is still bound (a consumer may derive the
 * {@code id_token_hint} from it) and then ends the local session <em>in any case</em> - also
 * when {@link #endSessionEndpoint()}, {@link #logoutRequest()}, the initiator or
 * {@link #onBeforeLogout()} throws:
 * <ol>
 *   <li>{@code SessionPolicy.onLogout} is notified,</li>
 *   <li>the subject is removed from the {@code SubjectStore} (JS-SEC-028),</li>
 *   <li>a bound token credential, the security-version snapshot and the facts of the
 *       federated login ({@link VaadinFederatedLogin}, SB82) are cleared,</li>
 *   <li>{@code LogoutPerformed} is audited,</li>
 *   <li>{@link #onBeforeLogout()} runs,</li>
 *   <li>the browser is sent to the provider's end-session URL - or, when that URL could not
 *       be computed, to {@link #localLogoutTarget()} with a WARN in the log,</li>
 *   <li>the Vaadin session is closed and the HTTP session invalidated.</li>
 * </ol>
 * Until 00.84.00 the redirect was requested through {@code getUI()}, which is empty while the
 * view is being entered, so the provider was never reached; the local teardown removed the
 * subject only and was skipped altogether when a step before it threw.
 *
 * <p><strong>Who may trigger it (JS-SEC-147, CWE-352).</strong> Merely navigating to the route
 * logs nobody out: a foreign page could send the browser there and end both the local and
 * the single-sign-on session. The view performs the logout only when the request carries a
 * single-use token that was minted for this session - link to the route with
 * {@link #logoutLocation(Class)}:
 * <pre>{@code
 *   Button signOut = new Button("Sign out",
 *       click -> UI.getCurrent().navigate(AbstractOidcLogoutView.logoutLocation(OidcLogoutView.class)));
 * }</pre>
 * Without a valid token the view shows a confirmation button; its click is an ordinary
 * Vaadin RPC, which a foreign page cannot forge. Its texts come from
 * {@link #confirmationMessage()} and {@link #confirmationButtonText()}, which since 00.84.20
 * look up {@value #KEY_CONFIRMATION_MESSAGE} and {@value #KEY_CONFIRMATION_BUTTON} in the
 * application's {@code I18NProvider} and fall back to the English texts.
 *
 * <p><strong>Where the provider may send the user afterwards (JS-SEC-089, CWE-601).</strong>
 * The view builds the end-session URL with {@link #initiator()}. Its default,
 * {@code new RpInitiatedLogoutInitiator()}, has no allowlist and refuses every
 * {@code post_logout_redirect_uri}; a view whose {@link #logoutRequest()} names one overrides
 * {@link #initiator()} and lists the permitted targets. Until 00.84.00 the initiator was a
 * private field that forwarded any target, so only the provider's registration stood between
 * a request-derived target and an open redirect.
 */
public abstract class AbstractOidcLogoutView extends Div implements BeforeEnterObserver, HasLogger {

  /**
   * Publishes the {@code LogoutPerformed} of the federated logout (SC088, since 00.87.00): a
   * failing audit sink is reported as {@code audit/sink-failure}, never propagated. Static, as
   * the view is serialisable and the publisher is not.
   */
  private static final SafeAuditPublisher AUDIT =
      new SafeAuditPublisher(AbstractOidcLogoutView.class);

  /** Test seam (SC088): the publisher of the federated logout's {@code LogoutPerformed}. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }

  /**
   * Query parameter that carries the single-use logout token.
   *
   * @since 00.84.00
   */
  public static final String LOGOUT_TOKEN_PARAMETER = "logout-token";

  /**
   * Element id of the confirmation button shown when no valid token arrived.
   *
   * @since 00.84.00
   */
  public static final String CONFIRM_BUTTON_ID = "oidc-logout-confirm";

  /**
   * Translation key of the text above the confirmation button, the default of
   * {@link #confirmationMessage()}; no parameters, fallback "Do you want to sign out?".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_CONFIRMATION_MESSAGE = "jcustos.logout.confirmation.message";

  /**
   * Translation key of the caption of the confirmation button, the default of
   * {@link #confirmationButtonText()}; no parameters, fallback "Sign out".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_CONFIRMATION_BUTTON = "jcustos.logout.confirmation.button";

  /**
   * Reason code of the WARN line written when the end-session redirect cannot be computed - an
   * override of {@link #initiator()}, {@link #endSessionEndpoint()} or {@link #logoutRequest()}
   * threw (SL208). The line names this code and the class of the exception, never its message.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String LOG_LOGOUT_REDIRECT_FAILED = "oidc/logout-redirect-failed";

  /**
   * Reason code of the WARN line written when the initiator refused the
   * {@code post_logout_redirect_uri} ({@link PostLogoutRedirectRefusedException}, JS-SEC-089).
   * The line never repeats the refused target (SL208).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String LOG_LOGOUT_REDIRECT_REFUSED = "oidc/logout-redirect-refused";

  private static final String FALLBACK_CONFIRMATION_MESSAGE = "Do you want to sign out?";
  private static final String FALLBACK_CONFIRMATION_BUTTON = "Sign out";

  /** How many unused logout tokens a session keeps; the oldest is dropped beyond that. */
  static final int MAX_PENDING_TOKENS = 8;

  private static final SecureRandom RANDOM = new SecureRandom();

  /**
   * @implSpec Called once per logout, inside the guarded computation of the redirect; an
   *     exception is handled as for {@link #logoutRequest()} - logged with its class only.
   * @return the OP {@code end_session_endpoint} (from discovery / config).
   */
  protected abstract URI endSessionEndpoint();

  /**
   * @implSpec Called once per logout, inside the guarded computation of the redirect. A
   *     {@code RuntimeException} thrown here leads to {@link #localLogoutTarget()}; it is logged
   *     with its class and {@value #LOG_LOGOUT_REDIRECT_FAILED} only, never with its message,
   *     which may quote the ID token or a request parameter (SL208, CWE-117, CWE-532).
   * @return the logout parameters (id_token_hint, post_logout_redirect_uri, state). A
   *     {@code post_logout_redirect_uri} is sent only if {@link #initiator()} allows it.
   */
  protected abstract LogoutRequest logoutRequest();

  /**
   * The initiator that turns {@link #endSessionEndpoint()} and {@link #logoutRequest()} into
   * the provider's end-session URL (JS-SEC-089, CWE-601).
   *
   * <p>The default, {@code new RpInitiatedLogoutInitiator()}, has no allowlist: it refuses
   * every {@code post_logout_redirect_uri} and logs {@code oidc/logout-redirect-unvalidated}
   * once per JVM. A refused target is handled like any other failure of the computation - the
   * local session ends and the browser goes to {@link #localLogoutTarget()}, so the provider's
   * session is <em>not</em> ended. A view that sends a {@code post_logout_redirect_uri} names
   * the permitted targets, usually the ones registered for the client at the provider:
   * <pre>{@code
   *   protected LogoutInitiator initiator() {
   *     return new RpInitiatedLogoutInitiator(
   *         PostLogoutRedirectValidator.allowOnly(URI.create("https://app.example/signed-out")));
   *   }
   * }</pre>
   *
   * @implSpec Called once per logout, inside the guarded computation of the redirect: a
   *     {@code RuntimeException} or a {@code null} result leads to {@link #localLogoutTarget()}
   *     like a refused target. The exception is logged with its class only (SL208); a refused
   *     target ({@link PostLogoutRedirectRefusedException}) with
   *     {@value #LOG_LOGOUT_REDIRECT_REFUSED}, never with the target.
   * @return the initiator for this logout; never {@code null}
   * @since 00.84.00
   */
  protected LogoutInitiator initiator() {
    return new RpInitiatedLogoutInitiator();
  }

  /**
   * Additional teardown hook, run after the default local teardown of subject, token
   * credential and snapshot and before the session is closed (default: no-op).
   *
   * @implSpec The base class already ends the local session (JS-SEC-028, JS-SEC-147) so a
   *     logout never leaves the RP session authenticated after the OP session ends. Override
   *     this for <em>extra</em> teardown - removing a {@code SessionStore} record, say; do not
   *     treat it as the <em>only</em> teardown path. A {@code RuntimeException} thrown here is
   *     logged and does not stop the logout.
   */
  protected void onBeforeLogout() {
  }

  /**
   * Where the browser goes when the provider's end-session URL cannot be computed - the
   * provider publishes no {@code end_session_endpoint}, the {@code post_logout_redirect_uri}
   * is refused, the request cannot be built. The local session is ended in any case; this
   * only decides what the user sees afterwards.
   *
   * @return a location for {@code Page.setLocation}; the default is the login route below
   *     the context path of the current request and, since 00.87.00 (SL221), below the prefix
   *     of a Vaadin servlet mapped to a path such as {@code /ui/*}:
   *     {@link VaadinLoginRoute#loginLocation()}, the target {@code VaadinLogoutService} uses as
   *     well. Until the exit review of 00.84.00 the context path was left out, and an
   *     application deployed under one sent the user to a page outside it (XR09-4); until
   *     00.86.00 the servlet prefix was left out, and without a current request the target was
   *     {@code /} plus the route name, which the browser resolves against the root of the host
   *     - it is now the bare route name, resolved against the application's {@code base href}.
   * @since 00.84.00
   */
  protected String localLogoutTarget() {
    return VaadinLoginRoute.loginLocation();
  }

  /**
   * The text above the confirmation button. Since 00.84.20 the default is the translation of
   * {@value #KEY_CONFIRMATION_MESSAGE} in the application's {@code I18NProvider}, else
   * "Do you want to sign out?" as before; an override wins over both.
   *
   * @return the text above the confirmation button.
   */
  protected String confirmationMessage() {
    return VaadinTranslations.tr(this, KEY_CONFIRMATION_MESSAGE, FALLBACK_CONFIRMATION_MESSAGE);
  }

  /**
   * The caption of the confirmation button. Since 00.84.20 the default is the translation of
   * {@value #KEY_CONFIRMATION_BUTTON} in the application's {@code I18NProvider}, else
   * "Sign out" as before; an override wins over both.
   *
   * @return the caption of the confirmation button.
   */
  protected String confirmationButtonText() {
    return VaadinTranslations.tr(this, KEY_CONFIRMATION_BUTTON, FALLBACK_CONFIRMATION_BUTTON);
  }

  /**
   * JS-SEC-147 (CWE-352): the location of a logout route including a fresh single-use token
   * bound to the current session. Use it for every link or button that is meant to log the
   * user out without a further click. The result is relative to the application's base URL,
   * as {@code UI.navigate(String)} and {@code RouterLink} expect it.
   *
   * @param logoutView the application's logout route
   * @return for example {@code logout?logout-token=…}
   * @throws IllegalStateException when no Vaadin session is bound to the thread
   * @since 00.84.00
   */
  public static String logoutLocation(Class<? extends AbstractOidcLogoutView> logoutView) {
    Objects.requireNonNull(logoutView, "logoutView");
    String route = RouteConfiguration.forSessionScope().getUrl(logoutView);
    return route + "?" + LOGOUT_TOKEN_PARAMETER + "=" + mintLogoutToken();
  }

  /**
   * JS-SEC-147 (CWE-352): mints a single-use logout token for the current session. The value
   * is URL-safe. A session keeps at most {@value #MAX_PENDING_TOKENS} unused tokens.
   *
   * @return the token to pass as the {@value #LOGOUT_TOKEN_PARAMETER} query parameter
   * @throws IllegalStateException when no Vaadin session is bound to the thread
   * @since 00.84.00
   */
  public static String mintLogoutToken() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      throw new IllegalStateException(
          "No active VaadinSession - a logout token is bound to the session it is minted in");
    }
    byte[] random = new byte[32];
    RANDOM.nextBytes(random);
    String token = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    PendingLogoutTokens pending = session.getAttribute(PendingLogoutTokens.class);
    if (pending == null) {
      pending = new PendingLogoutTokens();
      session.setAttribute(PendingLogoutTokens.class, pending);
    }
    pending.add(token);
    return token;
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    List<String> tokens = event.getLocation().getQueryParameters().getParameters()
        .get(LOGOUT_TOKEN_PARAMETER);
    String token = tokens == null || tokens.isEmpty() ? null : tokens.get(0);
    if (consumeLogoutToken(token)) {
      // JS-SEC-147 (CWE-613): the component is not attached while it is being entered, so
      // getUI() is empty here - the UI of the navigation event is the one to redirect.
      performLogout(event.getUI());
      return;
    }
    // JS-SEC-147 (CWE-352): no proof that this session asked for the logout - ask.
    showConfirmation();
  }

  private void showConfirmation() {
    removeAll();
    Button confirm = new Button(confirmationButtonText(),
        click -> performLogout(click.getSource().getUI().orElseGet(UI::getCurrent)));
    confirm.setId(CONFIRM_BUTTON_ID);
    add(new Paragraph(confirmationMessage()), confirm);
  }

  private static boolean consumeLogoutToken(String token) {
    if (token == null || token.isBlank()) {
      return false;
    }
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return false;
    }
    PendingLogoutTokens pending = session.getAttribute(PendingLogoutTokens.class);
    return pending != null && pending.consume(token);
  }

  /**
   * JS-SEC-147 (CWE-613, CWE-460): the redirect is computed first, the local teardown is in
   * the {@code finally} - whatever the computation does, the session ends.
   */
  private void performLogout(UI ui) {
    VaadinSession session = VaadinSession.getCurrent();
    String redirect = null;
    try {
      // RF02: build the OP logout request while the subject is still bound.
      // JS-SEC-089 (CWE-601): the initiator decides which post_logout_redirect_uri may be sent.
      LogoutInitiator initiator = Objects.requireNonNull(initiator(), "initiator()");
      redirect = initiator.buildLogoutUri(endSessionEndpoint(), logoutRequest()).toString();
    } catch (PostLogoutRedirectRefusedException refused) {
      // SL208 (CWE-117, CWE-532): a reason code - the message names the refused target, which
      // may come from the request
      logger().warn("{}: the initiator refused the post_logout_redirect_uri. The local session is "
          + "ended and the browser is sent to the local logout target instead of the identity "
          + "provider.", LOG_LOGOUT_REDIRECT_REFUSED);
    } catch (RuntimeException redirectFailure) {
      // SL208 (RF33, XR09-3; CWE-117, CWE-532): the class only - the message of an exception from
      // the application's initiator(), endSessionEndpoint() or logoutRequest() may quote the ID
      // token or a request parameter, line breaks included
      logger().warn("{}: the end-session redirect could not be computed ({}). The local session is "
          + "ended and the browser is sent to the local logout target instead of the identity "
          + "provider.", LOG_LOGOUT_REDIRECT_FAILED, redirectFailure.getClass().getName());
    } finally {
      // SL221: the local target is resolved while request and session are intact - after the
      // teardown the request that carries context path and servlet prefix may be gone
      String target = redirect != null ? redirect : localTargetOrNull();
      tearDownLocalIdentity(session);
      sendBrowserTo(ui, target);
      closeAndInvalidate(session);
    }
  }

  private String localTargetOrNull() {
    try {
      return localLogoutTarget();
    } catch (RuntimeException targetFailure) {
      logger().warn("OIDC logout: the local logout target could not be computed: {}",
          targetFailure.getClass().getName());
      return null;
    }
  }

  private void sendBrowserTo(UI ui, String target) {
    try {
      if (ui != null && target != null) {
        ui.getPage().setLocation(target);
      }
    } catch (RuntimeException navigationFailure) {
      // the class only: the message can repeat the target URL, which carries the id_token_hint
      logger().warn("OIDC logout: sending the browser on failed: {}", navigationFailure.getClass().getName());
    }
  }

  /**
   * The steps of {@code VaadinLogoutService}, each one guarded: none may stop the others.
   * <p>
   * JS-SEC-097 (CWE-1041): subject lookup, removal and the audited id go through
   * {@link CurrentSubject}. A subject store that cannot be read yields no subject - there is
   * still a session to end - and {@link CurrentSubject#clear()} still tries the removal.
   */
  private void tearDownLocalIdentity(VaadinSession session) {
    Object subject = CurrentSubject.current().orElse(null);
    // the resolver's id, else the identity handle; never toString(), never empty
    String subjectId = subject == null ? null : CurrentSubject.subjectIdOf(subject);
    // JS-SEC-117 (CWE-532, CWE-522): the policy and the LogoutPerformed event see the
    // reference of the session id, never the session cookie.
    String sessionId = SessionRef.ofNullable(sessionIdOf(session));
    Instant now = Instant.now();

    try {
      JCustosServiceResolver.sessionPolicy().onLogout(
          new SessionContext<>(subject, sessionId, now, now, null, Map.of()));
    } catch (RuntimeException ignored) {
      // never block the logout flow
    }
    // best effort, never throws; the session is closed below regardless
    CurrentSubject.clear();
    try {
      JCustosServiceResolver.findTokenCredentialStore().ifPresent(TokenCredentialStore::clear);
    } catch (RuntimeException ignored) {
      // the session is closed below regardless
    }
    try {
      VaadinJCustosVersionContext.clear(session);
    } catch (RuntimeException ignored) {
      // the session is closed below regardless
    }
    // SB82 (CWE-863): the facts of the federated login end with it; never throws
    VaadinFederatedLogin.clear(session);
    if (subject != null) {
      // SC088 (CWE-778, CWE-390): never block the logout flow because the audit sink failed, but
      // report the lost event; the event and the sink are built and resolved inside the guard
      AUDIT.publish(null,
          () -> new LogoutPerformed(now, subjectId, sessionId, LogoutScope.CurrentSession));
    }
    try {
      onBeforeLogout();
    } catch (RuntimeException hookFailure) {
      // RF33: the class only - the message of the application's exception may carry what the
      // hook worked on (a user name, a file path, a token)
      logger().warn("OIDC logout: onBeforeLogout() failed with {}, the logout continues",
          hookFailure.getClass().getName());
    }
  }

  private static void closeAndInvalidate(VaadinSession session) {
    if (session == null) {
      return;
    }
    WrappedSession wrapped = null;
    try {
      wrapped = session.getSession();
      session.close();
    } catch (RuntimeException ignored) {
      // continue with the HTTP session
    }
    try {
      if (wrapped != null) {
        wrapped.invalidate();
      }
    } catch (RuntimeException alreadyInvalidated) {
      // nothing left to invalidate
    }
  }

  private static String sessionIdOf(VaadinSession session) {
    try {
      WrappedSession wrapped = session == null ? null : session.getSession();
      return wrapped == null ? null : wrapped.getId();
    } catch (RuntimeException ignored) {
      return null;
    }
  }

  /** The unused logout tokens of one session; bounded, single-use, compared in constant time. */
  static final class PendingLogoutTokens implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final Deque<String> tokens = new ArrayDeque<>();

    void add(String token) {
      tokens.addLast(token);
      while (tokens.size() > MAX_PENDING_TOKENS) {
        tokens.removeFirst();
      }
    }

    boolean consume(String candidate) {
      byte[] presented = candidate.getBytes(StandardCharsets.UTF_8);
      boolean found = false;
      for (Iterator<String> it = tokens.iterator(); it.hasNext();) {
        if (MessageDigest.isEqual(it.next().getBytes(StandardCharsets.UTF_8), presented)) {
          it.remove();
          found = true;
        }
      }
      return found;
    }

    int size() {
      return tokens.size();
    }
  }
}
