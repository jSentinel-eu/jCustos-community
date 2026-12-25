/**
 * Copyright © 2026 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.vaadin.it;

import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.page.AppShellConfigurator;
import com.vaadin.flow.component.page.Push;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinService;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.RecordingAuditSink;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The application of the SB65 end-to-end tests: a push-enabled shell, a real {@link LoginView}
 * with an in-memory credential check, and a protected view that records every UI it is
 * created for. jCustos is wired through {@link VaadinSecurity#bootstrap()}, as an
 * application does it; {@code RetiredSessionIdGuard} and the other listeners of
 * {@code jCustos-vaadin} come through {@code META-INF/services}.
 */
final class Sb65Application {

  static final String LOGIN_ROUTE = "sb65/login";
  static final String ACCOUNT_ROUTE = "sb65/account";
  static final String USER = "alice";
  static final String PASSWORD = "correct horse";

  /** Receives every audit event of the application. */
  static final RecordingAuditSink AUDIT = new RecordingAuditSink();

  /** The outcome of the bootstrap, for the tests to assert it ran. */
  static final AtomicReference<JCustosRuntime> RUNTIME = new AtomicReference<>();

  private Sb65Application() {
  }

  /** The security bootstrap, run once the Vaadin service is initialised. */
  static void bootstrap(VaadinService service) {
    VaadinService previous = VaadinService.getCurrent();
    VaadinService.setCurrent(service);
    try {
      RUNTIME.set(VaadinSecurity.bootstrap()
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(new FakeAuthorizationService<String>())
          .loginRoute(LOGIN_ROUTE)
          .audit(audit -> audit.securityAuditService(AUDIT))
          .install());
    } finally {
      VaadinService.setCurrent(previous);
    }
  }

  /** The application shell; {@code @Push} enables WebSocket push for every UI. */
  @Push
  public static final class Shell implements AppShellConfigurator {
    private static final long serialVersionUID = 1L;
  }

  /** Grants when a subject is bound to the session. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(AuthenticatedEvaluator.class)
  public @interface Sb65Authenticated { }

  /** Evaluator of {@link Sb65Authenticated}: the shared {@link CurrentSubject} facade. */
  public static final class AuthenticatedEvaluator implements AccessEvaluator<Sb65Authenticated> {
    @Override
    public AccessDecision evaluate(AccessContext context, Sb65Authenticated annotation) {
      return CurrentSubject.current().isPresent()
          ? AccessDecision.granted()
          : AccessDecision.denied(LOGIN_ROUTE, false);
    }
  }

  /** The protected view; records the id of every UI it is created for. */
  @Route(ACCOUNT_ROUTE)
  @Sb65Authenticated
  public static final class AccountView extends Div {
    private static final long serialVersionUID = 1L;

    /** The ids of the UIs this view was created for - the counter of the tests. */
    static final List<Integer> OPENED_BY_UI = new CopyOnWriteArrayList<>();

    public AccountView() {
      OPENED_BY_UI.add(UI.getCurrent().getUIId());
      setText("account data of " + CurrentSubject.current().orElse("?"));
    }
  }

  /** A real {@link LoginView} with an in-memory credential check that a test can hold. */
  @Route(LOGIN_ROUTE)
  public static final class Sb65LoginView extends LoginView {
    private static final long serialVersionUID = 1L;

    /** Counted down when a login reaches the credential check while it is held. */
    static volatile CountDownLatch entered;
    /** The held login waits for this before it checks the credentials. */
    static volatile CountDownLatch proceed;

    /** Makes the next login wait in the credential check - a slow password hash. */
    static void holdNextLogin() {
      entered = new CountDownLatch(1);
      proceed = new CountDownLatch(1);
    }

    /** Lets a held login continue; harmless when none is held. */
    static void release() {
      CountDownLatch gate = proceed;
      if (gate != null) {
        gate.countDown();
      }
    }

    static void reset() {
      release();
      entered = null;
      proceed = null;
    }

    @Override
    public boolean checkCredentials() {
      CountDownLatch gate = proceed;
      if (gate != null) {
        entered.countDown();
        try {
          if (!gate.await(30, TimeUnit.SECONDS)) {
            throw new IllegalStateException("the held login was never released");
          }
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          throw new IllegalStateException(e);
        }
      }
      if (!USER.equals(username()) || !PASSWORD.equals(password())) {
        return false;
      }
      SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      return true;
    }

    @Override
    public void navigateToApp() {
      UI.getCurrent().navigate(AccountView.class);
    }

    @Override
    public void reactOnFailedLogin() {
      // a failed login stays on the form
    }
  }
}
