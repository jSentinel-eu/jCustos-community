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
package eu.jsentinel.jcustos.logout.vaadin;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.SubjectId;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinServletRequest;
import com.vaadin.flow.server.VaadinServletService;
import jakarta.servlet.http.HttpServletMapping;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.MappingMatch;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL221 (CWE-684): the default logout target of {@link VaadinLogoutService} lies below the context
 * path and the servlet prefix of the application. The servlet request is a JDK dynamic proxy over
 * {@link HttpServletRequest} that answers the context path and the servlet mapping, wrapped in a
 * real {@link VaadinServletRequest}; the browser-side redirect is read from the pending JavaScript
 * of a real browserless UI. No mocking framework.
 */
@DisplayName("SL221 — the default logout target stays inside the application")
class VaadinLogoutServiceContextPathTest extends BrowserlessTest {

  private final SubjectId alice = SubjectId.of("alice");
  private VaadinRequest previousRequest;
  private boolean requestReplaced;

  @AfterEach
  void restore() {
    if (requestReplaced) {
      CurrentInstance.set(VaadinRequest.class, previousRequest);
    }
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("context path /app: the default gateway sends the browser to /app/login, never to /login")
  void contextPath_realGateway_redirectsBelowTheContextPath() {
    navigate(Fixture.class);
    UI ui = UI.getCurrent();
    ui.getInternals().dumpPendingJavaScriptInvocations();
    deployedUnder("/app", pathMapping("/*"));

    StringBuilder pending = new StringBuilder();
    DefaultVaadinLogoutGateway real = new DefaultVaadinLogoutGateway();
    // the real gateway; the JavaScript it queues is read before the session closes
    VaadinLogoutGateway reading = new VaadinLogoutGateway() {
      @Override public void redirectTo(String routePath) {
        real.redirectTo(routePath);
        pending.append(ui.getInternals().dumpPendingJavaScriptInvocations().stream()
            .map(invocation -> invocation.getInvocation().getExpression() + " "
                + invocation.getInvocation().getParameters())
            .collect(Collectors.joining("\n")));
      }

      @Override public void closeVaadinSession() {
        real.closeVaadinSession();
      }

      @Override public void invalidateHttpSession() {
        real.invalidateHttpSession();
      }

      @Override public void closeOtherUis(String routePath) {
        real.closeOtherUis(routePath);
      }

      @Override public String currentSessionId() {
        return real.currentSessionId();
      }
    };

    new VaadinLogoutService<>(new VaadinLogoutServiceTest.RecordingSubjectStore(), String.class,
        reading).logout(alice, LogoutScope.CurrentSession);

    assertTrue(pending.toString().contains("/app/login"), "until 00.86.00 the target was /login: " + pending);
    assertFalse(pending.toString().matches("(?s).*[^p]/login.*"), "no host-absolute /login: " + pending);
  }

  @Test
  @DisplayName("context path /app: the target is /app/login")
  void contextPath_targetBelowTheContextPath() {
    assertEquals("/app/login", logoutTarget("/app", pathMapping("/*")));
  }

  @Test
  @DisplayName("Vaadin servlet mapped to /ui/*: the target is /app/ui/login")
  void servletPrefix_targetBelowTheServletPath() {
    assertEquals("/app/ui/login", logoutTarget("/app", pathMapping("/ui/*")));
  }

  @Test
  @DisplayName("a configured login route: /app/signin")
  void configuredLoginRoute_targetBelowTheContextPath() {
    JCustosServiceResolver.setLoginRouteName("signin");
    assertEquals("/app/signin", logoutTarget("/app", pathMapping("/*")));
  }

  @Test
  @DisplayName("root context: the target stays /login")
  void rootContext_targetUnchanged() {
    assertEquals("/login", logoutTarget("", pathMapping("/*")));
  }

  @Test
  @DisplayName("a default (/) mapping adds no prefix: its servlet path is the request path")
  void defaultMapping_addsNoPrefix() {
    assertEquals("/app/login", logoutTarget("/app", mapping(MappingMatch.DEFAULT, "/")));
  }

  @Test
  @DisplayName("AllSessionsOfSubject: the caller's own session goes to /app/login")
  void allSessions_callerRedirectedBelowTheContextPath() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    navigate(Fixture.class);
    deployedUnder("/app", pathMapping("/*"));
    VaadinLogoutServiceTest.RecordingGateway gateway = new VaadinLogoutServiceTest.RecordingGateway();

    new VaadinLogoutService<>(new VaadinLogoutServiceTest.SubjectBoundStore("alice"), String.class,
        gateway).logout(alice, LogoutScope.AllSessionsOfSubject);

    assertEquals("/app/login", gateway.redirectTarget);
  }

  @Test
  @DisplayName("an explicit target is handed on unchanged")
  void explicitTarget_unchanged() {
    navigate(Fixture.class);
    deployedUnder("/app", pathMapping("/*"));
    VaadinLogoutServiceTest.RecordingGateway gateway = new VaadinLogoutServiceTest.RecordingGateway();

    new VaadinLogoutService<>(new VaadinLogoutServiceTest.RecordingSubjectStore(), String.class,
        gateway, "/elsewhere", false, false).logout(alice, LogoutScope.CurrentSession);

    assertEquals("/elsewhere", gateway.redirectTarget);
    assertEquals("/elsewhere", gateway.otherUisTarget);
  }

  /** Runs a logout through the convenience constructor and returns where it redirected. */
  private String logoutTarget(String contextPath, HttpServletMapping mapping) {
    navigate(Fixture.class);
    deployedUnder(contextPath, mapping);
    VaadinLogoutServiceTest.RecordingGateway gateway = new VaadinLogoutServiceTest.RecordingGateway();
    new VaadinLogoutService<>(new VaadinLogoutServiceTest.RecordingSubjectStore(), String.class,
        gateway).logout(alice, LogoutScope.CurrentSession);
    assertEquals(VaadinLoginRoute.loginLocation(), gateway.redirectTarget,
        "the service and the shared helper agree");
    return gateway.redirectTarget;
  }

  /** Binds a servlet request of an application deployed under {@code contextPath}. */
  private void deployedUnder(String contextPath, HttpServletMapping mapping) {
    if (!requestReplaced) {
      previousRequest = VaadinRequest.getCurrent();
      requestReplaced = true;
    }
    HttpServletRequest servletRequest = (HttpServletRequest) Proxy.newProxyInstance(
        HttpServletRequest.class.getClassLoader(), new Class<?>[]{HttpServletRequest.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "getContextPath" -> contextPath;
          case "getHttpServletMapping" -> mapping;
          case "getServletPath" -> "";
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "ContextPathRequest[" + contextPath + "]";
          default -> method.getReturnType() == boolean.class ? false
              : method.getReturnType() == int.class ? 0
              : method.getReturnType() == long.class ? 0L
              : null;
        });
    CurrentInstance.set(VaadinRequest.class,
        new VaadinServletRequest(servletRequest, (VaadinServletService) VaadinServletService.getCurrent()));
  }

  private static HttpServletMapping pathMapping(String pattern) {
    return mapping(MappingMatch.PATH, pattern);
  }

  private static HttpServletMapping mapping(MappingMatch match, String pattern) {
    return new HttpServletMapping() {
      @Override public String getMatchValue() {
        return "";
      }

      @Override public String getPattern() {
        return pattern;
      }

      @Override public String getServletName() {
        return "vaadin";
      }

      @Override public MappingMatch getMappingMatch() {
        return match;
      }
    };
  }

  @Route("test/sl221-logout")
  public static class Fixture extends Composite<Div> {
  }
}
