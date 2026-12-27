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

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL094 (CWE-799, CWE-778): the templates of the OIDC skills. The callback's error target was
 * {@code "login"}, the route of {@code OidcLoginView}, whose {@code beforeEnter} starts the
 * next authorization request - a refused callback looped between the application and the
 * provider. The back-channel registry ended sessions with a bare
 * {@code WrappedSession.invalidate()} inside a silent {@code catch (RuntimeException ignored)}.
 * The tests read the templates of this source tree; they are skipped where the skills are not
 * part of it.
 */
@DisplayName("SL094 - the OIDC skill templates: an error target without a flow, a back-channel teardown through the library")
class OidcErrorTargetSkillTemplateTest {

  private static final Path OIDC = Path.of("docs", "skills", "claude", "jcustos-vaadin-oidc",
      "references");
  private static final Path HARDENING = Path.of("docs", "skills", "claude",
      "jcustos-vaadin-oidc-hardening", "references");
  private static final Pattern ROUTE = Pattern.compile("@Route\\(\"([^\"]+)\"\\)");
  private static final Pattern ROUTE_CONSTANT =
      Pattern.compile("String ROUTE = \"([^\"]+)\";");

  @Test
  @DisplayName("the callback forwards a refused login to the error page, not to the view that starts the flow")
  void callbackErrorTarget_isTheErrorPage() throws IOException {
    String callback = template(OIDC.resolve("OidcCallbackView.java.tmpl"));
    String loginView = template(OIDC.resolve("OidcLoginView.java.tmpl"));
    String errorView = template(OIDC.resolve("OidcLoginErrorView.java.tmpl"));

    assertTrue(loginView.contains("startRequest(") && loginView.contains("void beforeEnter("),
        "premise: the login view starts the flow when it is entered");
    String loginRoute = single(ROUTE, loginView);
    String errorRoute = single(ROUTE_CONSTANT, errorView);
    assertNotEquals(loginRoute, errorRoute);
    assertTrue(callback.contains("return OidcLoginErrorView.ROUTE;"), "the error target is the error page");
    assertFalse(callback.contains("return \"" + loginRoute + "\";"),
        "until 00.87.00 the callback returned the route of the login view");
    assertEquals("login-error", errorRoute);
  }

  @Test
  @DisplayName("the error page is public and starts no flow by itself; a click leads back to the login view")
  void errorPage_startsNoFlow() throws IOException {
    String errorView = template(OIDC.resolve("OidcLoginErrorView.java.tmpl"));

    assertTrue(errorView.contains("@PublicRoute"), "the visitor is not logged in");
    assertTrue(errorView.contains("@Route(OidcLoginErrorView.ROUTE)"));
    for (String flowStart : new String[] {"BeforeEnterObserver", "void beforeEnter(", "startRequest(",
        "setLocation(", "OidcClients."}) {
      assertFalse(errorView.contains(flowStart), "the error page must not start a flow: " + flowStart);
    }
    assertTrue(errorView.contains("click -> getUI().ifPresent(ui -> ui.navigate(OidcLoginView.class))"),
        "only the button sends the browser back to the login view");
  }

  @Test
  @DisplayName("the back-channel registry ends sessions through VaadinSessionRevocation and swallows nothing")
  void backChannelRegistry_terminatesThroughTheLibrary() throws IOException {
    String registry = template(HARDENING.resolve("VaadinBackChannelSessionRegistry.java.tmpl"));

    assertTrue(registry.contains("VaadinSessionRevocation.terminate(SessionId.of(id), null)"), registry);
    assertFalse(registry.contains("catch (RuntimeException ignored)"),
        "until 00.87.00 every failure of the teardown was swallowed");
    assertTrue(registry.contains("getClass().getName()"), "a failure is logged with its class");
    assertFalse(registry.contains("getMessage()") || registry.contains("Failure.toString()"),
        "never with its message, which may carry the session id");
  }

  private static String single(Pattern pattern, String text) {
    Matcher matcher = pattern.matcher(text);
    assertTrue(matcher.find(), "no match for " + pattern);
    String value = matcher.group(1);
    assertFalse(matcher.find(), "more than one match for " + pattern);
    return value;
  }

  private static String template(Path relative) throws IOException {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      Path candidate = dir.resolve(relative);
      if (Files.isRegularFile(candidate)) {
        return Files.readString(candidate);
      }
    }
    return Assumptions.abort("the skill template is not part of this source tree: " + relative);
  }
}
