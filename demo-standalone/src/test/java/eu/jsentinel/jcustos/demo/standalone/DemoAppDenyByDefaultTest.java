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
package eu.jsentinel.jcustos.demo.standalone;

import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.standalone.SecuredProxy;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL078 (JS-SEC-085, CWE-862): {@link DemoApp#installSecurity()} starts the stack with
 * deny-by-default. Up to 00.86.00 the demo installed it without the switch: a method of a
 * secured type without a security annotation ran for every caller, signed in or not, and in
 * {@code DEVELOPMENT} mode no finding said so. Real bootstrap, real proxy, real login flow.
 */
@DisplayName("SL078 — demo-standalone starts with deny-by-default")
class DemoAppDenyByDefaultTest {

  /** A secured type of the test's own: one method forgotten, one declared open. */
  public interface ReportService {
    String forgotten();

    @PublicRoute
    String declaredOpen();
  }

  private static boolean denyByDefaultBefore;

  private final StandaloneLoginFlow<Credentials, User> flow = new StandaloneLoginFlow<>();

  @BeforeAll
  static void install() {
    denyByDefaultBefore = JCustosServiceResolver.isDenyByDefault();
    UserDirectory.instance().seedInsecureDemoAccounts();
    DemoApp.installSecurity();
  }

  @AfterEach
  void logout() {
    flow.logout();
    SubjectStores.subjectStore().deleteCurrentSubject(User.class);
  }

  @AfterAll
  static void restore() {
    JCustosServiceResolver.setDenyByDefault(denyByDefaultBefore);
  }

  @Test
  @DisplayName("the installed stack runs with deny-by-default")
  void denyByDefaultIsOn() {
    assertTrue(JCustosServiceResolver.isDenyByDefault());
  }

  @Test
  @DisplayName("an unannotated method is refused for an anonymous caller and for a signed-in one")
  void unannotatedMethodIsRefused() {
    ReportService reports = SecuredProxy.wrap(ReportService.class, new OpenReports());

    AccessDeniedException anonymous = assertThrows(AccessDeniedException.class, reports::forgotten);
    assertTrue(anonymous.getMessage().startsWith("Denied by default"), anonymous.getMessage());

    flow.login(new Credentials("admin", "admin".toCharArray()), "admin");
    AccessDeniedException signedIn = assertThrows(AccessDeniedException.class, reports::forgotten);
    assertTrue(signedIn.getMessage().startsWith("Denied by default"),
        "not even ADMIN passes a method nobody secured: " + signedIn.getMessage());
  }

  @Test
  @DisplayName("a method with @PublicRoute stays open")
  void publicRouteStaysOpen() {
    ReportService reports = SecuredProxy.wrap(ReportService.class, new OpenReports());
    assertEquals("open", reports.declaredOpen());
  }

  @Test
  @DisplayName("the annotated library commands work as before")
  void annotatedCommandsWork() throws Exception {
    String out = runWith("alice\nalice\nlist\nborrow Effective Java\nreturn Effective Java\nadd NewBook\nquit\n");
    assertTrue(out.contains("- Effective Java"), out);
    assertTrue(out.contains("OK — borrowed Effective Java"), out);
    assertTrue(out.contains("DENIED"), "MEMBER lacks book:add: " + out);
    assertFalse(out.contains("Denied by default"), "every library method is annotated: " + out);
  }

  private static String runWith(String stdin) throws Exception {
    BufferedReader in = new BufferedReader(new StringReader(stdin));
    ByteArrayOutputStream buf = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(buf, true, StandardCharsets.UTF_8)) {
      new DemoApp(in, out, SecretPrompt.visibleInput(in, out)).run();
    }
    return buf.toString(StandardCharsets.UTF_8);
  }

  private static final class OpenReports implements ReportService {
    @Override
    public String forgotten() {
      return "forgotten";
    }

    @Override
    public String declaredOpen() {
      return "open";
    }
  }
}
