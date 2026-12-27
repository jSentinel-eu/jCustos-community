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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JS-SEC-137: the demo keeps no password in clear text and has no fixed-password
 * account unless the development switch asks for it; JS-SEC-124 / SB80: the CLI asks
 * up to three times per run and reports a lockout, which lasts as long as the process.
 */
class DemoSecurityAlignmentTest {

  @BeforeAll
  static void seedDemoAccounts() {
    UserDirectory.instance().seedInsecureDemoAccounts();
  }

  @Test
  @DisplayName("JS-SEC-137: passwords are stored as hashes of the credential pipeline")
  void passwordsAreHashed() {
    String stored = UserDirectory.instance().storedPasswordHash("alice").orElseThrow();
    assertTrue(stored.startsWith("$pwh$"), "envelope expected");
    assertFalse(stored.contains("alice"), "no clear-text password in the store");
  }

  @Test
  @DisplayName("JS-SEC-137: the seed switch is off by default")
  void seedSwitchIsOffByDefault() {
    assertFalse(UserDirectory.insecureSeedAccountsRequested());
  }

  @Test
  @DisplayName("JS-SEC-124 / SB80: the in-memory throttle locks within one process only; a lockout ends the prompts at once")
  void inProcessLockoutEndsThePrompts() throws Exception {
    // The runs share the JVM and with it the resolver's in-memory counters - a real restart of
    // this demo would begin at zero, as its accounts do (SB80).
    String first = run(wrongPrompts("nobody-lockout", DemoApp.MAX_LOGIN_PROMPTS));
    assertEquals(DemoApp.MAX_LOGIN_PROMPTS, count(first, "Username: "), first);
    assertFalse(first.contains("Account locked"), first);

    String second = run(wrongPrompts("nobody-lockout", DemoApp.MAX_LOGIN_PROMPTS));
    assertTrue(second.contains("Account locked. Try again in"), "failures 4 and 5 lock: " + second);

    String third = run(wrongPrompts("nobody-lockout", DemoApp.MAX_LOGIN_PROMPTS));
    assertEquals(1, count(third, "Username: "), "a lockout ends the prompts: " + third);
    assertTrue(third.contains("Account locked. Try again in"), third);
    assertTrue(third.contains("Login failed."), third);
  }

  @Test
  @DisplayName("SB80: one run asks up to three times; a correct password on a later prompt logs in")
  void promptsWithinOneRun() throws Exception {
    String failed = run(wrongPrompts("librarian", DemoApp.MAX_LOGIN_PROMPTS)
        + "librarian\nlibrarian\n");
    assertEquals(DemoApp.MAX_LOGIN_PROMPTS, count(failed, "Username: "), failed);
    assertTrue(failed.contains("Login failed."), failed);
    assertFalse(failed.contains("Welcome"), failed);

    String retried = run("librarian\nwrong-a\nlibrarian\nlibrarian\nquit\n");
    assertEquals(1, count(retried, "Login rejected."), retried);
    assertTrue(retried.contains("Welcome,"), retried);
  }

  @Test
  @DisplayName("SB80: the banner says that lockouts last as long as the process")
  void bannerNamesTheProcessScope() throws Exception {
    assertTrue(run("").contains("Login lockouts last as long as this process"));
  }

  private static String wrongPrompts(String username, int prompts) {
    StringBuilder input = new StringBuilder();
    for (int prompt = 1; prompt <= prompts; prompt++) {
      input.append(username).append('\n').append("guess-").append(prompt).append('\n');
    }
    return input.toString();
  }

  private static int count(String text, String needle) {
    int count = 0;
    for (int at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
      count++;
    }
    return count;
  }

  private static String run(String input) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream print = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      BufferedReader reader = new BufferedReader(new StringReader(input));
      new DemoApp(reader, print, SecretPrompt.visibleInput(reader, print)).run();
    }
    return bytes.toString(StandardCharsets.UTF_8);
  }
}
