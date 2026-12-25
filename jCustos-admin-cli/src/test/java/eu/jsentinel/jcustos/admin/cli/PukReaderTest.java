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
package eu.jsentinel.jcustos.admin.cli;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC005 (00.87.00, CWE-549): without a console the terminal reader refuses instead of reading
 * standard input with the terminal's echo on; only when standard input is allowed explicitly it
 * reads one line, after saying that the input is not hidden. {@link java.io.Console} is sealed,
 * so the console is absent here; {@code PukReaderPtyTest} covers a real terminal. No mocks.
 */
@DisplayName("SC005 - PukReader without a console")
class PukReaderTest {

  private static final String SYNTHETIC_PUK = "SYNTHETIC-PUK-0000-1111";
  private static final String PROMPT = "PUK of the emergency access: ";

  private final byte[] typed = (SYNTHETIC_PUK + "\n").getBytes(StandardCharsets.UTF_8);
  private final ByteArrayInputStream in = new ByteArrayInputStream(typed);
  private final ByteArrayOutputStream promptBytes = new ByteArrayOutputStream();
  private final PrintStream promptSink = new PrintStream(promptBytes, true, StandardCharsets.UTF_8);

  private String prompts() {
    return promptBytes.toString(StandardCharsets.UTF_8);
  }

  @Test
  @DisplayName("terminal only: refused, and not a byte of standard input is read")
  void refusesWithoutConsole() {
    Result<SecretValue, String> read =
        new TerminalPukReader(() -> null, in, promptSink, false).read(PROMPT);

    Result.Failure<SecretValue, String> refused = assertInstanceOf(Result.Failure.class, read);
    assertTrue(refused.error().contains("no terminal for a hidden prompt"), refused.error());
    assertEquals(PukReader.NO_TERMINAL, refused.error());
    assertEquals(typed.length, in.available(), "standard input must stay untouched");
    assertFalse(prompts().contains(PROMPT), "no prompt: nothing is asked for");
  }

  @Test
  @DisplayName("standard input allowed: one line is read, after the notice that it is not hidden")
  void readsStandardInputWhenAllowed() {
    Result<SecretValue, String> read =
        new TerminalPukReader(() -> null, in, promptSink, true).read(PROMPT);

    try (SecretValue puk = read.getOrThrow()) {
      assertEquals(SYNTHETIC_PUK, new String(puk.asChars()));
    }
    assertTrue(prompts().contains("not hidden"), prompts());
    assertTrue(prompts().contains(PukReader.NOT_HIDDEN_NOTICE), prompts());
    assertTrue(prompts().indexOf(PukReader.NOT_HIDDEN_NOTICE) < prompts().indexOf(PROMPT),
        "the notice comes before the prompt");
  }

  @Test
  @DisplayName("the public factories keep their contracts on a JVM without a console")
  void publicFactories() {
    assumeTrue(System.console() == null, "only meaningful without a console, as under Maven");
    Result<SecretValue, String> read = PukReader.terminal().read(PROMPT);
    Result.Failure<SecretValue, String> refused = assertInstanceOf(Result.Failure.class, read);
    assertEquals(PukReader.NO_TERMINAL, refused.error());
  }
}
