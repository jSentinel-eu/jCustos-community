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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;

import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * Reads the PUK on the host (00.86.00, S12) - from the console without echo. The PUK is never
 * taken from the command line: arguments are visible to every user of the host in the process
 * list and end up in the shell history.
 *
 * <p><strong>Without a console the terminal reader refuses (SC005, CWE-549, since
 * 00.87.00).</strong> The echo is switched off only through {@link Console#readPassword}, and
 * {@link System#console()} exists only while standard input <em>and</em> standard output are a
 * terminal: as soon as standard output is redirected ({@code | tee grant.txt},
 * {@code > grant.txt}) it is {@code null}, although the operator still types on the terminal.
 * Until 00.86.00 {@link #terminal()} then read standard input with the echo of the terminal
 * switched on, so the emergency PUK appeared in plain text on the screen, in the scrollback and
 * in every session recording - and stayed valid whenever the command ended before the PUK was
 * replaced. {@link #terminal()} now answers a failure without reading a byte. Reading a piped
 * PUK is a deliberate choice: {@link #terminalOrStandardInput()} (the CLI option
 * {@code --puk-input stdin}) or {@link #from(InputStream, PrintStream)}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface PukReader {

  /**
   * @param prompt the prompt; non-null
   * @return the PUK as typed (the caller destroys it), or why none could be read
   */
  Result<SecretValue, String> read(String prompt);

  /**
   * The refusal of {@link #terminal()} without a console (SC005).
   *
   * @since 00.87.00
   */
  String NO_TERMINAL = "no terminal for a hidden prompt: do not redirect standard output, or pass"
      + " --puk-input stdin to read a piped PUK";

  /**
   * The notice {@link #terminalOrStandardInput()} writes before it reads standard input (SC005).
   *
   * @since 00.87.00
   */
  String NOT_HIDDEN_NOTICE = "the PUK is read from standard input; the input is not hidden";

  /**
   * The console without echo ({@link Console#readPassword}). Without a console - under JDK 26
   * whenever standard input or standard output is not a terminal - the reader answers
   * {@link #NO_TERMINAL} and reads nothing (SC005, since 00.87.00; until 00.86.00 it read one
   * line of standard input with the terminal's echo on).
   *
   * @return the reader
   */
  static PukReader terminal() {
    return new TerminalPukReader(System::console, System.in, System.err, false);
  }

  /**
   * The console without echo when there is one; otherwise one line of standard input, after
   * {@link #NOT_HIDDEN_NOTICE} on standard error. For automated runs that pipe the PUK in
   * ({@code --puk-input stdin}); typed on a terminal whose standard output is redirected, the
   * PUK is visible.
   *
   * @return the reader
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  static PukReader terminalOrStandardInput() {
    return new TerminalPukReader(System::console, System.in, System.err, true);
  }

  /**
   * One line of {@code in}, at most {@link EmergencyPukFormat#MAX_PRESENTED_LENGTH} characters.
   *
   * @param in         the input, UTF-8; non-null
   * @param promptSink where the prompt goes; non-null
   * @return the reader
   */
  static PukReader from(InputStream in, PrintStream promptSink) {
    Objects.requireNonNull(in, "in must not be null");
    Objects.requireNonNull(promptSink, "promptSink must not be null");
    return prompt -> {
      promptSink.print(prompt);
      promptSink.flush();
      char[] line = new char[EmergencyPukFormat.MAX_PRESENTED_LENGTH + 1];
      int length = 0;
      try {
        Reader reader = new InputStreamReader(in, StandardCharsets.UTF_8);
        int c;
        while ((c = reader.read()) >= 0 && c != '\n') {
          if (c == '\r') {
            continue;
          }
          if (length == line.length) {
            return Result.failure("the PUK is too long");
          }
          line[length++] = (char) c;
        }
        if (length == 0) {
          return Result.failure("no PUK was entered");
        }
        char[] typed = Arrays.copyOf(line, length);
        try {
          return Result.success(SecretValue.ofChars(typed));
        } finally {
          Arrays.fill(typed, '\0');
        }
      } catch (IOException readFailure) {
        return Result.failure("the PUK could not be read");
      } finally {
        Arrays.fill(line, '\0');
      }
    };
  }
}
