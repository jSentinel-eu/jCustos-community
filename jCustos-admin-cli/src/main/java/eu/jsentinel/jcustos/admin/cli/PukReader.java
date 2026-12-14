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
 * Reads the PUK on the host (00.86.00, S12) - from the terminal without echo, or from standard
 * input when there is no terminal. The PUK is never taken from the command line: arguments are
 * visible to every user of the host in the process list and end up in the shell history.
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
   * The terminal without echo ({@link Console#readPassword}); without a terminal, one line of
   * standard input.
   *
   * @return the reader
   */
  static PukReader terminal() {
    return prompt -> {
      Console console = System.console();
      if (console == null) {
        return from(System.in, System.err).read(prompt);
      }
      char[] typed = console.readPassword("%s", prompt);
      if (typed == null) {
        return Result.failure("no PUK was entered");
      }
      try {
        return Result.success(SecretValue.ofChars(typed));
      } finally {
        Arrays.fill(typed, '\0');
      }
    };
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
