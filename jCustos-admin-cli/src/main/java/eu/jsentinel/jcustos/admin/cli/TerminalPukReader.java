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

import java.io.Console;
import java.io.InputStream;
import java.io.PrintStream;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * The reader behind {@link PukReader#terminal()} and {@link PukReader#terminalOrStandardInput()}
 * (SC005, since 00.87.00): the console without echo; without a console it refuses, or - only
 * when standard input is allowed - reads one line of it after saying that the input is not
 * hidden. Package-private so that a test can supply the console; {@link Console} is sealed and
 * cannot be built in a test, so only the path without a console is reachable there.
 */
final class TerminalPukReader implements PukReader {

  private final Supplier<Console> console;
  private final InputStream in;
  private final PrintStream promptSink;
  private final boolean standardInputAllowed;

  /**
   * @param console              supplies the console, {@code null} when there is none; non-null
   * @param in                   standard input; non-null
   * @param promptSink           where the prompt and the notice go; non-null
   * @param standardInputAllowed whether one line of {@code in} may be read without a console
   */
  TerminalPukReader(Supplier<Console> console, InputStream in, PrintStream promptSink,
                    boolean standardInputAllowed) {
    this.console = Objects.requireNonNull(console, "console must not be null");
    this.in = Objects.requireNonNull(in, "in must not be null");
    this.promptSink = Objects.requireNonNull(promptSink, "promptSink must not be null");
    this.standardInputAllowed = standardInputAllowed;
  }

  @Override
  public Result<SecretValue, String> read(String prompt) {
    Objects.requireNonNull(prompt, "prompt must not be null");
    Console terminal = console.get();
    if (terminal == null) {
      if (!standardInputAllowed) {
        // SC005: never fall back to a read with the terminal's echo on
        return Result.failure(NO_TERMINAL);
      }
      promptSink.println(NOT_HIDDEN_NOTICE);
      return PukReader.from(in, promptSink).read(prompt);
    }
    char[] typed = terminal.readPassword("%s", prompt);
    if (typed == null) {
      return Result.failure("no PUK was entered");
    }
    try {
      return Result.success(SecretValue.ofChars(typed));
    } finally {
      Arrays.fill(typed, '\0');
    }
  }
}
