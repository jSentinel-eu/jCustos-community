/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.PrintStream;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Reads a secret - a password, a one-time bootstrap token - for a standalone command-line
 * application (SL108, CWE-549, CWE-226): from the terminal without echo, into a {@code char[]}
 * the caller overwrites after use, never into a {@link String}.
 *
 * <p>Until 00.87.00 the standalone reference CLIs read every secret with
 * {@link BufferedReader#readLine()}: the input was shown on the terminal, stayed in the
 * scroll-back buffer and in every session recording, and lived on as an immutable string in the
 * heap. This class is the pattern they use instead:
 *
 * <ul>
 *   <li>{@link #terminal(BufferedReader, PrintStream)} reads through
 *       {@link Console#readPassword(String, Object...)} without echo. Without a terminal - under
 *       JDK 26 as soon as standard input or standard output is redirected - it answers
 *       {@link #NO_TERMINAL} and reads nothing, so a secret is never read with the echo on.</li>
 *   <li>{@link #terminalOrVisibleInput(BufferedReader, PrintStream)} is the deliberate choice
 *       for piped input (automation): the terminal when there is one, otherwise one line of the
 *       reader, after the label with {@link #VISIBLE_INPUT_NOTICE}.</li>
 *   <li>{@link #visibleInput(BufferedReader, PrintStream)} never asks the terminal; for tests
 *       that drive a CLI through a reader.</li>
 * </ul>
 *
 * <p>A line read from the reader is copied character by character into a {@code char[]} of at
 * most {@link #MAX_SECRET_LENGTH} characters; no {@code String} is created and the working
 * buffer is overwritten before {@link #read(String)} returns. The {@code char[]} of a success
 * belongs to the caller, who overwrites it with {@code Arrays.fill(secret, '\0')} once it has
 * been used.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SecretPrompt {

  /**
   * The refusal of {@link #terminal(BufferedReader, PrintStream)} without a terminal (SL108):
   * {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String NO_TERMINAL = "standalone/secret-prompt-no-terminal: no terminal for"
      + " a hidden prompt; run the program on a terminal, or allow visible input for piped input";

  /**
   * The failure when the input ends before a secret was read (SL108): {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String END_OF_INPUT = "standalone/secret-prompt-end-of-input: the input"
      + " ended before a secret was entered";

  /**
   * The failure when a line of the reader is longer than {@link #MAX_SECRET_LENGTH} (SL108,
   * CWE-770): {@value}. The rest of the line is skipped.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String TOO_LONG = "standalone/secret-prompt-too-long: the secret is longer"
      + " than the prompt accepts";

  /**
   * The failure when the reader throws (SL108): {@value}. The exception is not passed on, its
   * message could carry input.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String READ_FAILED = "standalone/secret-prompt-read-failed: the secret"
      + " could not be read";

  /**
   * Written after the label when a secret is read from the reader rather than the terminal
   * (SL108): {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String VISIBLE_INPUT_NOTICE = " (input will be visible): ";

  /**
   * The longest secret, in characters, read from the reader (SL108, CWE-770): {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_SECRET_LENGTH = 1024;

  private static final String HIDDEN_PROMPT_FORMAT = "%s: ";

  private final Supplier<Console> console;
  private final BufferedReader in;
  private final PrintStream out;
  private final boolean visibleInputAllowed;

  /**
   * @param console             the terminal, answering {@code null} when there is none; non-null
   * @param in                  the reader of the visible input; non-null
   * @param out                 where the label of a visible prompt goes; non-null
   * @param visibleInputAllowed whether a line of {@code in} may be read without a terminal
   */
  SecretPrompt(Supplier<Console> console, BufferedReader in, PrintStream out,
               boolean visibleInputAllowed) {
    this.console = Objects.requireNonNull(console, "console must not be null");
    this.in = Objects.requireNonNull(in, "in must not be null");
    this.out = Objects.requireNonNull(out, "out must not be null");
    this.visibleInputAllowed = visibleInputAllowed;
  }

  /**
   * The terminal without echo; without a terminal every {@link #read(String)} answers
   * {@link #NO_TERMINAL} without reading.
   *
   * @param in  the reader the application reads its other input from; non-null (not read)
   * @param out the application's output; non-null
   * @return the prompt
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static SecretPrompt terminal(BufferedReader in, PrintStream out) {
    return new SecretPrompt(SecretPrompt::systemTerminal, in, out, false);
  }

  /**
   * The terminal without echo when there is one; otherwise one line of {@code in}, after the
   * label and {@link #VISIBLE_INPUT_NOTICE} on {@code out}. Typed on a terminal whose standard
   * output is redirected, the secret is visible.
   *
   * @param in  the reader of the visible input; non-null
   * @param out where the label goes; non-null
   * @return the prompt
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static SecretPrompt terminalOrVisibleInput(BufferedReader in, PrintStream out) {
    return new SecretPrompt(SecretPrompt::systemTerminal, in, out, true);
  }

  /**
   * Always one line of {@code in}, after the label and {@link #VISIBLE_INPUT_NOTICE} on
   * {@code out}; the terminal is never asked. For tests and automation that drive a CLI
   * through a reader.
   *
   * @param in  the reader of the visible input; non-null
   * @param out where the label goes; non-null
   * @return the prompt
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static SecretPrompt visibleInput(BufferedReader in, PrintStream out) {
    return new SecretPrompt(() -> null, in, out, true);
  }

  /**
   * Reads one secret.
   *
   * @param label what is asked for, such as {@code "Password"}; non-null
   * @return the secret as entered - the caller overwrites it after use - or one of
   *         {@link #NO_TERMINAL}, {@link #END_OF_INPUT}, {@link #TOO_LONG},
   *         {@link #READ_FAILED}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Result<char[], String> read(String label) {
    Objects.requireNonNull(label, "label must not be null");
    Console terminal = console.get();
    if (terminal != null) {
      char[] typed = terminal.readPassword(HIDDEN_PROMPT_FORMAT, label);
      return typed == null ? Result.failure(END_OF_INPUT) : Result.success(typed);
    }
    if (!visibleInputAllowed) {
      // SL108: never fall back to a read with the terminal's echo on
      return Result.failure(NO_TERMINAL);
    }
    out.print(label + VISIBLE_INPUT_NOTICE);
    out.flush();
    return readLine();
  }

  /** One line of {@link #in} into a {@code char[]}, without a {@code String} in between. */
  private Result<char[], String> readLine() {
    char[] buffer = new char[MAX_SECRET_LENGTH];
    int length = 0;
    try {
      int c = in.read();
      if (c < 0) {
        return Result.failure(END_OF_INPUT);
      }
      for (; c >= 0 && c != '\n'; c = in.read()) {
        if (c == '\r') {
          continue;
        }
        if (length == buffer.length) {
          skipRestOfLine();
          return Result.failure(TOO_LONG);
        }
        buffer[length++] = (char) c;
      }
      return Result.success(Arrays.copyOf(buffer, length));
    } catch (IOException failure) {
      return Result.failure(READ_FAILED);
    } finally {
      Arrays.fill(buffer, '\0');
    }
  }

  private void skipRestOfLine() throws IOException {
    int c;
    do {
      c = in.read();
    } while (c >= 0 && c != '\n');
  }

  /**
   * The JVM's terminal, or {@code null}: since JDK 22 {@link System#console()} may answer a
   * console that is no terminal, which could not switch the echo off.
   */
  private static Console systemTerminal() {
    Console system = System.console();
    return system != null && system.isTerminal() ? system : null;
  }
}
