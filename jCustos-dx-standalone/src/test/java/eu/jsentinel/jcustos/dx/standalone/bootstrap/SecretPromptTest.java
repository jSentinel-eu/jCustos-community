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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.Reader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL108 (CWE-549, CWE-226): {@link SecretPrompt} reads a secret into a {@code char[]} and never
 * with the echo of the terminal on. {@link java.io.Console} is sealed and cannot be built in a
 * test, so the path without a terminal is the one exercised here; the hidden prompt on a TTY was
 * checked by hand ({@code java -cp ... Main} on a terminal: the password is not shown). Real
 * readers, no mocks.
 */
@DisplayName("SecretPrompt - secrets without echo, into char[] (SL108)")
class SecretPromptTest {

  private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
  private final PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);

  @Test
  @DisplayName("without a terminal and without the switch nothing is read")
  void noTerminalRefusesWithoutReading() throws IOException {
    BufferedReader in = new BufferedReader(new StringReader("geheim\nnext\n"));
    SecretPrompt prompt = new SecretPrompt(() -> null, in, out, false);

    Result<char[], String> read = prompt.read("Password");

    Result.Failure<char[], String> refused = assertInstanceOf(Result.Failure.class, read);
    assertEquals(SecretPrompt.NO_TERMINAL, refused.error());
    assertEquals("geheim", in.readLine(), "the reader still holds the first line");
    assertEquals("", output(), "no prompt for an input that is not read");
  }

  @Test
  @DisplayName("terminal(...) refuses in a JVM without a terminal, as a test fork is")
  void terminalFactoryRefusesWithoutTerminal() throws IOException {
    BufferedReader in = new BufferedReader(new StringReader("geheim\n"));

    Result<char[], String> read = SecretPrompt.terminal(in, out).read("Password");

    assertTrue(read.isFailure());
    assertEquals("geheim", in.readLine());
  }

  @Test
  @DisplayName("with the switch the line arrives as char[] and the label says it is visible")
  void visibleInputReadsTheLine() throws IOException {
    BufferedReader in = new BufferedReader(new StringReader("geheim\r\nnext\n"));

    Result<char[], String> read = SecretPrompt.visibleInput(in, out).read("Password");

    assertArrayEquals("geheim".toCharArray(), read.getOrThrow());
    assertEquals("Password" + SecretPrompt.VISIBLE_INPUT_NOTICE, output());
    assertEquals("next", in.readLine(), "exactly one line is consumed");
  }

  @Test
  @DisplayName("terminalOrVisibleInput(...) falls back to the reader without a terminal")
  void terminalOrVisibleInputFallsBack() {
    BufferedReader in = new BufferedReader(new StringReader("token-value\n"));

    Result<char[], String> read = SecretPrompt.terminalOrVisibleInput(in, out).read("Token");

    assertArrayEquals("token-value".toCharArray(), read.getOrThrow());
    assertTrue(output().contains(SecretPrompt.VISIBLE_INPUT_NOTICE), output());
  }

  @Test
  @DisplayName("a last line without line break is read; an empty line is an empty secret")
  void lastLineAndEmptyLine() {
    assertArrayEquals("tail".toCharArray(), SecretPrompt.visibleInput(
        new BufferedReader(new StringReader("tail")), out).read("Password").getOrThrow());
    assertArrayEquals(new char[0], SecretPrompt.visibleInput(
        new BufferedReader(new StringReader("\n")), out).read("Password").getOrThrow());
  }

  @Test
  @DisplayName("the end of the input is END_OF_INPUT")
  void endOfInput() {
    Result<char[], String> read = SecretPrompt.visibleInput(
        new BufferedReader(new StringReader("")), out).read("Password");

    assertEquals(SecretPrompt.END_OF_INPUT,
        assertInstanceOf(Result.Failure.class, read).error());
  }

  @Test
  @DisplayName("a line above the bound is refused and skipped (CWE-770)")
  void tooLongIsRefusedAndSkipped() throws IOException {
    String huge = "x".repeat(SecretPrompt.MAX_SECRET_LENGTH + 1);
    BufferedReader in = new BufferedReader(new StringReader(huge + "\nnext\n"));

    Result<char[], String> read = SecretPrompt.visibleInput(in, out).read("Password");

    assertEquals(SecretPrompt.TOO_LONG, assertInstanceOf(Result.Failure.class, read).error());
    assertEquals("next", in.readLine(), "the rest of the long line is skipped");
    assertArrayEquals("x".repeat(SecretPrompt.MAX_SECRET_LENGTH).toCharArray(),
        SecretPrompt.visibleInput(new BufferedReader(new StringReader(
            "x".repeat(SecretPrompt.MAX_SECRET_LENGTH))), out).read("Password").getOrThrow(),
        "exactly the bound is accepted");
  }

  @Test
  @DisplayName("a failing reader is READ_FAILED, without its message")
  void failingReader() {
    Reader broken = new Reader() {
      @Override
      public int read(char[] buffer, int offset, int length) throws IOException {
        throw new IOException("secret-part-of-the-line");
      }

      @Override
      public void close() {
      }
    };

    Result<char[], String> read = SecretPrompt.visibleInput(new BufferedReader(broken), out)
        .read("Password");

    String error = (String) assertInstanceOf(Result.Failure.class, read).error();
    assertEquals(SecretPrompt.READ_FAILED, error);
    assertFalse(error.contains("secret-part-of-the-line"));
  }

  private String output() {
    return bytes.toString(StandardCharsets.UTF_8);
  }
}
