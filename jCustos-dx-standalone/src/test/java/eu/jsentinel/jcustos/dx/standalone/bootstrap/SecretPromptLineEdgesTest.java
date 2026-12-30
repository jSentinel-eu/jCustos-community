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

import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * PIT V00.87.00: the line reading of {@link SecretPrompt} (SL108) at its edges - a NUL
 * character at the start and inside a line, the rest of an overlong line that holds a NUL or
 * more characters, and the label reaching an output stream that does not flush on its own. Real
 * readers and streams only.
 */
@DisplayName("SecretPrompt - line reading at the edges (PIT V00.87.00)")
class SecretPromptLineEdgesTest {

  private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
  private final PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);

  private static BufferedReader reader(String text) {
    return new BufferedReader(new StringReader(text));
  }

  @Test
  @DisplayName("a NUL as the first character is part of the secret, not the end of the input")
  void leadingNulIsRead() {
    assertArrayEquals("\0abc".toCharArray(),
        SecretPrompt.visibleInput(reader("\0abc\n"), out).read("Password").getOrThrow());
  }

  @Test
  @DisplayName("a NUL inside the line does not end the line")
  void innerNulIsRead() {
    assertArrayEquals("a\0b".toCharArray(),
        SecretPrompt.visibleInput(reader("a\0b\nnext\n"), out).read("Password").getOrThrow());
  }

  @Test
  @DisplayName("the whole rest of an overlong line is skipped, NUL characters included")
  void restOfAnOverlongLineIsSkipped() {
    String overlong = "x".repeat(SecretPrompt.MAX_SECRET_LENGTH + 1) + "yy\0zz\n";
    SecretPrompt prompt = SecretPrompt.visibleInput(reader(overlong + "next\n"), out);

    Result<char[], String> refused = prompt.read("Password");
    assertEquals(SecretPrompt.TOO_LONG, assertInstanceOf(Result.Failure.class, refused).error());
    assertArrayEquals("next".toCharArray(), prompt.read("Password").getOrThrow(),
        "the next read starts at the next line");
  }

  @Test
  @DisplayName("the label is flushed before the line is read")
  void labelIsFlushed() {
    ByteArrayOutputStream target = new ByteArrayOutputStream();
    PrintStream buffered = new PrintStream(new BufferedOutputStream(target, 8192), false,
        StandardCharsets.UTF_8);

    SecretPrompt.visibleInput(reader("secret\n"), buffered).read("Token").getOrThrow();

    assertEquals("Token" + SecretPrompt.VISIBLE_INPUT_NOTICE,
        target.toString(StandardCharsets.UTF_8),
        "the label must reach the stream before the program waits for input");
  }
}
