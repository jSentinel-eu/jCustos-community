package eu.jsentinel.jcustos.events;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Captures what the test logging binding (slf4j-simple, which writes to the
 * current {@code System.err}) prints while an action runs, for the CWE-117
 * tests of the WARN lines written through {@code HasLogger}. No mock: the real
 * logger writes, only the stream it writes to is swapped for the duration of
 * the action.
 */
public final class StdErrCapture {

  /** The marker the tests place after a forged line break. */
  public static final String FORGED = "FORGED";

  /** A text with a CR/LF pair that would start a forged log line. */
  public static final String HOSTILE = "a\r\n" + FORGED + " level=INFO";

  private StdErrCapture() {
  }

  /**
   * @param action the action whose log output is captured
   * @return everything printed to {@code System.err} while it ran
   */
  public static synchronized String capture(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  /**
   * Asserts that the output holds exactly one line with {@code code}, that this
   * line carries the hostile text with {@code '?'} in place of CR and LF, and
   * that no line of the output starts with the forged marker.
   *
   * @param output the captured output
   * @param code the stable code of the WARN line
   * @return the WARN line
   */
  public static String assertOneSafeLine(String output, String code) {
    List<String> lines = output.lines().toList();
    List<String> matching = lines.stream().filter(line -> line.contains(code)).toList();
    assertEquals(1, matching.size(), "expected one '" + code + "' line in: " + output);
    for (String line : lines) {
      assertFalse(line.startsWith(FORGED), "a forged log line was written: " + output);
    }
    String line = matching.get(0);
    assertFalse(line.indexOf('\r') >= 0, "a raw CR is left in: " + line);
    return line;
  }
}
