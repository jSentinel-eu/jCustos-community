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
package eu.jsentinel.jcustos.audit;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER33 test support (no mock framework): an audit service whose {@code publish} always throws,
 * and a capture of the {@code slf4j-simple} output on {@code System.err} through which the
 * {@value SafeAuditPublisher#SINK_FAILURE_CODE} WARN of a producer is asserted - the producers
 * build their {@link SafeAuditPublisher} with their own logger, so there is no seam to inject one.
 */
public final class AuditSinkFailureProbe {

  /** Message of the exception the {@link #throwingSink()} throws. */
  public static final String SINK_FAILURE_MESSAGE = "simulated sink failure";

  private AuditSinkFailureProbe() {
  }

  /** @return an audit service whose {@code publish} throws {@link IllegalStateException} */
  public static JCustosAuditService throwingSink() {
    return new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        throw new IllegalStateException(SINK_FAILURE_MESSAGE);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    };
  }

  /**
   * Runs the action with {@code System.err} redirected.
   *
   * @param action the code under test; its result is handed back in {@link Captured#result()}
   * @param <T>    result type
   * @return what was written to {@code System.err} and the action's result
   */
  public static <T> Captured<T> captureStdErr(Supplier<T> action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      T result = action.get();
      return new Captured<>(buffer.toString(StandardCharsets.UTF_8), result);
    } finally {
      System.setErr(original);
    }
  }

  /**
   * Asserts exactly one {@value SafeAuditPublisher#SINK_FAILURE_CODE} line naming the event type
   * and the component, and that none of the forbidden values (event payload) is in it.
   *
   * @param stderr    captured output
   * @param eventType simple name of the event type
   * @param component simple name of the producing class
   * @param forbidden values of the event that must not be logged
   * @return the line
   */
  public static String assertOneSinkFailure(String stderr, String eventType, String component,
                                            String... forbidden) {
    List<String> lines = linesWith(stderr, SafeAuditPublisher.SINK_FAILURE_CODE);
    assertEquals(1, lines.size(), "expected exactly one sink-failure line, got: " + stderr);
    String line = lines.getFirst();
    assertTrue(line.contains("WARN"), line);
    assertTrue(line.contains(" " + eventType + " event"), line);
    assertTrue(line.contains(component), line);
    assertTrue(line.contains(IllegalStateException.class.getName()), line);
    assertFalse(line.contains(SINK_FAILURE_MESSAGE), "ER33-D1, no exception message: " + line);
    for (String value : forbidden) {
      assertFalse(line.contains(value), "the payload value '" + value + "' must not be logged: "
          + line);
    }
    return line;
  }

  /**
   * @param stderr captured output
   * @param code   log key
   * @return the lines of the output that carry the key
   */
  public static List<String> linesWith(String stderr, String code) {
    return stderr.lines().filter(line -> line.contains(code)).toList();
  }

  /**
   * Output and result of {@link #captureStdErr(Supplier)}.
   *
   * @param stderr what was written to {@code System.err}
   * @param result the action's result
   * @param <T>    result type
   */
  public record Captured<T>(String stderr, T result) {
  }
}
