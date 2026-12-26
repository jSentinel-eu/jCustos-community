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
package eu.jsentinel.jcustos.util.json;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.functional.result.Result;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL191 (CWE-190, CWE-248): the bounded time readers of {@link BoundedJson} report a value outside
 * the range instead of handing it to {@code java.time} arithmetic that throws.
 */
@DisplayName("BoundedJson — bounded readers for lifetimes and epoch seconds (SL191)")
class BoundedJsonTimeValueTest {

  private static Map<String, Object> json(String body) {
    return BoundedJson.parseObject(body).getOrElse(Map.of());
  }

  @Test
  @DisplayName("boundedSeconds: lower bound, upper bound, bound + 1, Long.MIN_VALUE, Long.MAX_VALUE")
  void boundedSecondsLimits() {
    long max = BoundedJson.MAX_LIFETIME_SECONDS;
    assertEquals(Optional.of(0L), value(BoundedJson.boundedSeconds(json("{\"e\":0}"), "e", 0, max)));
    assertEquals(Optional.of(max),
        value(BoundedJson.boundedSeconds(json("{\"e\":" + max + "}"), "e", 0, max)));
    assertTrue(BoundedJson.boundedSeconds(json("{\"e\":" + (max + 1) + "}"), "e", 0, max).isFailure());
    assertTrue(BoundedJson.boundedSeconds(json("{\"e\":-1}"), "e", 0, max).isFailure());
    assertTrue(BoundedJson.boundedSeconds(
        json("{\"e\":" + Long.MIN_VALUE + "}"), "e", 0, max).isFailure());
    assertTrue(BoundedJson.boundedSeconds(
        json("{\"e\":" + Long.MAX_VALUE + "}"), "e", 0, max).isFailure());
  }

  @Test
  @DisplayName("boundedSeconds: absent or non-integer is an empty success, as integer(...) reads it")
  void absentIsEmpty() {
    assertEquals(Optional.empty(), value(BoundedJson.boundedSeconds(json("{}"), "e", 0, 10)));
    assertEquals(Optional.empty(), value(BoundedJson.boundedSeconds(json("{\"e\":\"7\"}"), "e", 0, 10)));
    assertThrows(IllegalArgumentException.class,
        () -> BoundedJson.boundedSeconds(json("{}"), "e", 10, 0));
  }

  @Test
  @DisplayName("the failure reason names the member, never the value")
  void reasonCarriesNoValue() {
    String reason = BoundedJson.boundedSeconds(
        json("{\"exp\":9223372036854775807}"), "exp", 0, 10).fold(v -> "", e -> e);
    assertEquals("exp is out of range", reason);
    assertFalse(reason.contains("922337"));
  }

  @Test
  @DisplayName("epochSecond: 0 and 9999-12-31T23:59:59Z are accepted and convert to millis; beyond is refused")
  void epochSecondLimits() {
    Optional<Instant> last = value(BoundedJson.epochSecond(
        json("{\"exp\":" + BoundedJson.MAX_EPOCH_SECOND + "}"), "exp"));
    assertEquals(Optional.of(Instant.parse("9999-12-31T23:59:59Z")), last);
    assertDoesNotThrow(() -> last.get().toEpochMilli());
    assertEquals(Optional.of(Instant.EPOCH), value(BoundedJson.epochSecond(json("{\"exp\":0}"), "exp")));
    assertTrue(BoundedJson.epochSecond(
        json("{\"exp\":" + (BoundedJson.MAX_EPOCH_SECOND + 1) + "}"), "exp").isFailure());
    assertTrue(BoundedJson.epochSecond(json("{\"exp\":-1}"), "exp").isFailure());
    assertTrue(BoundedJson.epochSecond(json("{\"exp\":31556889864403199}"), "exp").isFailure());
    assertTrue(BoundedJson.epochSecond(json("{\"exp\":9223372036854775807}"), "exp").isFailure());
    assertTrue(BoundedJson.isEpochSecondInRange(0));
    assertFalse(BoundedJson.isEpochSecondInRange(Long.MIN_VALUE));
  }

  private static <T> T value(Result<T, String> result) {
    assertTrue(result.isSuccess(), "expected a success");
    return result.fold(v -> v, e -> null);
  }
}
