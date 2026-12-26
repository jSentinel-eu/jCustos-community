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
package eu.jsentinel.jcustos.jwt.api;

import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SL184 (CWE-613, CWE-1284): the clock-skew leeway of {@link ClockSkewPolicy} and
 * {@link IdTokenExpectations} is bounded by {@link JoseLimits#MAX_CLOCK_SKEW}; twelve hours or
 * thirty days were accepted and kept every expired token valid for that long.
 */
@DisplayName("Clock-skew leeway — bounded by JoseLimits.MAX_CLOCK_SKEW (SL184)")
class ClockSkewBoundsTest {

  private static IdTokenExpectations withSkew(Duration skew) {
    return new IdTokenExpectations("https://op.example", "rp", Optional.empty(), Optional.empty(),
        Optional.empty(), Optional.empty(), Set.of(), skew);
  }

  @Test
  @DisplayName("the bounds are 5 minutes, 5 minutes and 60 seconds")
  void bounds() {
    assertEquals(Duration.ofMinutes(5), JoseLimits.MAX_CLOCK_SKEW);
    assertEquals(Duration.ofMinutes(5), JoseLimits.MAX_DPOP_PROOF_AGE);
    assertEquals(Duration.ofSeconds(60), JoseLimits.MAX_DPOP_FUTURE_SKEW);
  }

  @Test
  @DisplayName("ClockSkewPolicy refuses 12 hours and accepts the bound and the shipped presets")
  void clockSkewPolicyIsBounded() {
    for (Duration excessive : List.of(Duration.ofHours(12), Duration.ofDays(30),
        Duration.ofMinutes(30), JoseLimits.MAX_CLOCK_SKEW.plusNanos(1))) {
      assertThrows(IllegalArgumentException.class, () -> new ClockSkewPolicy(excessive),
          excessive.toString());
    }
    assertDoesNotThrow(() -> new ClockSkewPolicy(JoseLimits.MAX_CLOCK_SKEW));
    assertDoesNotThrow(() -> new ClockSkewPolicy(Duration.ZERO));
    assertEquals(Duration.ofMinutes(2), ClockSkewPolicy.LENIENT.leeway());
  }

  @Test
  @DisplayName("IdTokenExpectations refuses a negative and an excessive clock skew")
  void idTokenExpectationsAreBounded() {
    assertThrows(IllegalArgumentException.class, () -> withSkew(Duration.ofSeconds(-1)));
    assertThrows(IllegalArgumentException.class, () -> withSkew(Duration.ofHours(12)));
    assertDoesNotThrow(() -> withSkew(JoseLimits.MAX_CLOCK_SKEW));
    assertDoesNotThrow(() -> withSkew(IdTokenExpectations.DEFAULT_CLOCK_SKEW));
  }
}
