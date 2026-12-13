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
package eu.jsentinel.jcustos.authentication.totp;

import com.svenruppert.functional.result.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static eu.jsentinel.jcustos.authentication.totp.TotpGeneratorTest.SEED_SHA1;
import static eu.jsentinel.jcustos.authentication.totp.TotpGeneratorTest.SEED_SHA256;
import static eu.jsentinel.jcustos.authentication.totp.TotpGeneratorTest.SEED_SHA512;
import static eu.jsentinel.jcustos.authentication.totp.TotpVerifier.NO_ACCEPTED_STEP;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** T1: window of one step, replay protection over the last accepted step, strict input. */
@DisplayName("T1 - TOTP verifier")
class TotpVerifierTest {

  /** 2026-12-13T10:00:10Z, ten seconds into its step. */
  private static final Instant NOW = Instant.parse("2026-12-13T10:00:10Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final TotpGenerator GENERATOR = new TotpGenerator(TotpParameters.DEFAULT);
  private static final long CURRENT = GENERATOR.stepAt(NOW);

  private final TotpVerifier verifier = new TotpVerifier(TotpParameters.DEFAULT, CLOCK);

  private static String code(long step) {
    return GENERATOR.codeFor(SEED_SHA1, step);
  }

  private static TotpRejection rejection(Result<TotpMatch, TotpRejection> result) {
    assertTrue(result.isFailure(), () -> "expected a rejection, was " + result);
    return result.fold(match -> null, rejection -> rejection);
  }

  @Nested
  @DisplayName("window")
  class Window {

    @Test
    @DisplayName("the current code is accepted with drift 0")
    void current() {
      TotpMatch match = verifier.verify(SEED_SHA1, code(CURRENT), NO_ACCEPTED_STEP).getOrThrow();
      assertEquals(new TotpMatch(CURRENT, 0), match);
    }

    @Test
    @DisplayName("one step back and one step ahead are accepted with drift -1 and +1")
    void plusMinusOne() {
      assertEquals(new TotpMatch(CURRENT - 1, -1),
          verifier.verify(SEED_SHA1, code(CURRENT - 1), NO_ACCEPTED_STEP).getOrThrow());
      assertEquals(new TotpMatch(CURRENT + 1, 1),
          verifier.verify(SEED_SHA1, code(CURRENT + 1), NO_ACCEPTED_STEP).getOrThrow());
    }

    @ParameterizedTest(name = "offset {0}")
    @DisplayName("two or more steps away is a mismatch")
    @ValueSource(longs = {-3, -2, 2, 3})
    void plusMinusTwo(long offset) {
      String far = code(CURRENT + offset);
      // guard against a coincidental collision with a code inside the window
      for (long inside = CURRENT - 1; inside <= CURRENT + 1; inside++) {
        assertNotEquals(code(inside), far, "test data collides with the window");
      }
      assertInstanceOf(TotpRejection.Mismatch.class,
          rejection(verifier.verify(SEED_SHA1, far, NO_ACCEPTED_STEP)));
    }

    @Test
    @DisplayName("window 0 accepts only the current step")
    void windowZero() {
      TotpVerifier strict = new TotpVerifier(TotpParameters.DEFAULT.withWindow(0), CLOCK);
      assertEquals(new TotpMatch(CURRENT, 0),
          strict.verify(SEED_SHA1, code(CURRENT), NO_ACCEPTED_STEP).getOrThrow());
      assertInstanceOf(TotpRejection.Mismatch.class,
          rejection(strict.verify(SEED_SHA1, code(CURRENT - 1), NO_ACCEPTED_STEP)));
      assertInstanceOf(TotpRejection.Mismatch.class,
          rejection(strict.verify(SEED_SHA1, code(CURRENT + 1), NO_ACCEPTED_STEP)));
    }

    @Test
    @DisplayName("the boundaries of the current step belong to it")
    void stepBoundaries() {
      Instant start = GENERATOR.startOf(CURRENT);
      Instant end = GENERATOR.startOf(CURRENT + 1).minusNanos(1);
      String ahead = code(CURRENT + 2);
      assertInstanceOf(TotpRejection.Mismatch.class,
          rejection(verifier.verifyAt(SEED_SHA1, ahead, NO_ACCEPTED_STEP, end)));
      assertEquals(new TotpMatch(CURRENT + 2, 1), verifier
          .verifyAt(SEED_SHA1, ahead, NO_ACCEPTED_STEP, end.plusNanos(1)).getOrThrow());
      assertEquals(new TotpMatch(CURRENT, 0), verifier
          .verifyAt(SEED_SHA1, code(CURRENT), NO_ACCEPTED_STEP, start).getOrThrow());
    }

    @Test
    @DisplayName("at the epoch there is no earlier step; step 0 and 1 are accepted")
    void atEpoch() {
      assertEquals(new TotpMatch(0, 0),
          verifier.verifyAt(SEED_SHA1, code(0), NO_ACCEPTED_STEP, Instant.EPOCH).getOrThrow());
      assertEquals(new TotpMatch(1, 1),
          verifier.verifyAt(SEED_SHA1, code(1), NO_ACCEPTED_STEP, Instant.EPOCH).getOrThrow());
      assertInstanceOf(TotpRejection.Mismatch.class, rejection(
          verifier.verifyAt(SEED_SHA1, code(2), NO_ACCEPTED_STEP, Instant.EPOCH)));
    }

    @Test
    @DisplayName("the code of another secret is a mismatch")
    void otherSecret() {
      String foreign = new TotpGenerator(TotpParameters.DEFAULT).codeFor(SEED_SHA256, CURRENT);
      assertNotEquals(code(CURRENT), foreign);
      assertInstanceOf(TotpRejection.Mismatch.class,
          rejection(verifier.verify(SEED_SHA1, foreign, NO_ACCEPTED_STEP)));
    }

    @ParameterizedTest
    @DisplayName("every algorithm with 8 digits verifies its own code")
    @EnumSource(TotpAlgorithm.class)
    void algorithms(TotpAlgorithm algorithm) {
      TotpParameters parameters = TotpParameters.DEFAULT.withAlgorithm(algorithm).withDigits(8);
      byte[] seed = switch (algorithm) {
        case SHA1 -> SEED_SHA1;
        case SHA256 -> SEED_SHA256;
        case SHA512 -> SEED_SHA512;
      };
      String code = new TotpGenerator(parameters).codeAt(seed, NOW);
      assertEquals(new TotpMatch(CURRENT, 0),
          new TotpVerifier(parameters, CLOCK).verify(seed, code, NO_ACCEPTED_STEP).getOrThrow());
    }
  }

  @Nested
  @DisplayName("replay")
  class Replay {

    @Test
    @DisplayName("the same code a second time is a replay")
    void sameCodeTwice() {
      String code = code(CURRENT);
      long accepted = verifier.verify(SEED_SHA1, code, NO_ACCEPTED_STEP).getOrThrow().step();
      TotpRejection second = rejection(verifier.verify(SEED_SHA1, code, accepted));
      assertEquals(new TotpRejection.Replay(CURRENT), second);
    }

    @Test
    @DisplayName("an older code of the window after a newer one is a replay")
    void olderAfterNewer() {
      long accepted =
          verifier.verify(SEED_SHA1, code(CURRENT + 1), NO_ACCEPTED_STEP).getOrThrow().step();
      assertEquals(CURRENT + 1, accepted);
      assertEquals(new TotpRejection.Replay(CURRENT),
          rejection(verifier.verify(SEED_SHA1, code(CURRENT), accepted)));
      assertEquals(new TotpRejection.Replay(CURRENT - 1),
          rejection(verifier.verify(SEED_SHA1, code(CURRENT - 1), accepted)));
    }

    @Test
    @DisplayName("a newer code after an older one is accepted")
    void newerAfterOlder() {
      long accepted =
          verifier.verify(SEED_SHA1, code(CURRENT - 1), NO_ACCEPTED_STEP).getOrThrow().step();
      assertEquals(new TotpMatch(CURRENT, 0),
          verifier.verify(SEED_SHA1, code(CURRENT), accepted).getOrThrow());
    }

    @Test
    @DisplayName("the step of the last accepted code itself is not fresh, the next one is")
    void boundary() {
      assertEquals(new TotpRejection.Replay(CURRENT),
          rejection(verifier.verify(SEED_SHA1, code(CURRENT), CURRENT)));
      assertEquals(new TotpMatch(CURRENT, 0),
          verifier.verify(SEED_SHA1, code(CURRENT), CURRENT - 1).getOrThrow());
    }

    @Test
    @DisplayName("a wrong code stays a mismatch, not a replay, after an acceptance")
    void wrongAfterAccepted() {
      String wrong = code(CURRENT + 5);
      assertInstanceOf(TotpRejection.Mismatch.class,
          rejection(verifier.verify(SEED_SHA1, wrong, CURRENT)));
    }

    @Test
    @DisplayName("a last accepted step below NO_ACCEPTED_STEP is refused")
    void invalidLastStep() {
      assertThrows(IllegalArgumentException.class,
          () -> verifier.verify(SEED_SHA1, code(CURRENT), NO_ACCEPTED_STEP - 1));
    }

    @Test
    @DisplayName("concurrently: with a compare-and-set on the returned step exactly one wins")
    void concurrentSameCode() throws Exception {
      int threads = 32;
      String code = code(CURRENT);
      AtomicLong lastAccepted = new AtomicLong(NO_ACCEPTED_STEP);
      CountDownLatch start = new CountDownLatch(1);
      List<Future<Boolean>> outcomes = new ArrayList<>();
      try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
        for (int i = 0; i < threads; i++) {
          outcomes.add(pool.submit(() -> {
            start.await(5, TimeUnit.SECONDS);
            long seen = lastAccepted.get();
            return verifier.verify(SEED_SHA1, code, seen)
                .fold(match -> lastAccepted.compareAndSet(seen, match.step()), r -> false);
          }));
        }
        start.countDown();
        int accepted = 0;
        for (Future<Boolean> outcome : outcomes) {
          accepted += outcome.get(10, TimeUnit.SECONDS) ? 1 : 0;
        }
        assertEquals(1, accepted);
      }
      assertEquals(CURRENT, lastAccepted.get());
    }
  }

  @Nested
  @DisplayName("input")
  class Input {

    @ParameterizedTest(name = "\"{0}\"")
    @DisplayName("anything but exactly six ASCII digits is malformed")
    @ValueSource(strings = {"", "12345", "1234567", "12345a", "12 345", " 123456", "123456 ",
        "١٢٣٤٥٦", "/23456", ":23456", "12345/", "12345:"})
    void malformed(String presented) {
      assertInstanceOf(TotpRejection.Malformed.class,
          rejection(verifier.verify(SEED_SHA1, presented, NO_ACCEPTED_STEP)));
    }

    @Test
    @DisplayName("a 6-digit code is malformed for 8-digit parameters")
    void wrongLengthForEightDigits() {
      TotpVerifier eight = new TotpVerifier(TotpParameters.DEFAULT.withDigits(8), CLOCK);
      assertInstanceOf(TotpRejection.Malformed.class,
          rejection(eight.verify(SEED_SHA1, code(CURRENT), NO_ACCEPTED_STEP)));
    }

    @Test
    @DisplayName("a code with 0 and 9 at both ends is well-formed and accepted")
    void digitBoundsAccepted() {
      // search deterministically for steps whose codes begin and end with the edge digits
      long zeroToNine = -1;
      long nineToZero = -1;
      for (long step = 0; zeroToNine < 0 || nineToZero < 0; step++) {
        String candidate = code(step);
        if (zeroToNine < 0 && candidate.startsWith("0") && candidate.endsWith("9")) {
          zeroToNine = step;
        } else if (nineToZero < 0 && candidate.startsWith("9") && candidate.endsWith("0")) {
          nineToZero = step;
        }
      }
      for (long step : new long[] {zeroToNine, nineToZero}) {
        TotpVerifier atStep = new TotpVerifier(TotpParameters.DEFAULT,
            Clock.fixed(GENERATOR.startOf(step), ZoneOffset.UTC));
        assertEquals(new TotpMatch(step, 0),
            atStep.verify(SEED_SHA1, code(step), NO_ACCEPTED_STEP).getOrThrow(), code(step));
      }
    }

    @Test
    @DisplayName("a well-formed code of edge digits outside the window is a mismatch")
    void digitBoundsMismatch() {
      for (String presented : List.of("000000", "999999", "090909", "909090")) {
        for (long inside = CURRENT - 1; inside <= CURRENT + 1; inside++) {
          assertNotEquals(code(inside), presented, "test data collides with the window");
        }
        assertInstanceOf(TotpRejection.Mismatch.class,
            rejection(verifier.verify(SEED_SHA1, presented, NO_ACCEPTED_STEP)), presented);
      }
    }

    @Test
    @DisplayName("the code is accepted from any CharSequence")
    void charSequence() {
      assertEquals(new TotpMatch(CURRENT, 0), verifier
          .verify(SEED_SHA1, new StringBuilder(code(CURRENT)), NO_ACCEPTED_STEP).getOrThrow());
    }

    @Test
    @DisplayName("null and a too short secret are refused, the secret is left unchanged")
    void arguments() {
      assertThrows(NullPointerException.class,
          () -> verifier.verify(SEED_SHA1, null, NO_ACCEPTED_STEP));
      assertThrows(NullPointerException.class,
          () -> verifier.verify(null, code(CURRENT), NO_ACCEPTED_STEP));
      assertThrows(IllegalArgumentException.class,
          () -> verifier.verify(new byte[15], code(CURRENT), NO_ACCEPTED_STEP));
      assertThrows(NullPointerException.class, () -> new TotpVerifier(null, CLOCK));
      assertThrows(NullPointerException.class,
          () -> new TotpVerifier(TotpParameters.DEFAULT, null));
      byte[] secret = SEED_SHA1.clone();
      verifier.verify(secret, code(CURRENT), NO_ACCEPTED_STEP);
      assertEquals(java.util.Arrays.toString(SEED_SHA1), java.util.Arrays.toString(secret));
    }

    @Test
    @DisplayName("the verifier reports its parameters and reads the clock")
    void clockAndParameters() {
      assertSame(TotpParameters.DEFAULT, verifier.parameters());
      Instant later = NOW.plusSeconds(90);
      TotpVerifier moved = new TotpVerifier(TotpParameters.DEFAULT,
          Clock.fixed(later, ZoneOffset.UTC));
      assertInstanceOf(TotpRejection.Mismatch.class,
          rejection(moved.verify(SEED_SHA1, code(CURRENT), NO_ACCEPTED_STEP)));
      assertEquals(new TotpMatch(CURRENT + 3, 0),
          moved.verify(SEED_SHA1, code(CURRENT + 3), NO_ACCEPTED_STEP).getOrThrow());
    }
  }
}
