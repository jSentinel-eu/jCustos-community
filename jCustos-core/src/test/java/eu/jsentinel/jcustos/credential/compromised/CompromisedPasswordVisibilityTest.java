/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert (contact@sven-ruppert.com)
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.compromised;

import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.credential.compromised.LocalBlocklistHardeningTest.captureStdErr;
import static eu.jsentinel.jcustos.credential.compromised.LocalBlocklistHardeningTest.count;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL034 and SL035: a check without a verdict is distinguishable from a clean one, is logged at
 * WARN under {@code ALLOW} - throttled, with the count - and a policy with the ineffective
 * {@code checkOnLogin} is reported. Real checkers as plain classes, a monotonic clock the test
 * moves, the slf4j-simple output on {@code System.err} captured.
 */
@DisplayName("Compromised-password check — a failure under ALLOW is visible, checkOnLogin is reported")
class CompromisedPasswordVisibilityTest {

  private static final CompromisedPasswordChecker NETWORK_DOWN = password ->
      new CompromisedPasswordResult.CheckFailed(CompromisedPasswordResult.FailureReason.NETWORK);
  private static final CompromisedPasswordChecker CLEAN = password ->
      CompromisedPasswordResult.Clean.INSTANCE;

  private static SecretValue secret(String value) {
    return SecretValue.ofString(value);
  }

  @Test
  @DisplayName("SL034: under defaults() a failed check is ACCEPTED_UNCHECKED with its reason, a clean one ACCEPTED")
  void failedCheckIsDistinguishable() {
    CompromisedPasswordScreen failing =
        new CompromisedPasswordScreen(NETWORK_DOWN, CompromisedPasswordPolicy.defaults());
    assertEquals(CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED,
        failing.screen(secret("Glacier-Lantern-Orbit-42")));
    CompromisedPasswordScreen.Screening screening = failing.assess(secret("x"));
    assertEquals(Optional.of(CompromisedPasswordResult.FailureReason.NETWORK),
        screening.failureReason());
    assertFalse(screening.checked());

    CompromisedPasswordScreen clean =
        new CompromisedPasswordScreen(CLEAN, CompromisedPasswordPolicy.defaults());
    assertEquals(CompromisedPasswordScreen.Outcome.ACCEPTED,
        clean.screen(secret("Glacier-Lantern-Orbit-42")));
    assertTrue(clean.assess(secret("x")).checked());

    CompromisedPasswordScreen.Screening blocked =
        new CompromisedPasswordScreen(NETWORK_DOWN, CompromisedPasswordPolicy.failClosed())
            .assess(secret("x"));
    assertEquals(CompromisedPasswordScreen.Outcome.UNAVAILABLE, blocked.outcome());
    assertEquals(Optional.of(CompromisedPasswordResult.FailureReason.NETWORK),
        blocked.failureReason());
  }

  @Test
  @DisplayName("SL034: a composite under ALLOW that counted a failure as clean is ACCEPTED_UNCHECKED, naming the failed checker")
  void compositeFailureIsNotHidden() {
    LocalBlocklistCompromisedPasswordChecker local =
        LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.of("password"));
    CompromisedPasswordChecker online = new OnlineDown();
    CompositeCompromisedPasswordChecker composite =
        CompositeCompromisedPasswordChecker.of(CheckFailurePolicy.ALLOW, local, online);
    CompromisedPasswordScreen screen =
        new CompromisedPasswordScreen(composite, CompromisedPasswordPolicy.defaults());

    CompromisedPasswordScreen.Screening screening = screen.assess(secret("Fresh-Orbit-77"));
    assertEquals(CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED, screening.outcome());
    assertEquals(Optional.of(CompromisedPasswordResult.FailureReason.RATE_LIMITED),
        screening.failureReason());
    assertEquals("OnlineDown", screening.checker());
    assertEquals(CompromisedPasswordScreen.Outcome.LISTED, screen.screen(secret("password")),
        "a hit of the local list still wins");
    assertEquals(CompromisedPasswordResult.Clean.INSTANCE, composite.check(secret("x")),
        "the composite's own verdict is unchanged");
  }

  @Test
  @DisplayName("SL034: 1 000 failed checks under ALLOW log a bounded number of WARN lines; the last carries the count")
  void allowWarningIsThrottled() throws Exception {
    AtomicLong nanos = new AtomicLong(1L);
    CompromisedPasswordScreen screen = new CompromisedPasswordScreen(NETWORK_DOWN,
        CompromisedPasswordPolicy.defaults(), nanos::get);
    long step = Duration.ofSeconds(1).toNanos();
    String log = captureStdErr(() -> {
      for (int i = 0; i < 1_000; i++) {
        nanos.addAndGet(step);
        screen.screen(secret("candidate-" + i));
      }
      return null;
    });
    List<String> lines = log.lines()
        .filter(line -> line.contains("WARN") && line.contains(CompromisedPasswordScreen.CHECK_FAILED))
        .toList();
    // 1 000 seconds: the first failure and then one per minute
    assertEquals(17, lines.size(), log);
    assertTrue(lines.getFirst().contains("1 checks without verdict"), lines.getFirst());
    assertTrue(lines.getLast().contains("961 checks without verdict"), lines.getLast());
    assertTrue(lines.stream().allMatch(line -> line.contains("NETWORK")));
    assertTrue(lines.stream().noneMatch(line -> line.contains("candidate-")),
        "no password may reach the log");
  }

  @Test
  @DisplayName("SL034: a composite under ALLOW warns too, throttled; WARN still warns on every failure")
  void compositeAllowWarningIsThrottled() throws Exception {
    AtomicLong nanos = new AtomicLong(1L);
    CompositeCompromisedPasswordChecker allow = CompositeCompromisedPasswordChecker.of(
        CheckFailurePolicy.ALLOW, List.of(NETWORK_DOWN), nanos::get);
    String allowLog = captureStdErr(() -> {
      for (int i = 0; i < 100; i++) {
        allow.check(secret("x"));
      }
      nanos.addAndGet(Duration.ofMinutes(1).toNanos());
      allow.check(secret("x"));
      return null;
    });
    assertEquals(2, count(allowLog, "credential/compromised-check-failed"), allowLog);
    assertTrue(allowLog.contains("101 failed checks so far"), allowLog);

    CompositeCompromisedPasswordChecker warn =
        CompositeCompromisedPasswordChecker.of(CheckFailurePolicy.WARN, NETWORK_DOWN);
    String warnLog = captureStdErr(() -> {
      for (int i = 0; i < 5; i++) {
        warn.check(secret("x"));
      }
      return null;
    });
    assertEquals(5, count(warnLog, "credential/compromised-check-failed"), warnLog);
  }

  @Test
  @DisplayName("SL035: a policy with checkOnLogin=true is reported once at WARN; false stays silent")
  void checkOnLoginIsReported() throws Exception {
    LocalBlocklistCompromisedPasswordChecker local =
        LocalBlocklistCompromisedPasswordChecker.fromLines(Stream.of("password"));
    String requested = captureStdErr(() -> new CompromisedPasswordScreen(local,
        new CompromisedPasswordPolicy(true, true, CheckFailurePolicy.BLOCK)));
    assertEquals(1, count(requested, CompromisedPasswordScreen.CHECK_ON_LOGIN_NOT_SUPPORTED),
        requested);
    String notRequested = captureStdErr(() -> new CompromisedPasswordScreen(local,
        new CompromisedPasswordPolicy(true, false, CheckFailurePolicy.BLOCK)));
    assertEquals(0, count(notRequested, "credential/compromised-check-on-login-not-supported"),
        notRequested);
  }

  @Test
  @DisplayName("SL035: the checkOnLogin accessor is deprecated for removal")
  void checkOnLoginIsDeprecatedForRemoval() throws NoSuchMethodException {
    Method accessor = CompromisedPasswordPolicy.class.getMethod("checkOnLogin");
    Deprecated deprecated = accessor.getAnnotation(Deprecated.class);
    assertNotNull(deprecated);
    assertTrue(deprecated.forRemoval());
    assertEquals("00.87.00", deprecated.since());
  }

  @Test
  @DisplayName("Screening: a failure reason belongs to ACCEPTED_UNCHECKED and UNAVAILABLE only")
  void screeningInvariant() {
    assertThrows(IllegalArgumentException.class, () -> new CompromisedPasswordScreen.Screening(
        CompromisedPasswordScreen.Outcome.ACCEPTED,
        Optional.of(CompromisedPasswordResult.FailureReason.NETWORK), "x"));
    assertThrows(IllegalArgumentException.class, () -> new CompromisedPasswordScreen.Screening(
        CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED, Optional.empty(), "x"));
  }

  /** An online checker that is rate-limited for good; a named class, so the screening names it. */
  private static final class OnlineDown implements CompromisedPasswordChecker {
    @Override
    public CompromisedPasswordResult check(SecretValue password) {
      return new CompromisedPasswordResult.CheckFailed(
          CompromisedPasswordResult.FailureReason.RATE_LIMITED);
    }
  }
}
