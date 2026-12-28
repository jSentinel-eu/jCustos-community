/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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
package eu.jsentinel.jcustos.credential.abuse;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL026 (CWE-684, CWE-307, CWE-1284, decisions SL026-D1 and SL026-D2): a block of
 * {@link InMemoryAbuseDetectionService} lasts at least {@code blockLen} from the instant the
 * counted events reach {@code blockAt}, and until the count falls below {@code blockAt};
 * {@code retryAfter} is the exact time until then. Until 00.87.00 the service reported
 * {@code blockLen} as the wait and lifted every block with the window - a 24-hour block of a
 * one-minute window let 240 guesses an hour through, and the defaults announced 30 minutes where
 * the count lifted the block after 15. A {@code Limit} with a zero duration at an active threshold
 * is refused when it is built; a tie between two blocks goes to the longer wait, a counted block
 * beats a capacity block. Real service, real policies, a collecting audit sink; the instants come
 * with the attempts.
 */
@DisplayName("SL026 - InMemoryAbuseDetectionService enforces blockLen and announces the exact wait")
class InMemoryAbuseDetectionServiceBlockDurationTest {

  private static final Instant T0 = Instant.parse("2026-12-28T10:00:00Z");
  private static final Duration ONE_NANO = Duration.ofNanos(1);
  private static final String CLIENT = "203.0.113.26";

  /** LOGIN per user name: five failures within one minute block for an hour. */
  private static final AbuseLimitsPolicy ONE_MINUTE_WINDOW_ONE_HOUR_BLOCK =
      AbuseLimitsPolicy.builder()
          .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
              Duration.ofMinutes(1), 0, 0, 5, Duration.ofSeconds(1), Duration.ofHours(1)))
          .build();

  /** Thread-safe collecting audit sink. */
  private static final class Audit implements JCustosAuditService {
    final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    List<String> scopes() {
      return events.stream()
          .filter(RateLimitExceeded.class::isInstance)
          .map(event -> ((RateLimitExceeded) event).scope())
          .toList();
    }
  }

  private static AbuseAttemptContext attempt(AbuseAttemptType type, String username,
                                             String client, Instant at) {
    return new AbuseAttemptContext(type, Optional.ofNullable(username),
        Optional.ofNullable(client), TenantId.DEFAULT, at);
  }

  private static AbuseAttemptContext login(String username, Instant at) {
    return attempt(AbuseAttemptType.LOGIN, username, null, at);
  }

  /** Admits a failed attempt and reports its failure, as the SB02 flow does. */
  private static void failedAttempt(InMemoryAbuseDetectionService service,
                                    AbuseAttemptContext context) {
    AbuseDecision decision = service.admit(context);
    assertFalse(decision instanceof AbuseDecision.Block, "admitted: " + decision);
    service.complete(context, AttemptOutcome.FAILURE);
  }

  // ---- 1 and 2: blockLen longer than the window is enforced -------------------------------

  @Test
  @DisplayName("admit: five failures in five seconds block for an hour, not for the minute of the window")
  void admitEnforcesBlockLen() {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(ONE_MINUTE_WINDOW_ONE_HOUR_BLOCK, new Audit());
    for (int i = 0; i < 5; i++) {
      failedAttempt(service, login("alice", T0.plusSeconds(i)));
    }
    Instant blockEnds = T0.plusSeconds(4).plus(Duration.ofHours(1));

    AbuseDecision.Block afterTheWindow = assertInstanceOf(AbuseDecision.Block.class,
        service.admit(login("alice", T0.plusSeconds(61))),
        "the failures have left the window, the block has not (until 00.87.00: allowed)");
    assertEquals(Duration.between(T0.plusSeconds(61), blockEnds), afterTheWindow.retryAfter());

    Instant late = T0.plus(Duration.ofMinutes(59));
    AbuseDecision.Block nearTheEnd = assertInstanceOf(AbuseDecision.Block.class,
        service.admit(login("alice", late)));
    assertEquals(Duration.between(late, blockEnds), nearTheEnd.retryAfter(),
        "the wait shrinks as the clock moves on");
    assertTrue(nearTheEnd.retryAfter().compareTo(afterTheWindow.retryAfter()) < 0);

    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(login("alice", blockEnds.minus(ONE_NANO))));
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(login("alice", blockEnds)),
        "an attempt at the announced instant is admitted");
    assertSame(AbuseDecision.Allow.INSTANCE,
        service.admit(login("bob", T0.plus(Duration.ofMinutes(61)))));
  }

  @Test
  @DisplayName("evaluate and recordOutcome: the same block, the same wait")
  void evaluateEnforcesBlockLen() {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(ONE_MINUTE_WINDOW_ONE_HOUR_BLOCK, new Audit());
    for (int i = 0; i < 5; i++) {
      assertFalse(service.evaluate(login("alice", T0.plusSeconds(i)))
          instanceof AbuseDecision.Block);
      service.recordOutcome(login("alice", T0.plusSeconds(i)), AttemptOutcome.FAILURE);
    }
    Instant blockEnds = T0.plusSeconds(4).plus(Duration.ofHours(1));

    AbuseDecision.Block afterTheWindow = assertInstanceOf(AbuseDecision.Block.class,
        service.evaluate(login("alice", T0.plusSeconds(61))));
    assertEquals(Duration.between(T0.plusSeconds(61), blockEnds), afterTheWindow.retryAfter());
    Instant late = T0.plus(Duration.ofMinutes(59));
    assertEquals(Duration.between(late, blockEnds), assertInstanceOf(AbuseDecision.Block.class,
        service.evaluate(login("alice", late))).retryAfter());
    assertInstanceOf(AbuseDecision.Block.class,
        service.evaluate(login("alice", blockEnds.minus(ONE_NANO))));
    assertSame(AbuseDecision.Allow.INSTANCE, service.evaluate(login("alice", blockEnds)));
  }

  @Test
  @DisplayName("a blockLen shorter than the window never shortens the block: the count decides, exactly")
  void shortBlockLenLeavesTheCountInCharge() {
    AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofHours(1), 0, 0, 3, Duration.ofSeconds(1), Duration.ofMinutes(1)))
        .build();
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(policy, new Audit());
    for (int i = 0; i < 3; i++) {
      failedAttempt(service, login("carol", T0.plus(Duration.ofMinutes(10L * i))));
    }
    Instant now = T0.plus(Duration.ofMinutes(25));
    AbuseDecision.Block block = assertInstanceOf(AbuseDecision.Block.class,
        service.admit(login("carol", now)));
    Instant oldestLeaves = T0.plus(Duration.ofHours(1));
    assertEquals(Duration.between(now, oldestLeaves), block.retryAfter(),
        "the count falls below three when the oldest failure leaves the window");
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(login("carol", oldestLeaves.minus(ONE_NANO))));
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(login("carol", oldestLeaves)));
  }

  @Test
  @DisplayName("a refused attempt leaves no block behind: the volume event that reached blockAt is given back")
  void givenBackAdmissionLiftsTheBlockItStarted() {
    // the client address reaches its block with this attempt, the user name refuses it
    AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(15), 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .with(AbuseAttemptType.LOGIN, AbuseDimension.TENANT, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(1), 0, 0, 2, Duration.ofSeconds(1), Duration.ofHours(1)))
        .build();
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(policy, new Audit());
    failedAttempt(service, login("dave", T0));
    assertEquals(1, service.countOf(login("x", T0), AbuseDimension.TENANT));

    // dave is blocked per user name; the tenant counter is only read - nothing is added to it
    assertInstanceOf(AbuseDecision.Block.class, service.admit(login("dave", T0.plusSeconds(1))));
    assertEquals(1, service.countOf(login("x", T0.plusSeconds(1)), AbuseDimension.TENANT));

    // erin reaches the tenant block, which starts - for an hour; abandoning her attempt lifts it
    AbuseAttemptContext erin = login("erin", T0.plusSeconds(2));
    assertFalse(service.admit(erin) instanceof AbuseDecision.Block);
    assertInstanceOf(AbuseDecision.Block.class, service.evaluate(login("frank", T0.plusSeconds(2))),
        "two events in the tenant: blocked");
    service.abandon(erin);
    assertSame(AbuseDecision.Allow.INSTANCE, service.evaluate(login("frank", T0.plusSeconds(3))),
        "the abandoned admission took its event and the hour-long block it started back");
  }

  // ---- 3: validation --------------------------------------------------------------------

  @Test
  @DisplayName("a zero or negative duration at an active threshold is refused when the limit is built")
  void zeroDurationsAtActiveThresholdsAreRefused() {
    Duration window = Duration.ofMinutes(15);
    IllegalArgumentException zeroBlock = assertThrows(IllegalArgumentException.class,
        () -> new AbuseLimitsPolicy.Limit(window, 0, 0, 3, Duration.ZERO, Duration.ZERO));
    assertTrue(zeroBlock.getMessage().contains("blockLen"), zeroBlock.getMessage());
    assertThrows(IllegalArgumentException.class,
        () -> new AbuseLimitsPolicy.Limit(window, 0, 0, 3, Duration.ofSeconds(1),
            Duration.ofSeconds(-1)));
    IllegalArgumentException negativeDelay = assertThrows(IllegalArgumentException.class,
        () -> new AbuseLimitsPolicy.Limit(window, 2, 0, 0, Duration.ofSeconds(-1),
            Duration.ZERO));
    assertTrue(negativeDelay.getMessage().contains("delayLen"), negativeDelay.getMessage());
    assertThrows(IllegalArgumentException.class,
        () -> new AbuseLimitsPolicy.Limit(window, 2, 0, 0, Duration.ZERO, Duration.ZERO));

    assertDoesNotThrow(() -> new AbuseLimitsPolicy.Limit(window, 0, 0, 0, Duration.ZERO,
        Duration.ZERO), "every threshold off: the durations are never used");
    assertDoesNotThrow(() -> new AbuseLimitsPolicy.Limit(window, 0, 4, 0, Duration.ZERO,
        Duration.ZERO), "a step-up threshold has no duration");
  }

  @Test
  @DisplayName("a limit without a block threshold yields a capacity block with its window, not an exception")
  void capacityBlockWithoutBlockThresholdUsesTheWindow() {
    Duration window = Duration.ofMinutes(5);
    AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(15), 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .with(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS, new AbuseLimitsPolicy.Limit(
            window, 0, 2, 0, Duration.ZERO, Duration.ZERO))
        .build();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(policy, new Audit(), 1);
    failedAttempt(service, login("grace", T0));   // the one place: a live block
    AbuseDecision.Block block = assertInstanceOf(AbuseDecision.Block.class,
        service.evaluate(attempt(AbuseAttemptType.LOGIN, null, CLIENT, T0.plusSeconds(1))));
    assertEquals(AbuseDimension.CLIENT_ADDRESS, block.dimension());
    assertEquals(window, block.retryAfter());
  }

  // ---- 4: across dimensions -------------------------------------------------------------

  /** USERNAME blocks for ten minutes, CLIENT_ADDRESS - evaluated after it - for thirty. */
  private static final AbuseLimitsPolicy TWO_BLOCKS = AbuseLimitsPolicy.builder()
      .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
          Duration.ofMinutes(1), 0, 0, 2, Duration.ofSeconds(1), Duration.ofMinutes(10)))
      .with(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS, new AbuseLimitsPolicy.Limit(
          Duration.ofMinutes(1), 0, 0, 2, Duration.ofSeconds(1), Duration.ofMinutes(30)))
      .build();

  @Test
  @DisplayName("two dimensions that block: admit and evaluate return the longer wait")
  void twoBlockingDimensionsYieldTheLongerWait() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(TWO_BLOCKS, audit);
    for (int i = 0; i < 2; i++) {
      failedAttempt(service, attempt(AbuseAttemptType.LOGIN, "heidi", CLIENT, T0.plusSeconds(i)));
    }
    Instant now = T0.plusSeconds(10);
    Duration expected = Duration.between(now, T0.plusSeconds(1).plus(Duration.ofMinutes(30)));

    AbuseDecision.Block admitted = assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "heidi", CLIENT, now)));
    assertEquals(AbuseDimension.CLIENT_ADDRESS, admitted.dimension(),
        "until 00.87.00 the first dimension won with its ten minutes");
    assertEquals(expected, admitted.retryAfter());

    AbuseDecision.Block evaluated = assertInstanceOf(AbuseDecision.Block.class,
        service.evaluate(attempt(AbuseAttemptType.LOGIN, "heidi", CLIENT, now)));
    assertEquals(AbuseDimension.CLIENT_ADDRESS, evaluated.dimension());
    assertEquals(expected, evaluated.retryAfter());
    assertTrue(audit.scopes().contains("LOGIN/CLIENT_ADDRESS"), audit.scopes().toString());
  }

  @Test
  @DisplayName("SL026-D2: a counted block beats an earlier capacity block and is audited")
  void countedBlockBeatsCapacityBlock() {
    // USERNAME (evaluated first) has no room for a new key and would announce two hours;
    // CLIENT_ADDRESS blocks on its own count for about a minute
    AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(15), 0, 0, 1, Duration.ofSeconds(1), Duration.ofHours(2)))
        .with(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(1), 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(1)))
        .build();
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(policy, audit, 1);
    // the one place of the table: the address, blocked after one attempt without a user name
    assertSame(AbuseDecision.Allow.INSTANCE,
        service.admit(attempt(AbuseAttemptType.LOGIN, null, CLIENT, T0)));
    Instant now = T0.plusSeconds(5);
    Duration addressWait = Duration.between(now, T0.plus(Duration.ofMinutes(1)));

    AbuseDecision.Block evaluated = assertInstanceOf(AbuseDecision.Block.class,
        service.evaluate(attempt(AbuseAttemptType.LOGIN, "ivan", CLIENT, now)));
    assertEquals(AbuseDimension.CLIENT_ADDRESS, evaluated.dimension(),
        "the block of the attacked address, not the capacity estimate of two hours");
    assertEquals(addressWait, evaluated.retryAfter());
    assertTrue(audit.scopes().contains("LOGIN/CLIENT_ADDRESS"),
        "the counted block is audited: " + audit.scopes());

    AbuseDecision.Block admitted = assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "ivan", CLIENT, now.plusSeconds(1))));
    assertEquals(AbuseDimension.CLIENT_ADDRESS, admitted.dimension());
    assertEquals(addressWait.minusSeconds(1), admitted.retryAfter());
  }

  @Test
  @DisplayName("SL026-D2: after a block, admit reads the other dimensions only and reports no capacity phase")
  void afterABlockAnUntrackedKeyIsNoCapacityRefusal() {
    AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(15), 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .with(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(15), 0, 0, 5, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(policy, audit, 1);
    failedAttempt(service, login("judy", T0));   // the one place: judy's live block

    AbuseDecision.Block block = assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "judy", CLIENT, T0.plusSeconds(1))));
    assertEquals(AbuseDimension.USERNAME, block.dimension());
    assertFalse(audit.scopes().contains(InMemoryAbuseDetectionService.CAPACITY_EXCEEDED_CODE),
        "the untracked address had nothing to add: " + audit.scopes());
    assertEquals(1, service.trackedCounterCount());
  }

  // ---- 5: the defaults announce what they enforce ---------------------------------------

  @Test
  @DisplayName("every block of AbuseLimitsPolicy.defaults(): the announced wait ends exactly when the next attempt is admitted")
  void defaultsAnnounceWhatTheyEnforce() {
    AbuseLimitsPolicy defaults = AbuseLimitsPolicy.defaults();
    List<String> checked = new ArrayList<>();
    for (AbuseAttemptType type : AbuseAttemptType.values()) {
      for (AbuseDimension dimension : AbuseDimension.values()) {
        Optional<AbuseLimitsPolicy.Limit> maybe = defaults.limit(type, dimension);
        if (maybe.isEmpty() || maybe.get().blockAt() <= 0) {
          continue;
        }
        AbuseLimitsPolicy.Limit limit = maybe.get();
        InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
            AbuseLimitsPolicy.builder().with(type, dimension, limit).build(), new Audit());
        boolean volume = InMemoryAbuseDetectionService.countsEveryAttempt(type, dimension);
        for (int i = 0; i < limit.blockAt(); i++) {
          AbuseAttemptContext context = attempt(type, "kate", CLIENT, T0);
          assertFalse(service.admit(context) instanceof AbuseDecision.Block, type + "/" + dimension);
          if (!volume) {
            service.complete(context, AttemptOutcome.FAILURE);
          }
        }
        AbuseDecision.Block first = assertInstanceOf(AbuseDecision.Block.class,
            service.admit(attempt(type, "kate", CLIENT, T0)), type + "/" + dimension);
        Duration expected = limit.blockLen().compareTo(limit.window()) > 0
            ? limit.blockLen() : limit.window();
        assertEquals(expected, first.retryAfter(), type + "/" + dimension);
        Instant retryAt = T0.plus(first.retryAfter());
        assertInstanceOf(AbuseDecision.Block.class,
            service.admit(attempt(type, "kate", CLIENT, retryAt.minus(ONE_NANO))),
            type + "/" + dimension + " is still blocked just before the announced instant");
        assertFalse(service.admit(attempt(type, "kate", CLIENT, retryAt))
            instanceof AbuseDecision.Block, type + "/" + dimension + " at the announced instant");
        checked.add(type + "/" + dimension);
      }
    }
    assertTrue(checked.contains("RESET_CONSUME/CLIENT_ADDRESS"), checked.toString());
    assertTrue(checked.contains("WEBAUTHN_CEREMONY_START/GLOBAL"), checked.toString());
    assertTrue(checked.size() >= 20, checked.toString());
  }

  // ---- CWE-407: out-of-order instants on a large volume counter -------------------------

  /** The global ceremony-start block of the defaults, with a block shorter than its window. */
  private static AbuseLimitsPolicy globalStarts(Duration blockLen) {
    return AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.GLOBAL,
            new AbuseLimitsPolicy.Limit(AbuseLimitsPolicy.CEREMONY_START_GLOBAL_WINDOW, 0, 0,
                AbuseLimitsPolicy.CEREMONY_START_GLOBAL_BLOCK, Duration.ofSeconds(1), blockLen))
        .build();
  }

  private static AbuseAttemptContext start(Instant at) {
    return attempt(AbuseAttemptType.WEBAUTHN_CEREMONY_START, null, null, at);
  }

  /** Fills the global counter to its block, the first two instants swapped when asked. */
  private static InMemoryAbuseDetectionService filled(boolean swapFirstTwo) {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(globalStarts(Duration.ofMillis(1)), new Audit());
    int blockAt = AbuseLimitsPolicy.CEREMONY_START_GLOBAL_BLOCK;
    for (int i = 0; i < blockAt; i++) {
      int millis = swapFirstTwo && i < 2 ? 1 - i : i;
      // two concurrent starts that took their instants before the lock, the later one first
      assertSame(AbuseDecision.Allow.INSTANCE, service.admit(start(T0.plusMillis(millis))));
    }
    return service;
  }

  @Test
  @DisplayName("a start that arrives out of order on a counter of 3 000 keeps it sorted; the wait is exact")
  void outOfOrderAdmissionKeepsTheCounterSorted() {
    InMemoryAbuseDetectionService service = filled(true);
    assertTrue(service.countersSorted(), "the out-of-order instant was put in its place");

    Instant now = T0.plusSeconds(10);
    AbuseDecision.Block block = assertInstanceOf(AbuseDecision.Block.class,
        service.admit(start(now)));
    Instant oldestLeaves = T0.plus(AbuseLimitsPolicy.CEREMONY_START_GLOBAL_WINDOW);
    assertEquals(Duration.between(now, oldestLeaves), block.retryAfter(),
        "the start at T0 - not the one at T0 + 1 ms that arrived before it - leaves first");
    assertInstanceOf(AbuseDecision.Block.class, service.admit(start(oldestLeaves.minus(ONE_NANO))));
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(start(oldestLeaves)),
        "the purge reaches the oldest start although it arrived second");
    assertTrue(service.countersSorted());
  }

  @Test
  @DisplayName("blocked decisions on a counter of 3 000 cost no more with one inversion than without")
  void oneInversionDoesNotMakeBlockedDecisionsExpensive() {
    InMemoryAbuseDetectionService inOrder = filled(false);
    InMemoryAbuseDetectionService inverted = filled(true);
    Instant now = T0.plusSeconds(10);
    for (int warm = 0; warm < 20_000; warm++) {
      inOrder.evaluate(start(now));
      inverted.evaluate(start(now));
    }
    long bestInOrder = Long.MAX_VALUE;
    long bestInverted = Long.MAX_VALUE;
    for (int round = 0; round < 7; round++) {
      bestInOrder = Math.min(bestInOrder, blockedEvaluations(inOrder, now));
      bestInverted = Math.min(bestInverted, blockedEvaluations(inverted, now));
    }
    assertTrue(bestInverted <= 5 * bestInOrder + 2_000_000L,
        "2 000 blocked evaluations: in order " + bestInOrder + " ns, with one inversion "
            + bestInverted + " ns");
  }

  private static long blockedEvaluations(InMemoryAbuseDetectionService service, Instant now) {
    long started = System.nanoTime();
    for (int i = 0; i < 2_000; i++) {
      if (!(service.evaluate(start(now)) instanceof AbuseDecision.Block)) {
        throw new AssertionError("the counter must block");
      }
    }
    return System.nanoTime() - started;
  }
}
