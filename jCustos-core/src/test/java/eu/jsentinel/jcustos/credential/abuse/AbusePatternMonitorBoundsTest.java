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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL027, SL028 and SL029: the {@link AbusePatternMonitor} raises one signal per detector and key
 * within its cool-down and counts the rest into the next one, survives a failing sink, counts the
 * spellings of one account together and keeps a bounded, keyed state per key. Until 00.87.00 a
 * burst of 1 000 attempts raised 993 signals, a throwing sink escaped into the sign-in path and
 * hid the other signal of the call, {@code alice} and {@code ALICE} were two accounts, and every
 * observation of a window was kept in clear and recounted. Real monitor, real canonicaliser, real
 * credential store; the instants come with the attempts.
 */
@DisplayName("SL027/SL028/SL029 - AbusePatternMonitor: rate-limited signals, a guarded sink, one key per account, bounded state")
class AbusePatternMonitorBoundsTest {

  private static final Instant T0 = Instant.parse("2026-12-28T10:00:00Z");
  private static final String CLIENT = "198.51.100.7";

  private static AbuseAttemptContext login(String user, String client, Instant at) {
    return login(user, client, TenantId.DEFAULT, at);
  }

  private static AbuseAttemptContext login(String user, String client, TenantId tenant,
                                           Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.LOGIN, Optional.ofNullable(user),
        Optional.ofNullable(client), tenant, at);
  }

  private static AbuseAttemptContext reset(String user, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, Optional.of(user),
        Optional.empty(), TenantId.DEFAULT, at);
  }

  private static AbuseAttemptContext reset(String user, String client, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, Optional.of(user),
        Optional.of(client), TenantId.DEFAULT, at);
  }

  /** A distinct synthetic IPv4 client per index, from the private range 10.0.0.0/16. */
  private static String client(int index) {
    return "10.0." + (index / 256) + "." + (index % 256);
  }

  private static List<AbusePatternSignal> of(List<AbusePatternSignal> signals,
                                             AbusePattern pattern) {
    return signals.stream().filter(signal -> signal.pattern() == pattern).toList();
  }

  @Nested
  @DisplayName("SL027 - signals")
  class Signals {

    @Test
    @DisplayName("a burst of 1 000 sprayed names raises one signal; the next one carries the 992 held back")
    void burstRaisesOneSignalAndTheNextCarriesTheRest() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      for (int i = 0; i < 1_000; i++) {
        monitor.observe(login("u" + i, CLIENT, T0.plusMillis(i)), AttemptOutcome.FAILURE);
      }
      assertEquals(1, signals.size(), "until 00.87.00: 993 signals");
      assertEquals(0, signals.getFirst().suppressedSinceLast());
      assertEquals(8, signals.getFirst().distinctTargets());

      Instant afterTheCooldown = T0.plusMillis(7).plus(AbusePatternMonitor.Config
          .DEFAULT_SIGNAL_COOLDOWN);
      monitor.observe(login("u1000", CLIENT, afterTheCooldown), AttemptOutcome.FAILURE);
      assertEquals(2, signals.size());
      AbusePatternSignal next = signals.get(1);
      assertEquals(992, next.suppressedSinceLast(), "u8 .. u999 were held back");
      assertEquals(1_001, next.attempts(), "every attempt of the window is counted");
      assertEquals(16, next.distinctTargets(), "at most twice the threshold of targets");
    }

    @Test
    @DisplayName("a cool-down of zero signals every observation above the threshold, as before")
    void zeroCooldownSignalsEveryObservation() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          AbusePatternMonitor.Config.defaults().withSignalCooldown(Duration.ZERO), signals::add);
      for (int i = 0; i < 20; i++) {
        monitor.observe(login("u" + i, CLIENT, T0.plusMillis(i)), AttemptOutcome.FAILURE);
      }
      assertEquals(13, signals.size());
      assertTrue(signals.stream().allMatch(signal -> signal.suppressedSinceLast() == 0));
      assertThrows(IllegalArgumentException.class,
          () -> AbusePatternMonitor.Config.defaults().withSignalCooldown(Duration.ofSeconds(-1)));
    }

    @Test
    @DisplayName("a sink that throws reaches no caller: both signals are returned and the state is kept")
    void throwingSinkIsContained() {
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          AbusePatternMonitor.Config.defaults(), signal -> {
            throw new IllegalStateException("audit store unavailable");
          });
      List<AbusePatternSignal> returned = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        AbuseAttemptContext attempt = i < 5
            ? login("alice", "203.0.113." + i, T0.plusSeconds(1))
            : login("user-" + i, CLIENT, T0.plusSeconds(1));
        returned.addAll(assertDoesNotThrow(
            () -> monitor.observe(attempt, AttemptOutcome.FAILURE)));
      }
      assertEquals(1, of(returned, AbusePattern.CREDENTIAL_STUFFING).size());
      assertTrue(monitor.snapshotCardinalities().get(AbusePattern.CREDENTIAL_STUFFING) > 0,
          "the state recorded before the sink failed is kept");
      assertEquals(returned.size(), monitor.sinkFailures());
    }

    @Test
    @DisplayName("a sink that throws for one signal still receives the other of the same call")
    void partiallyFailingSinkGetsTheOtherSignal() {
      List<AbusePatternSignal> delivered = new ArrayList<>();
      Consumer<AbusePatternSignal> sink = signal -> {
        if (signal.pattern() == AbusePattern.PASSWORD_SPRAYING) {
          throw new IllegalStateException("spraying sink down");
        }
        delivered.add(signal);
      };
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          new AbusePatternMonitor.Config(2, Duration.ofMinutes(5), 2, Duration.ofMinutes(15),
              0, Duration.ofHours(1)), sink);
      monitor.observe(login("alice", "203.0.113.1", T0), AttemptOutcome.FAILURE);
      monitor.observe(login("bob", "203.0.113.2", T0.plusSeconds(1)), AttemptOutcome.FAILURE);
      List<AbusePatternSignal> both = monitor.observe(
          login("alice", "203.0.113.2", T0.plusSeconds(2)), AttemptOutcome.FAILURE);

      assertEquals(2, both.size(), "spraying from .2 and stuffing of alice: " + both);
      assertEquals(1, delivered.size(), "until 00.87.00 the spraying failure hid the stuffing");
      assertEquals(AbusePattern.CREDENTIAL_STUFFING, delivered.getFirst().pattern());
      assertEquals(1, monitor.sinkFailures());
    }

    @Test
    @DisplayName("SL027-D1: successful sign-ins count for spraying unless sprayingFailuresOnly is set")
    void sprayingFailuresOnlySwitch() {
      for (boolean failuresOnly : new boolean[] {false, true}) {
        List<AbusePatternSignal> signals = new ArrayList<>();
        AbusePatternMonitor monitor = new AbusePatternMonitor(
            AbusePatternMonitor.Config.defaults().withSprayingFailuresOnly(failuresOnly),
            signals::add);
        for (int i = 0; i < 8; i++) {
          monitor.observe(login("u" + i, CLIENT, T0.plusSeconds(i)), AttemptOutcome.SUCCESS);
        }
        assertEquals(failuresOnly ? 0 : 1, of(signals, AbusePattern.PASSWORD_SPRAYING).size(),
            "sprayingFailuresOnly=" + failuresOnly);
      }
      assertFalse(AbusePatternMonitor.Config.defaults().sprayingFailuresOnly());
    }

    @Test
    @DisplayName("credential stuffing from 100 clients raises one signal; the next one carries the 95 held back")
    void stuffingBurstRaisesOneSignalAndTheNextCarriesTheRest() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      for (int i = 0; i < 100; i++) {
        monitor.observe(login("alice", client(i), T0.plusMillis(i)), AttemptOutcome.FAILURE);
      }
      List<AbusePatternSignal> stuffing = of(signals, AbusePattern.CREDENTIAL_STUFFING);
      assertEquals(1, stuffing.size(), "until 00.87.00: 96 signals");
      assertEquals(0, stuffing.getFirst().suppressedSinceLast());
      assertEquals(5, stuffing.getFirst().distinctTargets());

      monitor.observe(login("alice", client(100), T0.plusMillis(4).plus(AbusePatternMonitor
          .Config.DEFAULT_SIGNAL_COOLDOWN)), AttemptOutcome.FAILURE);
      stuffing = of(signals, AbusePattern.CREDENTIAL_STUFFING);
      assertEquals(2, stuffing.size());
      AbusePatternSignal next = stuffing.get(1);
      assertEquals(95, next.suppressedSinceLast(), "clients 5 .. 99 were held back");
      assertEquals(101, next.attempts(), "every attempt of the window is counted");
      assertEquals(10, next.distinctTargets(), "at most twice the threshold of targets");
      assertEquals(List.of(), of(signals, AbusePattern.PASSWORD_SPRAYING),
          "one name per client is no spraying");
    }

    @Test
    @DisplayName("100 resets for one account raise one signal; the next one carries the 95 held back")
    void resetBurstPerAccountRaisesOneSignalAndTheNextCarriesTheRest() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      for (int i = 0; i < 100; i++) {
        monitor.observe(reset("alice", T0.plusMillis(i)), AttemptOutcome.SUCCESS);
      }
      assertEquals(1, signals.size(), "until 00.87.00: 96 signals");
      assertEquals(AbusePattern.RESET_ABUSE, signals.getFirst().pattern());
      assertEquals(0, signals.getFirst().suppressedSinceLast());

      monitor.observe(reset("alice", T0.plusMillis(4).plus(AbusePatternMonitor.Config
          .DEFAULT_SIGNAL_COOLDOWN)), AttemptOutcome.SUCCESS);
      assertEquals(2, signals.size());
      AbusePatternSignal next = signals.get(1);
      assertEquals(AbusePattern.RESET_ABUSE, next.pattern());
      assertEquals(95, next.suppressedSinceLast(), "requests 6 .. 100 were held back");
      assertEquals(1, next.distinctTargets(), "one account");
      assertEquals(101, next.attempts(), "every request of the window is counted");
    }

    @Test
    @DisplayName("one client resetting 100 accounts raises one signal; the next one carries the 90 held back")
    void resetBurstPerClientRaisesOneSignalAndTheNextCarriesTheRest() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      for (int i = 0; i < 100; i++) {
        monitor.observe(reset("user-" + i, CLIENT, T0.plusMillis(i)), AttemptOutcome.SUCCESS);
      }
      assertEquals(1, signals.size(), "until 00.87.00: 91 signals");
      assertEquals(AbusePattern.RESET_ABUSE, signals.getFirst().pattern());
      assertEquals(10, signals.getFirst().distinctTargets());
      assertEquals(0, signals.getFirst().suppressedSinceLast());

      monitor.observe(reset("user-100", CLIENT, T0.plusMillis(9).plus(AbusePatternMonitor
          .Config.DEFAULT_SIGNAL_COOLDOWN)), AttemptOutcome.SUCCESS);
      assertEquals(2, signals.size());
      AbusePatternSignal next = signals.get(1);
      assertEquals(90, next.suppressedSinceLast(), "accounts 10 .. 99 were held back");
      assertEquals(20, next.distinctTargets(), "at most twice the threshold of targets");
      assertEquals(101, next.attempts(), "every request of the window is counted");
    }

    @Test
    @DisplayName("SL027-D2: a new crossing within the cool-down is counted, not signalled, and carried into the next signal")
    void crossingAgainWithinTheCooldownIsCountedNotSignalled() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      // stuffing only: two clients per account and minute, a cool-down of ten minutes
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          new AbusePatternMonitor.Config(0, Duration.ofMinutes(5), 2, Duration.ofMinutes(1),
              0, Duration.ofHours(1)).withSignalCooldown(Duration.ofMinutes(10)),
          signals::add);
      monitor.observe(login("alice", client(1), T0), AttemptOutcome.FAILURE);
      monitor.observe(login("alice", client(2), T0.plusSeconds(1)), AttemptOutcome.FAILURE);
      assertEquals(1, signals.size(), "the first crossing is signalled");

      // both clients leave the window: the count falls below the threshold ...
      monitor.observe(login("alice", client(3), T0.plusSeconds(120)), AttemptOutcome.FAILURE);
      // ... and reaches it again within the cool-down
      monitor.observe(login("alice", client(4), T0.plusSeconds(121)), AttemptOutcome.FAILURE);
      assertEquals(1, signals.size(), "a swinging count does not set the rate of the alarms");
      // below the threshold again for the rest of the cool-down
      monitor.observe(login("alice", client(5), T0.plusSeconds(240)), AttemptOutcome.FAILURE);
      assertEquals(1, signals.size());

      Instant afterTheCooldown = T0.plusSeconds(1).plus(Duration.ofMinutes(10));
      monitor.observe(login("alice", client(6), afterTheCooldown), AttemptOutcome.FAILURE);
      assertEquals(1, signals.size(), "one client in the window is below the threshold");
      monitor.observe(login("alice", client(7), afterTheCooldown.plusSeconds(1)),
          AttemptOutcome.FAILURE);
      assertEquals(2, signals.size(), "after the cool-down the next crossing is signalled");
      assertEquals(1, signals.get(1).suppressedSinceLast(),
          "the crossing held back within the cool-down is reported with it");
    }
  }

  @Nested
  @DisplayName("SL028 - one key per account")
  class OneKeyPerAccount {

    private static final List<String> SPELLINGS =
        List.of("alice", "Alice", "ALICE", " alice", "ａｌｉｃｅ");

    @Test
    @DisplayName("five spellings of alice from five clients are credential stuffing")
    void spellingsAreOneAccountForStuffing() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      for (int i = 0; i < SPELLINGS.size(); i++) {
        monitor.observe(login(SPELLINGS.get(i), "203.0.113." + i, T0.plusSeconds(i)),
            AttemptOutcome.FAILURE);
      }
      List<AbusePatternSignal> stuffing = of(signals, AbusePattern.CREDENTIAL_STUFFING);
      assertEquals(1, stuffing.size(), "until 00.87.00: five accounts with one client each");
      assertEquals(5, stuffing.getFirst().distinctTargets());
    }

    @Test
    @DisplayName("five resets under five spellings are reset abuse of one account")
    void spellingsAreOneAccountForResetAbuse() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      for (int i = 0; i < SPELLINGS.size(); i++) {
        monitor.observe(reset(SPELLINGS.get(i), T0.plusSeconds(i)), AttemptOutcome.FAILURE);
      }
      assertEquals(1, of(signals, AbusePattern.RESET_ABUSE).size());
    }

    @Test
    @DisplayName("eight spellings of one name from one client are no spraying")
    void spellingsDoNotInflateSpraying() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      List<String> eight = List.of("alice", "Alice", "ALICE", " alice", "alice ", "aLiCe",
          "ALIce", "ａｌｉｃｅ");
      for (int i = 0; i < eight.size(); i++) {
        monitor.observe(login(eight.get(i), CLIENT, T0.plusSeconds(i)), AttemptOutcome.FAILURE);
      }
      assertEquals(List.of(), of(signals, AbusePattern.PASSWORD_SPRAYING),
          "until 00.87.00 one user typing their name in eight ways was a sprayer");
    }

    @Test
    @DisplayName("with SubjectKeyCanonicalizer.exact() every spelling is an account of its own")
    void exactCanonicalizerKeepsSpellingsApart() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          AbusePatternMonitor.Config.defaults(), signals::add, 1_000,
          SubjectKeyCanonicalizer.exact());
      for (int i = 0; i < SPELLINGS.size(); i++) {
        monitor.observe(login(SPELLINGS.get(i), "203.0.113." + i, T0.plusSeconds(i)),
            AttemptOutcome.FAILURE);
      }
      assertEquals(List.of(), signals);
    }

    @Test
    @DisplayName("alice of two tenants are two accounts")
    void tenantsAreSeparateAccounts() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      TenantId acme = new TenantId("acme");
      for (int i = 0; i < 4; i++) {
        monitor.observe(login("alice", "203.0.113." + i, acme, T0.plusSeconds(i)),
            AttemptOutcome.FAILURE);
        monitor.observe(login("alice", "192.0.2." + i, TenantId.DEFAULT, T0.plusSeconds(i)),
            AttemptOutcome.FAILURE);
      }
      assertEquals(List.of(), signals, "four clients per account, eight in all");
      monitor.observe(login("ALICE", "203.0.113.9", acme, T0.plusSeconds(5)),
          AttemptOutcome.FAILURE);
      assertEquals(1, of(signals, AbusePattern.CREDENTIAL_STUFFING).size());
    }

    @Test
    @DisplayName("monitor and credential store built with one canonicaliser agree on the account")
    void monitorAndStoreShareTheCanonicalizer() {
      SubjectKeyCanonicalizer canonicalizer = SubjectKeyCanonicalizer.defaults();
      InMemoryCredentialStore store = new InMemoryCredentialStore(canonicalizer);
      store.register(CredentialRecord.initial("alice", "encoded-v0", CredentialStatus.ACTIVE,
          T0));
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          AbusePatternMonitor.Config.defaults(), signals::add, 1_000, canonicalizer);
      for (int i = 0; i < SPELLINGS.size(); i++) {
        String spelling = SPELLINGS.get(i);
        assertEquals("alice", store.findByUsername(spelling).orElseThrow().username(),
            "the store signs " + spelling + " in as alice");
        monitor.observe(login(spelling, "203.0.113." + i, T0.plusSeconds(i)),
            AttemptOutcome.FAILURE);
      }
      assertEquals(1, of(signals, AbusePattern.CREDENTIAL_STUFFING).size(),
          "the attacks on the one account the store has are seen as one");
    }
  }

  @Nested
  @DisplayName("SL029 - bounded, keyed state")
  class BoundedState {

    @Test
    @DisplayName("10 000 sprayed names keep at most twice the threshold per key; 10 000 resets at most the threshold")
    void stateIsBoundedPerKey() {
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signal -> { });
      for (int i = 0; i < 10_000; i++) {
        monitor.observe(login("u" + i, CLIENT, T0.plusMillis(i)), AttemptOutcome.FAILURE);
      }
      assertEquals(16, monitor.largestKeyState(), "until 00.87.00: 10 000");

      AbusePatternMonitor resets =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signal -> { });
      for (int i = 0; i < 10_000; i++) {
        // a few out of order, as concurrent requests arrive
        int millis = i % 10 == 0 && i > 0 ? i - 1 : i;
        resets.observe(reset("bob", T0.plusMillis(millis)), AttemptOutcome.FAILURE);
      }
      assertEquals(5, resets.largestKeyState());
    }

    @Test
    @DisplayName("a reset request that arrives late still counts towards the latest five")
    void lateResetIsPlacedInOrder() {
      List<AbusePatternSignal> signals = new ArrayList<>();
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      monitor.observe(reset("carol", T0.plusSeconds(2)), AttemptOutcome.FAILURE);
      monitor.observe(reset("carol", T0.plusSeconds(1)), AttemptOutcome.FAILURE);
      monitor.observe(reset("carol", T0.plusSeconds(3)), AttemptOutcome.FAILURE);
      monitor.observe(reset("carol", T0.plusSeconds(4)), AttemptOutcome.FAILURE);
      assertEquals(List.of(), signals);
      monitor.observe(reset("carol", T0.plusSeconds(5)), AttemptOutcome.FAILURE);
      assertEquals(1, of(signals, AbusePattern.RESET_ABUSE).size());
    }

    @Test
    @DisplayName("names and addresses are kept as 16-byte keyed tags, whatever their length")
    void keysAndTargetsAreFixedLengthTags() {
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signal -> { });
      String longName = "x".repeat(100_000);
      monitor.observe(login("alice", CLIENT, T0), AttemptOutcome.FAILURE);
      monitor.observe(login(longName, CLIENT, T0.plusSeconds(1)), AttemptOutcome.FAILURE);
      monitor.observe(reset("alice", T0.plusSeconds(2)), AttemptOutcome.FAILURE);
      List<String> tags = monitor.storedTags();
      assertFalse(tags.isEmpty());
      for (String tag : tags) {
        assertEquals(2 * AbusePatternMonitor.TAG_BYTES, tag.length(), tag);
        assertTrue(tag.matches("[0-9a-f]+"), tag);
        assertFalse(tag.contains("alice") || tag.contains("198.51"), tag);
      }

      AbusePatternMonitor other =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signal -> { });
      other.observe(login("alice", CLIENT, T0), AttemptOutcome.FAILURE);
      assertTrue(Collections.disjoint(tags, other.storedTags()),
          "each instance keys its tags with a key of its own");
    }

    @Test
    @DisplayName("the cost of an observation does not grow with the observations of the window")
    void costDoesNotGrowWithTheWindow() {
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          AbusePatternMonitor.Config.defaults().withSignalCooldown(Duration.ZERO),
          signal -> { });
      for (int i = 0; i < 2_000; i++) {   // warm-up on another client
        monitor.observe(login("w" + i, "192.0.2.1", T0.plusMillis(i)), AttemptOutcome.FAILURE);
      }
      long first = Long.MAX_VALUE;
      long last = Long.MAX_VALUE;
      int observed = 0;
      for (int batch = 0; batch < 20; batch++) {
        long started = System.nanoTime();
        for (int i = 0; i < 1_000; i++, observed++) {
          monitor.observe(login("u" + observed, CLIENT, T0.plusMillis(observed)),
              AttemptOutcome.FAILURE);
        }
        long took = System.nanoTime() - started;
        if (batch < 3) {
          first = Math.min(first, took);
        } else if (batch >= 17) {
          last = Math.min(last, took);
        }
      }
      assertTrue(last <= 5 * first + 20_000_000L,
          "1 000 observations: first " + first + " ns, after 17 000 " + last + " ns");
    }

    @Test
    @DisplayName("16 threads spraying one client: no failure, bounded state, one signal")
    void concurrentObserversStayBounded() throws InterruptedException {
      List<AbusePatternSignal> signals = Collections.synchronizedList(new ArrayList<>());
      AbusePatternMonitor monitor =
          new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
      int threads = 16;
      CountDownLatch start = new CountDownLatch(1);
      AtomicReference<Throwable> failure = new AtomicReference<>();
      List<Thread> workers = new ArrayList<>();
      for (int t = 0; t < threads; t++) {
        int thread = t;
        workers.add(Thread.ofPlatform().start(() -> {
          try {
            start.await();
            for (int i = 0; i < 1_000; i++) {
              monitor.observe(login("t" + thread + "-" + i, CLIENT, T0.plusMillis(i)),
                  AttemptOutcome.FAILURE);
            }
          } catch (Throwable thrown) {
            failure.compareAndSet(null, thrown);
          }
        }));
      }
      start.countDown();
      for (Thread worker : workers) {
        worker.join();
      }
      assertNull(failure.get());
      assertEquals(16, monitor.largestKeyState());
      assertEquals(1, signals.size(), "one signal within the cool-down: " + signals.size());
    }

    @Test
    @DisplayName("maxTrackedKeys still bounds the keys of each table")
    void keysStayBounded() {
      AbusePatternMonitor monitor = new AbusePatternMonitor(
          AbusePatternMonitor.Config.defaults(), signal -> { }, 16);
      for (int i = 0; i < 1_000; i++) {
        monitor.observe(login("u" + i, "10.0." + (i / 250) + "." + (i % 250), T0.plusMillis(i)),
            AttemptOutcome.FAILURE);
      }
      assertTrue(monitor.arrivalOrderSizes().stream().allMatch(size -> size <= 16),
          monitor.arrivalOrderSizes().toString());
    }
  }
}
