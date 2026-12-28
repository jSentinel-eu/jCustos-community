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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicyTest.MutableClock;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptStatus;
import eu.jsentinel.jcustos.bruteforce.LoginRefusalAuditTest.Recorder;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL012 (CWE-307, CWE-770): a flood of throwaway user names no longer evicts the counter of an
 * account one failure short of its lockout, nor the lockout level that makes a repeat offender
 * escalate; the evictions that still lose information are logged and audited; and one client
 * address can create only a budget of new keys per window. Real policies over a real store, a
 * clock the test moves, a recording audit service.
 */
@DisplayName("SL012 - the in-memory login tables evict by content, signal lost counters and budget new keys per address")
class LoginAttemptEvictionOrderTest {

  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");
  /** The defaults: 5 failures / 15 min window / 15 min lockout, doubling up to 4 h. */
  private static final LoginAttemptConfiguration CONFIG = new LoginAttemptConfiguration(
      5, Duration.ofMinutes(15), Duration.ofMinutes(15), Duration.ofHours(4));
  private static final int MAX_ENTRIES = 200;
  private static final String VICTIM = "victim";
  private static final String VICTIM_ADDRESS = "198.51.100.7";

  /** One throwaway name per call, each from an address of its own: no budget is reached. */
  private static String spreadAddress(int i) {
    return "10." + (i / 62_500) + "." + (i / 250 % 250) + "." + (i % 250);
  }

  private static LoginAttemptContext ctx(String user, String address, MutableClock clock) {
    return new LoginAttemptContext(user, address, null, clock.instant());
  }

  private static void failedLogin(LoginAttemptPolicy policy, String user, String address,
                                  MutableClock clock) {
    LoginAttemptContext context = ctx(user, address, clock);
    assertInstanceOf(LoginAttemptDecision.Allowed.class, policy.beforeAttempt(context),
        user + " from " + address);
    policy.recordFailure(context);
  }

  private static void flood(LoginAttemptPolicy policy, int names, int offset, MutableClock clock) {
    for (int i = 0; i < names; i++) {
      failedLogin(policy, "junk-" + (offset + i), spreadAddress(offset + i), clock);
    }
  }

  private static InMemoryLoginAttemptPolicy inMemory(MutableClock clock, Recorder audit) {
    return new InMemoryLoginAttemptPolicy(CONFIG, clock, audit, MAX_ENTRIES);
  }

  private static StoreBackedLoginAttemptPolicy storeBacked(InMemoryLoginAttemptStore store,
                                                           MutableClock clock, Recorder audit) {
    return new StoreBackedLoginAttemptPolicy(store, CONFIG, TenantId.DEFAULT, clock,
        SubjectKeyCanonicalizer.defaults(), audit);
  }

  private static String capturingStdErr(Runnable action) {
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

  private static int occurrences(String text, String needle) {
    int count = 0;
    for (int at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
      count++;
    }
    return count;
  }

  @Nested
  @DisplayName("Eviction by content")
  class ByContent {

    @Test
    @DisplayName("acceptance 1: in-memory policy - four failures, a flood of 200 names, the fifth failure locks the victim")
    void inMemoryCounterSurvivesTheFlood() {
      MutableClock clock = new MutableClock(T0);
      InMemoryLoginAttemptPolicy policy = inMemory(clock, new Recorder());
      for (int i = 0; i < 4; i++) {
        failedLogin(policy, VICTIM, VICTIM_ADDRESS, clock);
      }
      flood(policy, MAX_ENTRIES, 0, clock);
      assertTrue(policy.counterEvictionCount() > 0, "the flood did fill the tables");

      failedLogin(policy, VICTIM, VICTIM_ADDRESS, clock);
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx(VICTIM, VICTIM_ADDRESS, clock)), "the fifth failure locks");
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx(VICTIM, "203.0.113.9", clock)), "the account, from anywhere");
    }

    @Test
    @DisplayName("acceptance 2: store-backed policy over InMemoryLoginAttemptStore(200) - the same flood leaves the counter standing")
    void storeBackedCounterSurvivesTheFlood() {
      MutableClock clock = new MutableClock(T0);
      InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore(MAX_ENTRIES);
      StoreBackedLoginAttemptPolicy policy = storeBacked(store, clock, new Recorder());
      for (int i = 0; i < 4; i++) {
        failedLogin(policy, VICTIM, VICTIM_ADDRESS, clock);
      }
      flood(policy, MAX_ENTRIES, 0, clock);
      assertTrue(store.counterEvictionCount() > 0, "the flood did fill the store");
      assertEquals(4, store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, VICTIM)));

      failedLogin(policy, VICTIM, VICTIM_ADDRESS, clock);
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx(VICTIM, VICTIM_ADDRESS, clock)), "the fifth failure locks");
    }

    @Test
    @DisplayName("acceptance 3: the lockout level survives a flood of 400 names - the second lockout lasts twice the first")
    void lockoutLevelSurvivesTheFlood() {
      MutableClock clock = new MutableClock(T0);
      InMemoryLoginAttemptPolicy policy = inMemory(clock, new Recorder());
      for (int i = 0; i < CONFIG.failureThreshold(); i++) {
        failedLogin(policy, VICTIM, VICTIM_ADDRESS, clock);
      }
      LoginAttemptDecision.LockedOut first = assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx(VICTIM, VICTIM_ADDRESS, clock)));
      assertEquals(CONFIG.initialLockout(), first.remaining());

      clock.advance(CONFIG.initialLockout().plusMinutes(1));
      flood(policy, 2 * MAX_ENTRIES, 0, clock);
      for (int i = 0; i < CONFIG.failureThreshold(); i++) {
        failedLogin(policy, VICTIM, VICTIM_ADDRESS, clock);
      }
      LoginAttemptDecision.LockedOut second = assertInstanceOf(
          LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx(VICTIM, VICTIM_ADDRESS, clock)));
      assertEquals(CONFIG.initialLockout().multipliedBy(2), second.remaining(),
          "the repeat offender escalates; until 00.87.00 the flood reset the level to the first");
    }

    @Test
    @DisplayName("the order is not a promise: a table full of counters near their threshold still evicts the oldest of them")
    void tableFullOfRetainedCountersStillHasABound() {
      MutableClock clock = new MutableClock(T0);
      InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore(20);
      AttemptLimits limits = new AttemptLimits(5, Duration.ofMinutes(15), Duration.ofMinutes(15),
          Duration.ofSeconds(30));
      for (int i = 0; i < 21; i++) {
        LoginAttemptKey key = LoginAttemptKey.forAccount(TenantId.DEFAULT, "near-" + i);
        for (int f = 0; f < 4; f++) {
          assertFalse(store.tryBeginAttempt(key, clock.instant(), limits).blocked(), "near-" + i);
          store.completeFailure(key, clock.instant(), limits);
        }
        clock.advance(Duration.ofSeconds(1));
      }
      assertEquals(20, store.trackedKeyCount(), "the bound holds");
      assertEquals(0, store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, "near-0")),
          "the oldest goes");
      assertEquals(4, store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, "near-1")));
      assertEquals(1, store.counterEvictionCount());
    }
  }

  @Nested
  @DisplayName("Signal")
  class Signal {

    @Test
    @DisplayName("acceptance 4: the flood logs bruteforce/counter-evicted once a minute and audits the evictions, bundled")
    void floodIsLoggedOnceAMinuteAndAudited() {
      MutableClock clock = new MutableClock(T0);
      Recorder audit = new Recorder();
      InMemoryLoginAttemptPolicy policy = inMemory(clock, audit);
      for (int i = 0; i < 4; i++) {
        failedLogin(policy, VICTIM, VICTIM_ADDRESS, clock);
      }
      String firstMinute = capturingStdErr(() -> flood(policy, 2 * MAX_ENTRIES, 0, clock));
      assertEquals(1, occurrences(firstMinute, CounterEvictionSignal.CODE), firstMinute);
      assertFalse(firstMinute.contains("junk-"), "the line names no key");

      clock.advance(CounterEvictionSignal.WARNING_INTERVAL);
      String secondMinute = capturingStdErr(
          () -> flood(policy, MAX_ENTRIES, 2 * MAX_ENTRIES, clock));
      assertEquals(1, occurrences(secondMinute, CounterEvictionSignal.CODE), secondMinute);

      policy.flushRefusalAudit();
      List<RateLimitExceeded> events = audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_COUNTER_EVICTED);
      assertTrue(events.size() <= 4, "bundled, not one event per eviction: " + events.size());
      assertEquals(policy.counterEvictionCount(),
          audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_COUNTER_EVICTED),
          "every eviction of a counter with failures is accounted for");
      assertTrue(events.stream().allMatch(event -> event.subjectId().isEmpty()));
    }

    @Test
    @DisplayName("the store counts, logs and audits its evictions of counters with failures as well")
    void storeSignalsItsEvictions() {
      MutableClock clock = new MutableClock(T0);
      Recorder audit = new Recorder();
      InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore(MAX_ENTRIES, null, audit);
      StoreBackedLoginAttemptPolicy policy = storeBacked(store, clock, new Recorder());
      String log = capturingStdErr(() -> flood(policy, MAX_ENTRIES, 0, clock));
      assertEquals(1, occurrences(log, CounterEvictionSignal.CODE), log);
      assertTrue(store.counterEvictionCount() > 0);
      clock.advance(Duration.ofSeconds(2));
      flood(policy, 1, MAX_ENTRIES, clock);
      assertTrue(audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_COUNTER_EVICTED) > 0);
    }
  }

  @Nested
  @DisplayName("New-key budget per address")
  class Budget {

    @Test
    @DisplayName("acceptance 5: an address past its budget of new keys is locked out until its window ends; another address is not")
    void inMemoryBudgetRefusesOneAddressOnly() {
      MutableClock clock = new MutableClock(T0);
      Recorder audit = new Recorder();
      InMemoryLoginAttemptPolicy policy = inMemory(clock, audit);
      int budget = NewKeyBudget.budgetFor(MAX_ENTRIES);
      assertEquals(50, budget, "a quarter of the table");
      String attacker = "192.0.2.10";
      for (int i = 0; i < budget; i++) {
        failedLogin(policy, "junk-" + i, attacker, clock);
      }
      clock.advance(Duration.ofMinutes(5));
      LoginAttemptDecision.LockedOut refused = assertInstanceOf(
          LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx("junk-" + budget, attacker, clock)));
      assertEquals(Duration.ofMinutes(10), refused.remaining(), "until the window of the address ends");
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          policy.beforeAttempt(ctx("junk-0", attacker, clock)), "a key that exists costs nothing");
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          policy.beforeAttempt(ctx("alice", "192.0.2.11", clock)), "another address is not touched");

      policy.flushRefusalAudit();
      List<RateLimitExceeded> events = audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_NEW_KEY_BUDGET);
      assertEquals(1, events.size());
      assertEquals(attacker, events.getFirst().subjectId());
      assertEquals(budget, events.getFirst().limit());
      assertEquals(0, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT),
          "the refusal is no account lockout");

      clock.advance(Duration.ofMinutes(10));
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          policy.beforeAttempt(ctx("junk-" + budget, attacker, clock)), "the next window renews it");
    }

    @Test
    @DisplayName("an IPv6 host is counted on its /64: fresh source addresses of one prefix share one budget")
    void ipv6PrefixSharesOneBudget() {
      MutableClock clock = new MutableClock(T0);
      InMemoryLoginAttemptPolicy policy = inMemory(clock, new Recorder());
      int budget = NewKeyBudget.budgetFor(MAX_ENTRIES);
      for (int i = 0; i < budget; i++) {
        failedLogin(policy, "junk-" + i, "2001:db8:1:2::" + Integer.toHexString(i + 1), clock);
      }
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx("junk-x", "2001:db8:1:2:ffff::1", clock)));
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          policy.beforeAttempt(ctx("junk-x", "2001:db8:1:3::1", clock)), "another /64");
    }

    @Test
    @DisplayName("SL012-D2: a store budget refusal is audited once, by the store, and not as an account lockout")
    void storeBudgetRefusalIsAuditedOnce() {
      MutableClock clock = new MutableClock(T0);
      Recorder storeAudit = new Recorder();
      Recorder policyAudit = new Recorder();
      InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore(MAX_ENTRIES, null, storeAudit);
      StoreBackedLoginAttemptPolicy policy = storeBacked(store, clock, policyAudit);
      int budget = NewKeyBudget.budgetFor(MAX_ENTRIES);
      String attacker = "192.0.2.20";
      for (int i = 0; i < budget; i++) {
        failedLogin(policy, "junk-" + i, attacker, clock);
      }
      for (int i = 0; i < 3; i++) {
        assertInstanceOf(LoginAttemptDecision.LockedOut.class,
            policy.beforeAttempt(ctx("fresh-" + i, attacker, clock)), "refusal " + i);
      }
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          policy.beforeAttempt(ctx("fresh-0", "192.0.2.21", clock)), "another address");

      policy.flushRefusalAudit();
      store.flushRefusalAudit(clock.instant());
      assertEquals(3, storeAudit.sum(LoginAttemptPolicy.AUDIT_SCOPE_NEW_KEY_BUDGET));
      assertEquals(attacker,
          storeAudit.scope(LoginAttemptPolicy.AUDIT_SCOPE_NEW_KEY_BUDGET).getFirst().subjectId());
      assertEquals(0, policyAudit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT),
          "the policy publishes no lockout for a refusal the store has audited");
    }

    @Test
    @DisplayName("blockedAndAudited is a refusal; open and blocked are not audited; an audited status must be a refusal")
    void attemptStatusCarriesTheAuditFlag() {
      Instant until = T0.plusSeconds(60);
      AttemptStatus audited = AttemptStatus.blockedAndAudited(0, until);
      assertTrue(audited.blocked());
      assertTrue(audited.refusalAudited());
      assertFalse(AttemptStatus.blocked(1, until).refusalAudited());
      assertFalse(AttemptStatus.open(1).refusalAudited());
      assertFalse(new AttemptStatus(1, java.util.Optional.of(until)).refusalAudited());
      assertThrows(IllegalArgumentException.class,
          () -> new AttemptStatus(0, java.util.Optional.empty(), true));
    }
  }
}
