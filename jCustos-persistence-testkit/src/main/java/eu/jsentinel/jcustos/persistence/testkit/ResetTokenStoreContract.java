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
package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.reset.ResetTokenClaim;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every {@link ResetTokenStore} of the {@code credential.reset} package must satisfy
 * for {@link ResetTokenStore#replaceOpenTokens(ResetTokenRecord)} (NB04, JS-SEC-074, CWE-362,
 * CWE-640): the new record is the account's only open token, overlapping calls for one account
 * leave exactly one open token, and a full store refuses without retiring anything.
 *
 * <p>Since 00.86.00 (ER07-B) also for {@link ResetTokenStore#consumeRetiringOpenTokens(String)}:
 * the link is consumed and the account's other open links retired in one step, a link that is
 * not open is left alone, overlapping redemptions of siblings consume exactly one, and
 * redemptions overlapping with new requests never consume two links. A store that keeps the
 * interface's two-step default fails the race cases.</p>
 *
 * <p>Since 00.87.00 (SC050, CWE-495) also that zeroing the digest array read from a found record
 * leaves the stored record unchanged.</p>
 *
 * @since 00.85.00
 */
@DisplayName("ResetTokenStore — replaceOpenTokens contract (NB04)")
public interface ResetTokenStoreContract {

  /**
   * @param maxEntries upper bound on stored records
   * @return a fresh, empty store that holds at most {@code maxEntries} records and purges
   *     consumed and expired records when it is full
   */
  ResetTokenStore newStore(int maxEntries);

  /** Capacity of the store the tests use unless they test the bound itself. */
  int ROOMY = 10_000;

  /** Issue time of the sample records; their links stay valid for a day. */
  Instant T0 = Instant.now();

  /**
   * Builds a sample record.
   *
   * @param selector the token's selector
   * @param username the account
   * @param status   the token's status
   * @return new record
   */
  default ResetTokenRecord token(String selector, String username, ResetTokenStatus status) {
    return new ResetTokenRecord(new TokenDigestRecord(selector, new byte[] {1, 2, 3}), username,
        T0, T0.plus(Duration.ofDays(1)), status, 1L);
  }

  /**
   * @param store    the store
   * @param selector the token's selector
   * @return the stored status, or {@code null} when the record is gone
   */
  default ResetTokenStatus statusOf(ResetTokenStore store, String selector) {
    return store.findBySelector(selector).map(ResetTokenRecord::status).orElse(null);
  }

  @Test
  @DisplayName("replaceOpenTokens retires the account's open tokens and leaves the rest alone")
  default void replaceOpenTokensRetiresTheAccountsOpenTokens() {
    ResetTokenStore store = newStore(ROOMY);
    store.save(token("a1", "alice", ResetTokenStatus.ISSUED));
    store.save(token("a2", "alice", ResetTokenStatus.ISSUED));
    store.save(token("a3", "alice", ResetTokenStatus.CONSUMED));
    store.save(token("b1", "bob", ResetTokenStatus.ISSUED));

    Result<Integer, ResetTokenCapacityExceeded> replaced =
        store.replaceOpenTokens(token("a4", "alice", ResetTokenStatus.ISSUED));

    assertTrue(replaced.isSuccess());
    assertEquals(2, replaced.getOrThrow());
    assertEquals(ResetTokenStatus.EXPIRED, statusOf(store, "a1"));
    assertEquals(ResetTokenStatus.EXPIRED, statusOf(store, "a2"));
    assertEquals(ResetTokenStatus.CONSUMED, statusOf(store, "a3"), "a consumed token stays consumed");
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "a4"));
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "b1"), "another account's token stays");
  }

  @Test
  @DisplayName("replaceOpenTokens for an account without tokens stores the record and retires nothing")
  default void replaceOpenTokensOnAFreshAccount() {
    ResetTokenStore store = newStore(ROOMY);
    Result<Integer, ResetTokenCapacityExceeded> replaced =
        store.replaceOpenTokens(token("a1", "alice", ResetTokenStatus.ISSUED));
    assertEquals(0, replaced.getOrThrow());
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "a1"));
  }

  @Test
  @DisplayName("replaceOpenTokens rejects null and a selector that is already stored")
  default void replaceOpenTokensRejectsNullAndDuplicates() {
    ResetTokenStore store = newStore(ROOMY);
    assertThrows(NullPointerException.class, () -> store.replaceOpenTokens(null));
    store.save(token("a1", "alice", ResetTokenStatus.ISSUED));
    assertThrows(IllegalStateException.class,
        () -> store.replaceOpenTokens(token("a1", "alice", ResetTokenStatus.ISSUED)));
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "a1"), "the stored token is kept");
  }

  @Test
  @DisplayName("overlapping replaceOpenTokens calls for one account leave exactly one open token (NB04)")
  default void concurrentReplaceLeavesExactlyOneOpenToken() throws InterruptedException {
    int threads = 16;
    for (int run = 0; run < 25; run++) {
      ResetTokenStore store = newStore(ROOMY);
      CountDownLatch ready = new CountDownLatch(threads);
      CountDownLatch go = new CountDownLatch(1);
      CountDownLatch done = new CountDownLatch(threads);
      List<Throwable> failures = new CopyOnWriteArrayList<>();
      for (int i = 0; i < threads; i++) {
        String selector = "r" + run + "-t" + i;
        Thread.ofPlatform().start(() -> {
          try {
            ready.countDown();
            go.await();
            store.replaceOpenTokens(token(selector, "alice", ResetTokenStatus.ISSUED)).getOrThrow();
          } catch (Throwable failure) {
            failures.add(failure);
          } finally {
            done.countDown();
          }
        });
      }
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      go.countDown();
      assertTrue(done.await(30, TimeUnit.SECONDS));
      assertTrue(failures.isEmpty(), () -> "no call failed: " + failures);
      List<ResetTokenRecord> tokens = store.findByUsername("alice");
      assertEquals(threads, tokens.size(), "every call stored its token");
      long open = tokens.stream().filter(t -> t.status() == ResetTokenStatus.ISSUED).count();
      assertEquals(1, open, "run " + run + ": exactly one link stays open");
    }
  }

  @Test
  @DisplayName("a full store refuses an account without an open token and changes nothing")
  default void fullStoreRefusesAndChangesNothing() {
    ResetTokenStore store = newStore(2);
    store.save(token("b1", "bob", ResetTokenStatus.ISSUED));
    store.save(token("c1", "carol", ResetTokenStatus.ISSUED));

    Result<Integer, ResetTokenCapacityExceeded> replaced =
        store.replaceOpenTokens(token("a1", "alice", ResetTokenStatus.ISSUED));

    if (!(replaced instanceof Result.Failure<Integer, ResetTokenCapacityExceeded> refused)) {
      throw new AssertionError("a full store refuses, was " + replaced);
    }
    assertTrue(refused.error().code().endsWith(CapacityBound.CAPACITY_EXCEEDED_SUFFIX),
        refused.error().code());
    assertTrue(store.findBySelector("a1").isEmpty(), "nothing was stored");
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "b1"));
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "c1"));
  }

  @Test
  @DisplayName("a full store lets an account with an open token replace it")
  default void fullStoreLetsAnAccountReplaceItsOpenToken() {
    ResetTokenStore store = newStore(2);
    store.save(token("a1", "alice", ResetTokenStatus.ISSUED));
    store.save(token("b1", "bob", ResetTokenStatus.ISSUED));

    Result<Integer, ResetTokenCapacityExceeded> replaced =
        store.replaceOpenTokens(token("a2", "alice", ResetTokenStatus.ISSUED));

    assertEquals(1, replaced.getOrThrow());
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "a2"));
    assertNotEquals(ResetTokenStatus.ISSUED, statusOf(store, "a1"),
        "the older link is retired or purged");
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "b1"), "another account's token stays");
  }

  /** Number of threads of the redemption races (ER07-B). */
  int REDEMPTION_THREADS = 16;

  @Test
  @DisplayName("consumeRetiringOpenTokens consumes the link and retires the account's other open"
      + " links in one step (ER07-B)")
  default void consumeRetiresTheAccountsOpenTokens() {
    ResetTokenStore store = newStore(ROOMY);
    store.save(token("a1", "alice", ResetTokenStatus.ISSUED));
    store.save(token("a2", "alice", ResetTokenStatus.ISSUED));
    store.save(token("a3", "alice", ResetTokenStatus.ISSUED));
    store.save(token("a4", "alice", ResetTokenStatus.CONSUMED));
    store.save(token("b1", "bob", ResetTokenStatus.ISSUED));

    ResetTokenClaim claim = store.consumeRetiringOpenTokens("a2").orElseThrow();

    assertEquals("a2", claim.consumed().selector());
    assertEquals(ResetTokenStatus.CONSUMED, claim.consumed().status());
    assertEquals(2, claim.retiredSiblings());
    assertEquals(ResetTokenStatus.EXPIRED, statusOf(store, "a1"));
    assertEquals(ResetTokenStatus.CONSUMED, statusOf(store, "a2"));
    assertEquals(ResetTokenStatus.EXPIRED, statusOf(store, "a3"));
    assertEquals(ResetTokenStatus.CONSUMED, statusOf(store, "a4"), "a consumed token stays consumed");
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "b1"), "another account's token stays");
  }

  @Test
  @DisplayName("consumeRetiringOpenTokens leaves a link that is not open alone (ER07-B)")
  default void consumeRefusesALinkThatIsNotOpen() {
    ResetTokenStore store = newStore(ROOMY);
    store.save(token("used", "alice", ResetTokenStatus.CONSUMED));
    store.save(token("retired", "alice", ResetTokenStatus.EXPIRED));
    store.save(token("revoked", "alice", ResetTokenStatus.REVOKED));
    store.save(token("open", "alice", ResetTokenStatus.ISSUED));

    assertThrows(NullPointerException.class, () -> store.consumeRetiringOpenTokens(null));
    assertTrue(store.consumeRetiringOpenTokens("nobody-issued-this").isEmpty());
    for (String selector : List.of("used", "retired", "revoked")) {
      ResetTokenStatus before = statusOf(store, selector);
      assertTrue(store.consumeRetiringOpenTokens(selector).isEmpty(), selector);
      assertEquals(before, statusOf(store, selector), selector + " is unchanged");
    }
    assertEquals(ResetTokenStatus.ISSUED, statusOf(store, "open"),
        "a refused redemption retires nothing");
    assertTrue(store.consumeRetiringOpenTokens("open").isPresent());
    assertTrue(store.consumeRetiringOpenTokens("open").isEmpty(), "a link is consumed once");
  }

  @Test
  @DisplayName("overlapping redemptions of one account's open links consume exactly one (ER07-B)")
  default void concurrentRedemptionsOfSiblingsConsumeOnce() throws Exception {
    for (int run = 0; run < 25; run++) {
      ResetTokenStore store = newStore(ROOMY);
      String prefix = "r" + run + "-s";
      for (int i = 0; i < REDEMPTION_THREADS; i++) {
        store.save(token(prefix + i, "alice", ResetTokenStatus.ISSUED));
      }
      List<Optional<ResetTokenClaim>> claims = ContractRace.run(REDEMPTION_THREADS,
          i -> () -> store.consumeRetiringOpenTokens(prefix + i));
      long consumed = claims.stream().filter(Optional::isPresent).count();
      assertEquals(1, consumed, "run " + run + ": exactly one sibling is redeemed");
      ResetTokenClaim winner = claims.stream().flatMap(Optional::stream).findFirst().orElseThrow();
      assertEquals(REDEMPTION_THREADS - 1, winner.retiredSiblings(),
          "run " + run + ": the redemption retired every other link");
      for (ResetTokenRecord record : store.findByUsername("alice")) {
        assertNotEquals(ResetTokenStatus.ISSUED, record.status(),
            "run " + run + ": no link stays open");
      }
    }
  }

  @Test
  @DisplayName("redemptions overlapping with new requests never consume two links (ER07-B)")
  default void concurrentRedemptionsAndRequestsConsumeAtMostOne() throws Exception {
    // Three of four callers redeem an open link of the account, every fourth requests a new one.
    int requests = REDEMPTION_THREADS / 4;
    int siblings = REDEMPTION_THREADS - requests;
    for (int run = 0; run < 25; run++) {
      ResetTokenStore store = newStore(ROOMY);
      String prefix = "r" + run + "-";
      for (int i = 0; i < siblings; i++) {
        store.save(token(prefix + "s" + i, "alice", ResetTokenStatus.ISSUED));
      }
      List<Boolean> consumed = ContractRace.run(REDEMPTION_THREADS, i -> () -> {
        if (i < siblings) {
          return store.consumeRetiringOpenTokens(prefix + "s" + i).isPresent();
        }
        store.replaceOpenTokens(token(prefix + "n" + i, "alice", ResetTokenStatus.ISSUED))
            .getOrThrow();
        return false;
      });
      assertTrue(consumed.stream().filter(Boolean::booleanValue).count() <= 1,
          "run " + run + ": at most one link is redeemed, was " + consumed);
      List<ResetTokenRecord> tokens = store.findByUsername("alice");
      assertEquals(REDEMPTION_THREADS, tokens.size(),
          "run " + run + ": every request stored its link");
      long open = tokens.stream().filter(t -> t.status() == ResetTokenStatus.ISSUED).count();
      assertTrue(open <= 1, "run " + run + ": at most one link stays open, was " + open);
      if (consumed.contains(Boolean.TRUE)) {
        for (int i = 0; i < siblings; i++) {
          assertNotEquals(ResetTokenStatus.ISSUED, statusOf(store, prefix + "s" + i),
              "run " + run + ": a redemption leaves no older link open");
        }
      }
    }
  }

  @Test
  @DisplayName("zeroing the digest of a found record leaves the stored record unchanged (SC050)")
  default void zeroingAFoundDigestLeavesTheStoredRecordUnchanged() {
    ResetTokenStore store = newStore(ROOMY);
    store.save(token("sc050", "alice", ResetTokenStatus.ISSUED));
    Arrays.fill(store.findBySelector("sc050").orElseThrow().digest().verifierDigest(), (byte) 0);
    assertArrayEquals(new byte[] {1, 2, 3},
        store.findBySelector("sc050").orElseThrow().digest().copyVerifierDigest(),
        "a caller that zeroes a read digest must not change the stored record");
  }
}
