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
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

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
    assertTrue(refused.error().code().endsWith("-capacity-exceeded"), refused.error().code());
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
}
