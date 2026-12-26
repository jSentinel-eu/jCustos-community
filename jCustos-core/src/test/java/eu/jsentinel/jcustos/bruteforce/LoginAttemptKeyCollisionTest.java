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

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL016 (CWE-407): the keys of the throttle tables are {@link Comparable}, so that user names
 * with one {@link String#hashCode()} - {@code "az"} and {@code "b["} collide, and so does every
 * concatenation of the two - keep a hash bucket a balanced tree instead of a list that each login
 * walks under the policy's monitor.
 */
@DisplayName("SL016 - throttle keys stay logarithmic under hash collisions")
class LoginAttemptKeyCollisionTest {

  private static final Instant T0 = Instant.parse("2026-12-26T09:00:00Z");
  /** Enough failures per key that the threshold is never reached while the tables fill. */
  private static final LoginAttemptConfiguration CONFIG = new LoginAttemptConfiguration(
      1_000, Duration.ofHours(1), Duration.ofMinutes(15), Duration.ofHours(1));
  private static final int NAMES = 20_000;
  private static final int MEASURED = 2_000;
  private static final String ADDRESS = "192.0.2.10";

  /** {@code count} distinct names of 32 characters, all with one {@code String.hashCode()}. */
  static List<String> collidingNames(int count) {
    List<String> names = new ArrayList<>(count);
    for (int n = 0; names.size() < count; n++) {
      StringBuilder name = new StringBuilder("u");
      for (int bit = 0; bit < 15; bit++) {
        name.append(((n >> bit) & 1) == 0 ? "az" : "b[");
      }
      name.append('x');
      names.add(name.toString());
    }
    return names;
  }

  /** {@code count} ordinary names of the same length. */
  static List<String> ordinaryNames(int count) {
    List<String> names = new ArrayList<>(count);
    for (int n = 0; n < count; n++) {
      names.add("user-" + String.format("%024d", n));
    }
    return names;
  }

  @Test
  @DisplayName("the generated names are distinct, survive canonicalisation and share one hash")
  void namesCollide() {
    List<String> names = collidingNames(NAMES);
    SubjectKeyCanonicalizer canonicalizer = SubjectKeyCanonicalizer.defaults();
    Set<String> canonical = new HashSet<>();
    Set<Integer> hashes = new HashSet<>();
    for (String name : names) {
      String key = canonicalizer.canonicalize(name);
      canonical.add(key);
      hashes.add(key.hashCode());
    }
    assertEquals(NAMES, canonical.size());
    assertEquals(1, hashes.size());
  }

  @Test
  @DisplayName("acceptance 3: LoginAttemptKey orders consistently with equals")
  void loginAttemptKeyIsComparableConsistentWithEquals() {
    LoginAttemptKey a = new LoginAttemptKey(TenantId.DEFAULT, "alice", "192.0.2.1");
    LoginAttemptKey sameAsA = new LoginAttemptKey(null, "alice", "192.0.2.1");
    LoginAttemptKey otherIp = new LoginAttemptKey(TenantId.DEFAULT, "alice", "192.0.2.2");
    LoginAttemptKey otherUser = new LoginAttemptKey(TenantId.DEFAULT, "bob", "192.0.2.1");
    LoginAttemptKey otherTenant = new LoginAttemptKey(new TenantId("acme"), "alice", "192.0.2.1");

    assertTrue(Comparable.class.isAssignableFrom(LoginAttemptKey.class));
    assertEquals(a, sameAsA);
    assertEquals(0, a.compareTo(sameAsA));
    for (LoginAttemptKey other : List.of(otherIp, otherUser, otherTenant)) {
      assertNotEquals(a, other);
      assertNotEquals(0, a.compareTo(other), other.toString());
      assertEquals(Integer.signum(a.compareTo(other)), -Integer.signum(other.compareTo(a)),
          "antisymmetry with " + other);
    }
  }

  @Test
  @DisplayName("acceptance 3: the in-memory policy's keys order consistently with equals")
  void policyKeysAreComparableConsistentWithEquals() {
    assertEquals(0, InMemoryLoginAttemptPolicy.compareCombinedKeys(
        "default", "alice", "192.0.2.1", "default", "alice", "192.0.2.1"));
    int byAddress = InMemoryLoginAttemptPolicy.compareCombinedKeys(
        "default", "alice", "192.0.2.1", "default", "alice", "192.0.2.2");
    assertNotEquals(0, byAddress);
    assertEquals(-Integer.signum(byAddress), Integer.signum(InMemoryLoginAttemptPolicy
        .compareCombinedKeys("default", "alice", "192.0.2.2", "default", "alice", "192.0.2.1")));
    assertNotEquals(0, InMemoryLoginAttemptPolicy.compareCombinedKeys(
        "default", "alice", "192.0.2.1", "acme", "alice", "192.0.2.1"));
    assertEquals(0, InMemoryLoginAttemptPolicy.compareAccountKeys(
        "default", "alice", "default", "alice"));
    assertNotEquals(0, InMemoryLoginAttemptPolicy.compareAccountKeys(
        "default", "alice", "default", "bob"));
  }

  @Test
  @DisplayName("acceptance 1/2: colliding names cost the in-memory policy no more than ordinary ones")
  void inMemoryPolicyStaysFastUnderCollisions() {
    Supplier<LoginAttemptPolicy> policy = () -> new InMemoryLoginAttemptPolicy(CONFIG,
        Clock.fixed(T0, ZoneOffset.UTC), NoopJCustosAuditService.INSTANCE);
    assertComparable(policy);
  }

  @Test
  @DisplayName("acceptance 1/2: colliding names cost the store-backed policy no more than ordinary ones")
  void storeBackedPolicyStaysFastUnderCollisions() {
    Supplier<LoginAttemptPolicy> policy = () -> new StoreBackedLoginAttemptPolicy(
        new InMemoryLoginAttemptStore(), CONFIG, TenantId.DEFAULT,
        Clock.fixed(T0, ZoneOffset.UTC), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);
    assertComparable(policy);
  }

  /**
   * Fills one policy with colliding and one with ordinary names, then measures further failed
   * logins on both. Before the fix the colliding policy was 41 (in memory) and 322 (store-backed)
   * times slower at 20 000 keys; the bound of 10 leaves room for a noisy machine.
   */
  private static void assertComparable(Supplier<LoginAttemptPolicy> factory) {
    long colliding = Long.MAX_VALUE;
    long ordinary = Long.MAX_VALUE;
    List<String> collidingNames = collidingNames(NAMES + MEASURED);
    List<String> ordinaryNames = ordinaryNames(NAMES + MEASURED);
    for (int round = 0; round < 2; round++) {
      colliding = Math.min(colliding, measure(factory.get(), collidingNames));
      ordinary = Math.min(ordinary, measure(factory.get(), ordinaryNames));
    }
    double ratio = (double) colliding / Math.max(1, ordinary);
    assertTrue(ratio < 10.0, "colliding names took " + ratio + " times as long ("
        + colliding / 1_000_000 + " ms against " + ordinary / 1_000_000 + " ms)");
  }

  /** @return the nanoseconds the last {@link #MEASURED} failed logins took after filling */
  private static long measure(LoginAttemptPolicy policy, List<String> names) {
    for (int i = 0; i < NAMES; i++) {
      failedLogin(policy, names.get(i));
    }
    long start = System.nanoTime();
    for (int i = NAMES; i < NAMES + MEASURED; i++) {
      failedLogin(policy, names.get(i));
    }
    return System.nanoTime() - start;
  }

  private static void failedLogin(LoginAttemptPolicy policy, String name) {
    LoginAttemptContext attempt = new LoginAttemptContext(name, ADDRESS, null, T0);
    policy.beforeAttempt(attempt);
    policy.recordFailure(attempt);
  }
}
