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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicyTest.RecordingAudit;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.CapacityBound;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.text.Normalizer;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB06 (CWE-770, CWE-400): the throttle tables bound the number of their keys, and since
 * 00.84.30 the size of each key as well - whatever canonicaliser the policy is built with. Real
 * policies, a real in-memory store behind a small recording store, no mocks.
 */
@DisplayName("SB06 - the login throttle bounds the size of its keys")
class LoginAttemptKeySizeBoundTest {

  private static final Instant T0 = Instant.parse("2026-12-08T10:00:00Z");
  private static final Clock CLOCK = Clock.fixed(T0, ZoneOffset.UTC);
  private static final LoginAttemptConfiguration CONFIG = LoginAttemptConfiguration.defaults();
  /** The address counter on, with a threshold the test never reaches. */
  private static final LoginAttemptLimits LIMITS = LoginAttemptLimits.of(CONFIG)
      .withAddressLimit(new LoginAttemptLimits.AddressLimit(1_000, Duration.ofMinutes(15),
          Duration.ofMinutes(1), Duration.ofMinutes(10)));

  private static final String MEGABYTE_NAME = "a".repeat(1_000_000);
  private static final String OTHER_MEGABYTE_NAME = "b".repeat(1_000_000);
  /** 256 x U+FDFA: within MAX_RAW_LENGTH, and 4 608 code units after NFKC. */
  private static final String EXPANDING_NAME = "ﷺ".repeat(SubjectKeyCanonicalizer.MAX_RAW_LENGTH);
  private static final String OTHER_EXPANDING_NAME =
      "ﷺ".repeat(SubjectKeyCanonicalizer.MAX_RAW_LENGTH - 1) + "x";
  /** Text that is no IP literal, so AddressBucket keeps it as text. */
  private static final String OVERLONG_ADDRESS = "unknown-proxy-" + "z".repeat(100_000);

  static Stream<Arguments> canonicalisers() {
    SubjectKeyCanonicalizer unbounded = raw -> raw;
    return Stream.of(
        Arguments.of("defaults()", SubjectKeyCanonicalizer.defaults()),
        Arguments.of("exact()", SubjectKeyCanonicalizer.exact()),
        Arguments.of("raw -> raw", unbounded));
  }

  // ── canonicaliser ────────────────────────────────────────────

  @Test
  @DisplayName("defaults() bounds the normalised key, not only the input, and stays idempotent")
  void defaultsBoundTheNormalisedKey() {
    SubjectKeyCanonicalizer defaults = SubjectKeyCanonicalizer.defaults();
    String key = defaults.canonicalize(EXPANDING_NAME);

    assertTrue(key.length() <= SubjectKeyCanonicalizer.MAX_KEY_LENGTH, "length " + key.length());
    assertTrue(key.startsWith(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX), "a digest key");
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH, key.length());
    assertEquals(key, defaults.canonicalize(key), "idempotent");
    assertEquals(key, defaults.canonicalize(EXPANDING_NAME), "stable");
    assertNotEquals(key, defaults.canonicalize(OTHER_EXPANDING_NAME));
    assertEquals(key, defaults.canonicalize(Normalizer.normalize(EXPANDING_NAME,
            Normalizer.Form.NFKC)),
        "the key is the digest of the normalised form, so the normalised spelling shares it");

    String fitting = "ﷺ".repeat(14);   // 252 code units after NFKC
    assertEquals(Normalizer.normalize(fitting, Normalizer.Form.NFKC), defaults.canonicalize(fitting),
        "a normalised name within the bound is kept, not hashed");
    assertTrue(defaults.canonicalize("ﷺ".repeat(15))
        .startsWith(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX), "270 code units are hashed");
  }

  @Test
  @DisplayName("exact() keeps names up to the bound and hashes longer ones to a fixed length")
  void exactBoundsItsKeys() {
    SubjectKeyCanonicalizer exact = SubjectKeyCanonicalizer.exact();
    String key = exact.canonicalize(MEGABYTE_NAME);

    // length first: a failing assertion must not print a megabyte
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH, key.length());
    assertTrue(key.startsWith(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX), "a digest key");
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX.length() + 64,
        SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH);
    assertEquals(key, exact.canonicalize(key), "idempotent");
    assertNotEquals(key, exact.canonicalize(OTHER_MEGABYTE_NAME));

    String atTheBound = " A".repeat(SubjectKeyCanonicalizer.MAX_KEY_LENGTH / 2);
    assertEquals(atTheBound, exact.canonicalize(atTheBound), "unchanged up to the bound");
    assertEquals(" ALICE ", exact.canonicalize(" ALICE "));
  }

  @Test
  @DisplayName("boundedKey refuses a bound too short for the digest key")
  void boundedKeyNeedsRoomForTheDigest() {
    assertThrows(IllegalArgumentException.class,
        () -> SubjectKeyCanonicalizer.boundedKey("x", SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH - 1));
    String hashed = SubjectKeyCanonicalizer.boundedKey("x".repeat(81),
        SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH);
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH, hashed.length());
    assertEquals(hashed, SubjectKeyCanonicalizer.boundedKey(hashed,
        SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH), "a fixed point");
  }

  @Test
  @DisplayName("an address text over the bound becomes a fixed-length bucket; IP literals are unchanged")
  void addressTextIsBounded() {
    String bucket = AddressBucket.of(OVERLONG_ADDRESS, 64);
    assertEquals(AddressBucket.MAX_TEXT_LENGTH, bucket.length());
    assertEquals(bucket, AddressBucket.of(OVERLONG_ADDRESS, 64), "stable");
    assertEquals(bucket, AddressBucket.of(bucket, 64), "a fixed point");
    assertEquals("203.0.113.5", AddressBucket.of("203.0.113.5", 64));
    assertEquals("2001:db8:1:2::/64", AddressBucket.of("2001:db8:1:2:a:b:c:d", 64));
    assertEquals("proxy.example", AddressBucket.boundedText(" Proxy.Example "));
  }

  // ── in-memory policy ─────────────────────────────────────────

  @ParameterizedTest(name = "{0}")
  @MethodSource("canonicalisers")
  @DisplayName("in-memory policy: over-long names lock their own key, and no key is longer than the bound")
  void inMemoryPolicyBoundsItsKeys(String label, SubjectKeyCanonicalizer canonicalizer) {
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(LIMITS, CLOCK,
        new RecordingAudit(), CapacityBound.DEFAULT_MAX_ENTRIES, canonicalizer);

    exerciseLockout(policy);

    assertTrue(policy.longestTrackedKeyLength() <= SubjectKeyCanonicalizer.MAX_KEY_LENGTH,
        label + ": a key of " + policy.longestTrackedKeyLength() + " code units is kept");
  }

  // ── store-backed policy ──────────────────────────────────────

  @ParameterizedTest(name = "{0}")
  @MethodSource("canonicalisers")
  @DisplayName("store-backed policy: the store never receives a key over the bound")
  void storeBackedPolicyHandsTheStoreBoundedKeys(String label,
                                                 SubjectKeyCanonicalizer canonicalizer) {
    RecordingStore store = new RecordingStore();
    StoreBackedLoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store, LIMITS,
        TenantId.DEFAULT, CLOCK, canonicalizer, new RecordingAudit());

    exerciseLockout(policy);

    assertFalse(store.keys.isEmpty());
    int userIdBound = LoginAttemptKey.ACCOUNT_USER_ID_PREFIX.length()
        + SubjectKeyCanonicalizer.MAX_KEY_LENGTH;
    for (LoginAttemptKey key : store.keys) {
      assertTrue(key.userId().length() <= userIdBound,
          label + ": userId of " + key.userId().length() + " code units");
      assertTrue(key.ip().length() <= AddressBucket.MAX_TEXT_LENGTH,
          label + ": ip of " + key.ip().length() + " code units");
    }
    assertTrue(store.keys.stream().anyMatch(LoginAttemptKey::addressScoped),
        "the address counter was exercised");
  }

  /**
   * Five failed logins each for a megabyte name and for 256 x U+FDFA, all from an over-long
   * address text: the sixth attempt of each name is locked out, another over-long name is not.
   */
  private static void exerciseLockout(LoginAttemptPolicy policy) {
    for (String name : List.of(MEGABYTE_NAME, EXPANDING_NAME)) {
      for (int i = 0; i < CONFIG.failureThreshold(); i++) {
        LoginAttemptContext attempt = new LoginAttemptContext(name, OVERLONG_ADDRESS, null, T0);
        assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(attempt));
        policy.recordFailure(attempt);
      }
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(new LoginAttemptContext(name, OVERLONG_ADDRESS, null, T0)),
          "the same over-long name hits the same key");
    }
    for (String other : List.of(OTHER_MEGABYTE_NAME, OTHER_EXPANDING_NAME)) {
      LoginAttemptContext attempt = new LoginAttemptContext(other, OVERLONG_ADDRESS, null, T0);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(attempt),
          "another over-long name has a key of its own");
      policy.abandonAttempt(attempt);
    }
  }

  // ── LoginAttemptKey ──────────────────────────────────────────

  @Test
  @DisplayName("LoginAttemptKey refuses an over-long userId or ip and accepts every key a policy builds")
  void loginAttemptKeyIsTheLastBarrier() {
    IllegalArgumentException longUser = assertThrows(IllegalArgumentException.class,
        () -> new LoginAttemptKey(null, "x".repeat(1_000_000), "127.0.0.1"));
    assertTrue(longUser.getMessage().length() < 200, "the message names the length, not the value");
    assertThrows(IllegalArgumentException.class,
        () -> new LoginAttemptKey(null, "alice", "1".repeat(LoginAttemptKey.MAX_IP_LENGTH + 1)));
    assertThrows(IllegalArgumentException.class, () -> LoginAttemptKey.forAccount(null,
        "x".repeat(SubjectKeyCanonicalizer.MAX_KEY_LENGTH + 1)));

    String atTheBound = LoginAttemptKey.RESERVED_PREFIX
        + "x".repeat(SubjectKeyCanonicalizer.MAX_KEY_LENGTH - 1);
    LoginAttemptKey account = LoginAttemptKey.forAccount(null, atTheBound);
    assertEquals(LoginAttemptKey.MAX_USER_ID_LENGTH, account.userId().length());
    LoginAttemptKey tuple = new LoginAttemptKey(null, LoginAttemptKey.accountUserId(atTheBound),
        "a".repeat(LoginAttemptKey.MAX_IP_LENGTH));
    assertEquals(SubjectKeyCanonicalizer.MAX_KEY_LENGTH + 1, tuple.userId().length(),
        "the escaped name of the tuple key is accepted");
    assertEquals(LoginAttemptKey.ADDRESS_USER_ID,
        LoginAttemptKey.forAddress(null, AddressBucket.of(OVERLONG_ADDRESS, 64)).userId());
  }

  /**
   * A real store: records every key it is handed and passes the call on to an
   * {@link InMemoryLoginAttemptStore}.
   */
  private static final class RecordingStore implements LoginAttemptStore {
    private final InMemoryLoginAttemptStore delegate = new InMemoryLoginAttemptStore();
    private final List<LoginAttemptKey> keys = new CopyOnWriteArrayList<>();

    private LoginAttemptKey seen(LoginAttemptKey key) {
      keys.add(key);
      return key;
    }

    @Override
    public void recordFailure(LoginAttemptKey key, Instant at) {
      delegate.recordFailure(seen(key), at);
    }

    @Override
    public int failureCount(LoginAttemptKey key) {
      return delegate.failureCount(seen(key));
    }

    @Override
    public Optional<Instant> lastFailureAt(LoginAttemptKey key) {
      return delegate.lastFailureAt(seen(key));
    }

    @Override
    public void reset(LoginAttemptKey key) {
      delegate.reset(seen(key));
    }

    @Override
    public AttemptStatus tryBeginAttempt(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      return delegate.tryBeginAttempt(seen(key), now, limits);
    }

    @Override
    public AttemptStatus completeFailure(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      return delegate.completeFailure(seen(key), now, limits);
    }

    @Override
    public AttemptStatus completeSuccess(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      return delegate.completeSuccess(seen(key), now, limits);
    }

    @Override
    public void abandonAttempt(LoginAttemptKey key, Instant now) {
      delegate.abandonAttempt(seen(key), now);
    }
  }
}
