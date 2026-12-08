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
package eu.jsentinel.jcustos.ratelimiting;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;

import static java.util.Objects.requireNonNull;

/**
 * The safety net of the shipped {@link RateLimitStore} implementations for a bucket that
 * callers with different windows share (SB10, CWE-799).
 *
 * <p>{@link RateLimitStore#tryAdmit} drops the events of a bucket that lie before its
 * {@code since}. When an admission with a narrower window meets a bucket that an admission
 * with a wider window used before, the events the wider window still counts are lost, and its
 * limit no longer holds. {@link InMemoryRateLimitPolicy} gives every configuration buckets of
 * its own since 00.84.30, so it no longer causes this; a policy of the application's own or a
 * caller that uses a store directly still can. The shipped stores therefore note the widest
 * window a bucket was admitted with and report the first narrower one through
 * {@link #reportNarrowerWindow}, once per bucket.</p>
 *
 * <p>The warning names the tenant and a fingerprint of the scope - the first twelve hex digits
 * of its SHA-256 - never the scope itself, which carries client addresses and user names.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class RateLimitWindowSharing {

  /**
   * The code the warning starts with: {@value}.
   *
   * @since 00.84.30
   */
  public static final String LOG_CODE = "ratelimit/bucket-shared-by-windows";

  /** Bytes of the scope's SHA-256 the warning carries, as twelve hex digits. */
  private static final int FINGERPRINT_BYTES = 6;

  private RateLimitWindowSharing() {
  }

  /**
   * Logs that an admission with the window {@code applied} pruned the bucket of {@code key},
   * which an admission with the wider window {@code widest} used before. The store calls it
   * once per bucket, outside its lock.
   *
   * @param key     the bucket's key; non-null
   * @param applied the window of the admission that pruned; non-null
   * @param widest  the widest window the bucket was admitted with before; non-null
   * @since 00.84.30
   */
  public static void reportNarrowerWindow(RateLimitKey key, Duration applied, Duration widest) {
    requireNonNull(key, "key must not be null");
    requireNonNull(applied, "applied must not be null");
    requireNonNull(widest, "widest must not be null");
    HasLogger.staticLogger().warn("{}: tenant {}, scope fingerprint {}: an admission with a window"
            + " of {} pruned a rate-limit bucket that was admitted with a window of {} before, so"
            + " the wider limit loses the events it still counts and does not hold. Give every"
            + " window keys of its own (InMemoryRateLimitPolicy does since 00.84.30) or a store of"
            + " its own.",
        LOG_CODE, LogFieldScrubber.scrub(key.tenant().value()), scopeFingerprint(key), applied,
        widest);
  }

  /**
   * @param key the key; non-null
   * @return the first twelve hex digits of the SHA-256 of the key's scope
   * @since 00.84.30
   */
  public static String scopeFingerprint(RateLimitKey key) {
    requireNonNull(key, "key must not be null");
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(key.scope().getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(digest, 0, FINGERPRINT_BYTES);
    } catch (NoSuchAlgorithmException missing) {
      throw new IllegalStateException("SHA-256 is part of every Java platform", missing);
    }
  }
}
