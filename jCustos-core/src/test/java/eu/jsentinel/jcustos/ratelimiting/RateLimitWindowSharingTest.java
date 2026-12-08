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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB10: the warning the shipped rate-limit stores log when callers with different windows share
 * a bucket. The log lines are read from {@code System.err}, where slf4j-simple - the logging
 * back end of the tests - writes them; no logger is replaced.
 */
@DisplayName("RateLimitWindowSharing - the warning for a bucket shared by windows (SB10)")
class RateLimitWindowSharingTest {

  @Test
  @DisplayName("the fingerprint is the first twelve hex digits of the scope's SHA-256")
  void fingerprintIsATruncatedSha256OfTheScope() {
    // SHA-256("abc") from FIPS 180-2:
    // ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    assertEquals("ba7816bf8f01",
        RateLimitWindowSharing.scopeFingerprint(new RateLimitKey(TenantId.DEFAULT, "abc")));
    String fingerprint = RateLimitWindowSharing.scopeFingerprint(
        new RateLimitKey(new TenantId("acme"), "ip:203.0.113.7"));
    assertTrue(fingerprint.matches("[0-9a-f]{12}"), fingerprint);
    assertEquals(fingerprint, RateLimitWindowSharing.scopeFingerprint(
        new RateLimitKey(new TenantId("other"), "ip:203.0.113.7")), "the tenant is not hashed");
    assertNotEquals(fingerprint, RateLimitWindowSharing.scopeFingerprint(
        new RateLimitKey(new TenantId("acme"), "ip:203.0.113.8")));
    assertThrows(NullPointerException.class, () -> RateLimitWindowSharing.scopeFingerprint(null));
  }

  @Test
  @DisplayName("the warning names code, tenant, fingerprint and both windows at WARN - never the scope")
  void warningCarriesTheFingerprintNotTheScope() {
    RateLimitKey key = new RateLimitKey(new TenantId("acme"), "login:user:alice@example.org");

    List<String> lines = warningsFor(key, () -> RateLimitWindowSharing.reportNarrowerWindow(
        key, Duration.ofMinutes(1), Duration.ofHours(1)));

    assertEquals(1, lines.size(), "one warning: " + lines);
    String line = lines.get(0);
    assertTrue(line.contains("WARN"), line);
    assertTrue(line.contains(RateLimitWindowSharing.LOG_CODE + ":"), line);
    assertTrue(line.contains("tenant acme"), line);
    assertTrue(line.contains("PT1M") && line.contains("PT1H"), line);
    assertFalse(line.contains("alice"), "the scope carries a user name: " + line);
    assertFalse(line.contains(key.scope()), line);
  }

  @Test
  @DisplayName("reportNarrowerWindow refuses null arguments")
  void refusesNull() {
    RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, "ip:203.0.113.7");
    Duration minute = Duration.ofMinutes(1);
    assertThrows(NullPointerException.class,
        () -> RateLimitWindowSharing.reportNarrowerWindow(null, minute, minute));
    assertThrows(NullPointerException.class,
        () -> RateLimitWindowSharing.reportNarrowerWindow(key, null, minute));
    assertThrows(NullPointerException.class,
        () -> RateLimitWindowSharing.reportNarrowerWindow(key, minute, null));
  }

  /**
   * Runs {@code action} with {@code System.err} captured.
   *
   * @return the lines of the warning that name the fingerprint of {@code key}
   */
  static List<String> warningsFor(RateLimitKey key, Runnable action) {
    String fingerprint = RateLimitWindowSharing.scopeFingerprint(key);
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8).lines()
        .filter(line -> line.contains(RateLimitWindowSharing.LOG_CODE))
        .filter(line -> line.contains(fingerprint))
        .toList();
  }
}
