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

import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL033 (CWE-799, CWE-307), the sibling of F22 / JS-SEC-062: the {@link AbuseDimension#CLIENT_ADDRESS}
 * counters of {@link InMemoryAbuseDetectionService} count an IPv6 address for its prefix - /64
 * by default - as the address counters of the login policies do. Until 00.87.00 every address
 * of a /64 had a budget of its own, so one IPv6 host that picked a new source address for every
 * request passed the per-address limits of {@link AbuseLimitsPolicy#defaults()} without end.
 * Real service, real default policy, a recording audit sink and a real
 * {@link PasswordResetService} over in-memory stores; no mocks.
 */
@DisplayName("SL033 - InMemoryAbuseDetectionService counts an IPv6 address for its /64")
class InMemoryAbuseDetectionServiceIpv6PrefixTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  /** Block threshold of the default policy for RESET_REQUEST / CLIENT_ADDRESS. */
  private static final int RESET_ADDRESS_BLOCK_AT = AbuseLimitsPolicy.defaults()
      .limit(AbuseAttemptType.RESET_REQUEST, AbuseDimension.CLIENT_ADDRESS).orElseThrow()
      .blockAt();
  /**
   * Delay threshold of the same limit; the reset service refuses a delayed request (SC183).
   */
  private static final int RESET_ADDRESS_DELAY_AT = AbuseLimitsPolicy.defaults()
      .limit(AbuseAttemptType.RESET_REQUEST, AbuseDimension.CLIENT_ADDRESS).orElseThrow()
      .delayAt();
  private static final String SCOPE = "RESET_REQUEST/CLIENT_ADDRESS";

  private static AbuseAttemptContext reset(String username, String address, int second) {
    return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, Optional.of(username),
        Optional.of(address), TenantId.DEFAULT, T0.plusSeconds(second));
  }

  /** The address {@code host} of the /64 {@code 2001:db8:0:<subnet>::/64}. */
  private static String address(int subnet, int host) {
    return "2001:db8:0:" + Integer.toHexString(subnet) + ":" + Integer.toHexString(host >>> 16)
        + ":" + Integer.toHexString(host & 0xFFFF) + ":abcd:" + Integer.toHexString(host + 1);
  }

  /** Admits and completes {@code count} requests, each for a new account; returns the blocks. */
  private static int blockedOf(InMemoryAbuseDetectionService service, int count, int subnet,
                               String accountPrefix) {
    int blocked = 0;
    for (int i = 0; i < count; i++) {
      AbuseAttemptContext request = reset(accountPrefix + i, address(subnet, i), i);
      AbuseDecision decision = service.admit(request);
      if (decision instanceof AbuseDecision.Block) {
        blocked++;
      } else {
        service.complete(request, AttemptOutcome.SUCCESS);
      }
    }
    return blocked;
  }

  private static List<RateLimitExceeded> addressEvents(CredentialTestKit.RecordingAudit audit) {
    return audit.events.stream()
        .filter(RateLimitExceeded.class::isInstance)
        .map(RateLimitExceeded.class::cast)
        .filter(event -> event.scope().equals(SCOPE))
        .toList();
  }

  @Test
  @DisplayName("400 reset requests for 400 accounts from 400 addresses of one /64: 30 pass, the rest are blocked under the bucket")
  void oneSlash64SharesOneBudget() {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);

    int blocked = blockedOf(service, 400, 1, "user-");

    assertEquals(400 - RESET_ADDRESS_BLOCK_AT, blocked,
        "only the block threshold of the address passes, whatever the source address");
    RateLimitExceeded block = addressEvents(audit).stream()
        .filter(event -> event.limit() == RESET_ADDRESS_BLOCK_AT)
        .findFirst().orElseThrow();
    assertEquals("2001:db8:0:1::/64", block.subjectId(), "the audit names the bucket");
  }

  @Test
  @DisplayName("two /64 keep two budgets")
  void twoPrefixesKeepTwoBudgets() {
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        AbuseLimitsPolicy.defaults(), new CredentialTestKit.RecordingAudit());

    assertEquals(400 - RESET_ADDRESS_BLOCK_AT, blockedOf(service, 400, 1, "a-"));
    assertEquals(400 - RESET_ADDRESS_BLOCK_AT, blockedOf(service, 400, 2, "b-"),
        "the second /64 starts with a budget of its own");
  }

  @Test
  @DisplayName("every spelling of one IPv6 address, bracketed with a port as well, counts in one counter")
  void spellingsShareOneCounter() {
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        AbuseLimitsPolicy.defaults(), new CredentialTestKit.RecordingAudit());
    List<String> spellings = List.of("2001:db8:0:1::1", "2001:DB8:0:1::1",
        "2001:db8:0:1:0:0:0:1", "2001:0db8:0000:0001::1", "[2001:db8:0:1::1]:4711");
    for (int i = 0; i < spellings.size(); i++) {
      service.recordOutcome(reset("user-" + i, spellings.get(i), i), AttemptOutcome.SUCCESS);
    }

    assertEquals(spellings.size(), service.countOf(reset("someone", "2001:db8:0:1::99", 10),
        AbuseDimension.CLIENT_ADDRESS));
  }

  @Test
  @DisplayName("IPv4 stays exact; an IPv4-mapped address shares the counter of its IPv4 address")
  void ipv4StaysExact() {
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        AbuseLimitsPolicy.defaults(), new CredentialTestKit.RecordingAudit());
    service.recordOutcome(reset("a", "203.0.113.5", 0), AttemptOutcome.SUCCESS);
    service.recordOutcome(reset("b", "::ffff:203.0.113.5", 1), AttemptOutcome.SUCCESS);
    service.recordOutcome(reset("c", "203.0.113.6", 2), AttemptOutcome.SUCCESS);

    assertEquals(2, service.countOf(reset("x", "203.0.113.5", 3), AbuseDimension.CLIENT_ADDRESS));
    assertEquals(1, service.countOf(reset("x", "203.0.113.6", 3), AbuseDimension.CLIENT_ADDRESS));
  }

  @Test
  @DisplayName("prefix length 128 restores one budget per address; a length outside 32 to 128 is refused")
  void prefixLengthIsConfigurable() {
    InMemoryAbuseDetectionService exact = new InMemoryAbuseDetectionService(
        AbuseLimitsPolicy.defaults(), new CredentialTestKit.RecordingAudit(),
        InMemoryAbuseDetectionService.DEFAULT_MAX_ENTRIES, SubjectKeyCanonicalizer.defaults(),
        LoginAttemptLimits.MAX_IPV6_PREFIX_LENGTH);
    assertEquals(0, blockedOf(exact, 400, 1, "user-"),
        "with /128 every address of the /64 has a budget of its own");

    InMemoryAbuseDetectionService slash48 = new InMemoryAbuseDetectionService(
        AbuseLimitsPolicy.defaults(), new CredentialTestKit.RecordingAudit(),
        InMemoryAbuseDetectionService.DEFAULT_MAX_ENTRIES, SubjectKeyCanonicalizer.defaults(),
        48);
    blockedOf(slash48, 400, 1, "a-");
    assertEquals(400, blockedOf(slash48, 400, 2, "b-"),
        "with /48 two /64 of one /48 share the budget");

    for (int invalid : new int[] {LoginAttemptLimits.MIN_IPV6_PREFIX_LENGTH - 1,
        LoginAttemptLimits.MAX_IPV6_PREFIX_LENGTH + 1, -1}) {
      assertThrows(IllegalArgumentException.class, () -> new InMemoryAbuseDetectionService(
          AbuseLimitsPolicy.defaults(), new CredentialTestKit.RecordingAudit(),
          InMemoryAbuseDetectionService.DEFAULT_MAX_ENTRIES, SubjectKeyCanonicalizer.defaults(),
          invalid), "prefix length " + invalid);
    }
  }

  @Test
  @DisplayName("an address text of 10 000 characters that is no IP literal keeps a bounded key (RF06)")
  void overlongTextStaysBounded() {
    AbuseLimitsPolicy addressOnly = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.RESET_REQUEST, AbuseDimension.CLIENT_ADDRESS,
            new AbuseLimitsPolicy.Limit(Duration.ofHours(1), 10, 0, 30,
                Duration.ofSeconds(1), Duration.ofHours(1)))
        .build();
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        addressOnly, new CredentialTestKit.RecordingAudit());
    String huge = "h".repeat(10_000);
    service.recordOutcome(reset("a", huge, 0), AttemptOutcome.SUCCESS);

    assertTrue(service.longestTrackedKeyLength() <= AddressBucket.MAX_TEXT_LENGTH,
        "key length " + service.longestTrackedKeyLength());
    assertEquals(1, service.countOf(reset("b", huge, 1), AbuseDimension.CLIENT_ADDRESS));
  }

  @Test
  @DisplayName("through PasswordResetService: 400 requests for 400 accounts from one /64 are refused after 10 (delay refused since SC183) and blocked after 30")
  void resetServiceThrottlesTheSlash64() {
    CredentialTestKit kit = new CredentialTestKit();
    PasswordResetService reset = new PasswordResetService(kit.credentials, kit.resetTokens,
        kit.digests, kit.hashing, kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock,
        kit.audit)
        .withAbuseDetection(new InMemoryAbuseDetectionService(
            AbuseLimitsPolicy.defaults(), kit.audit));

    int blocked = 0;
    for (int i = 0; i < 400; i++) {
      ResetTokenCreationResult result =
          reset.issue("nobody-" + i, Duration.ofMinutes(15), address(1, i));
      if (result == ResetTokenCreationResult.Blocked.INSTANCE) {
        blocked++;
      } else {
        assertSame(ResetTokenCreationResult.UnknownUser.INSTANCE, result, "request " + i);
      }
      kit.clock.advance(Duration.ofSeconds(1));
    }

    assertEquals(400 - RESET_ADDRESS_DELAY_AT, blocked);
    assertInstanceOf(RateLimitExceeded.class, kit.audit.events.stream()
        .filter(RateLimitExceeded.class::isInstance)
        .map(RateLimitExceeded.class::cast)
        .filter(event -> event.scope().equals(SCOPE))
        .filter(event -> event.subjectId().equals("2001:db8:0:1::/64"))
        .findFirst().orElseThrow());
  }
}
