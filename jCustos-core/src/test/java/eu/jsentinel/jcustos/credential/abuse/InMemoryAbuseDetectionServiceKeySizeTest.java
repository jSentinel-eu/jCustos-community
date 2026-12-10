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
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF06 of the exit review of 00.84.30, the follow-up of SB06 (CWE-770, CWE-400): the keys of the
 * counters of {@link InMemoryAbuseDetectionService} are bounded in size, whatever canonicaliser
 * the service was built with and whatever text arrives as client address or tenant. Until
 * 00.85.00 a canonicaliser that does not bound its result, or a client address or tenant taken
 * from request headers, made every attempt keep a key of the size of the text - with 100 000
 * counters several GiB. Real service, real policy, a recording audit sink; the canonicaliser
 * returns its input unchanged.
 */
@DisplayName("RF06 - InMemoryAbuseDetectionService: counter keys are bounded in size")
class InMemoryAbuseDetectionServiceKeySizeTest {

  private static final Instant T0 = Instant.parse("2026-12-10T10:00:00Z");
  private static final Duration WINDOW = Duration.ofMinutes(15);
  private static final int HUGE = 100_000;

  /** Returns the name as it comes - no bound of its own. */
  private static final SubjectKeyCanonicalizer UNBOUNDED = raw -> raw;

  /** One limit with a delay from the first event, for the dimensions under test. */
  private static AbuseLimitsPolicy policy(AbuseDimension... dimensions) {
    AbuseLimitsPolicy.Builder builder = AbuseLimitsPolicy.builder();
    for (AbuseDimension dimension : dimensions) {
      builder.with(AbuseAttemptType.LOGIN, dimension, new AbuseLimitsPolicy.Limit(
          WINDOW, 1, 0, 0, Duration.ofSeconds(1), WINDOW));
    }
    return builder.build();
  }

  private static InMemoryAbuseDetectionService service(
      AbuseLimitsPolicy policy, CredentialTestKit.RecordingAudit audit) {
    return new InMemoryAbuseDetectionService(policy, audit,
        InMemoryAbuseDetectionService.DEFAULT_MAX_ENTRIES, UNBOUNDED);
  }

  private static AbuseAttemptContext login(String username, String address, String tenant,
                                           int second) {
    return new AbuseAttemptContext(AbuseAttemptType.LOGIN, Optional.ofNullable(username),
        Optional.ofNullable(address), TenantId.of(tenant), T0.plusSeconds(second));
  }

  private static String huge(char filler, char last) {
    return String.valueOf(filler).repeat(HUGE - 1) + last;
  }

  private static List<RateLimitExceeded> events(CredentialTestKit.RecordingAudit audit,
                                                AbuseDimension dimension) {
    return audit.events.stream()
        .filter(RateLimitExceeded.class::isInstance)
        .map(RateLimitExceeded.class::cast)
        .filter(event -> event.scope().equals("LOGIN/" + dimension.name()))
        .toList();
  }

  @Test
  @DisplayName("100 000-character user name, client address and tenant: no key over the bound")
  void overlongTextsKeepBoundedKeys() {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService service = service(policy(AbuseDimension.USERNAME,
        AbuseDimension.CLIENT_ADDRESS, AbuseDimension.TENANT, AbuseDimension.GLOBAL), audit);
    AbuseAttemptContext attempt = login(huge('u', 'x'), huge('a', 'x'), huge('t', 'x'), 0);

    service.recordOutcome(attempt, AttemptOutcome.FAILURE);
    service.admit(attempt);

    assertEquals(4, service.trackedCounterCount(), "one counter per dimension");
    assertTrue(service.longestTrackedKeyLength() > 0);
    assertTrue(service.longestTrackedKeyLength()
            <= InMemoryAbuseDetectionService.MAX_DIMENSION_KEY_LENGTH,
        "longest key " + service.longestTrackedKeyLength());
    assertEquals(517, InMemoryAbuseDetectionService.MAX_DIMENSION_KEY_LENGTH);
    for (AbuseDimension dimension : List.of(AbuseDimension.USERNAME,
        AbuseDimension.CLIENT_ADDRESS, AbuseDimension.TENANT, AbuseDimension.GLOBAL)) {
      assertEquals(2, service.countOf(attempt, dimension),
          "the same over-long text counts on one counter: " + dimension);
    }
  }

  @Test
  @DisplayName("two different over-long user names, addresses and tenants keep different counters")
  void differentOverlongTextsKeepDifferentCounters() {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService service = service(policy(AbuseDimension.USERNAME,
        AbuseDimension.CLIENT_ADDRESS, AbuseDimension.TENANT), audit);
    AbuseAttemptContext first = login(huge('u', 'x'), huge('a', 'x'), huge('t', 'x'), 0);
    AbuseAttemptContext second = login(huge('u', 'y'), huge('a', 'y'), huge('t', 'y'), 1);

    service.recordOutcome(first, AttemptOutcome.FAILURE);
    service.recordOutcome(second, AttemptOutcome.FAILURE);
    service.recordOutcome(second, AttemptOutcome.FAILURE);

    assertEquals(6, service.trackedCounterCount(), "three dimensions, two texts each");
    for (AbuseDimension dimension : List.of(AbuseDimension.USERNAME,
        AbuseDimension.CLIENT_ADDRESS, AbuseDimension.TENANT)) {
      assertEquals(1, service.countOf(first, dimension), dimension.name());
      assertEquals(2, service.countOf(second, dimension), dimension.name());
    }
    assertTrue(service.longestTrackedKeyLength()
        <= InMemoryAbuseDetectionService.MAX_DIMENSION_KEY_LENGTH);
  }

  @Test
  @DisplayName("an over-long user name of one tenant does not share a counter with another tenant")
  void overlongNamesStayPerTenant() {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService service = service(policy(AbuseDimension.USERNAME), audit);
    String name = huge('u', 'x');

    service.recordOutcome(login(name, null, huge('t', 'x'), 0), AttemptOutcome.FAILURE);

    assertEquals(1, service.countOf(login(name, null, huge('t', 'x'), 0),
        AbuseDimension.USERNAME));
    assertEquals(0, service.countOf(login(name, null, huge('t', 'y'), 0),
        AbuseDimension.USERNAME));
    assertEquals(0, service.countOf(login(name, null, "default", 0), AbuseDimension.USERNAME));
  }

  @Test
  @DisplayName("names, addresses and tenants of normal length keep their keys and audit subjects")
  void normalLengthTextsKeepTheirKeys() {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService service = service(policy(AbuseDimension.USERNAME), audit);
    String name = "Alice-" + "n".repeat(SubjectKeyCanonicalizer.MAX_KEY_LENGTH - 6);
    String tenant = "t".repeat(InMemoryAbuseDetectionService.MAX_TENANT_KEY_LENGTH);

    service.recordOutcome(login(name, null, tenant, 0), AttemptOutcome.FAILURE);
    service.evaluate(login(name, null, tenant, 1));

    assertEquals(InMemoryAbuseDetectionService.MAX_DIMENSION_KEY_LENGTH,
        service.longestTrackedKeyLength(), "a name and a tenant at their bounds are kept as such");
    List<RateLimitExceeded> events = events(audit, AbuseDimension.USERNAME);
    assertEquals(1, events.size());
    assertEquals(name, events.getFirst().subjectId(), "the name as the canonicaliser returned it");
  }

  @Test
  @DisplayName("the audit subject of an over-long user name or address is its bounded key")
  void auditSubjectsAreBounded() {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService byName = service(policy(AbuseDimension.USERNAME), audit);
    byName.recordOutcome(login(huge('u', 'x'), null, "default", 0), AttemptOutcome.FAILURE);
    byName.evaluate(login(huge('u', 'x'), null, "default", 1));
    InMemoryAbuseDetectionService byAddress =
        service(policy(AbuseDimension.CLIENT_ADDRESS), audit);
    byAddress.recordOutcome(login(null, huge('a', 'x'), "default", 0), AttemptOutcome.FAILURE);
    byAddress.evaluate(login(null, huge('a', 'x'), "default", 1));

    String nameSubject = events(audit, AbuseDimension.USERNAME).getFirst().subjectId();
    String addressSubject = events(audit, AbuseDimension.CLIENT_ADDRESS).getFirst().subjectId();
    assertTrue(nameSubject.startsWith(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX), nameSubject);
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH, nameSubject.length());
    assertTrue(addressSubject.startsWith(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX),
        addressSubject);
    assertTrue(addressSubject.length() <= AddressBucket.MAX_TEXT_LENGTH);
  }

  @Test
  @DisplayName("an address that differs only in case or surrounding whitespace shares its counter")
  void addressTextIsNormalizedLikeTheLoginThrottles() {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService service =
        service(policy(AbuseDimension.CLIENT_ADDRESS), audit);

    service.recordOutcome(login(null, "2001:DB8::1", "default", 0), AttemptOutcome.FAILURE);
    service.recordOutcome(login(null, " 2001:db8::1 ", "default", 1), AttemptOutcome.FAILURE);

    assertEquals(1, service.trackedCounterCount());
    assertEquals(2, service.countOf(login(null, "2001:db8::1", "default", 2),
        AbuseDimension.CLIENT_ADDRESS));
    assertFalse(service.longestTrackedKeyLength() > AddressBucket.MAX_TEXT_LENGTH);
  }
}
