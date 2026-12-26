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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BruteForceLimitReached;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL015 (CWE-770, CWE-779, CWE-532): the {@link LoginFailed} and {@link BruteForceLimitReached}
 * events of the shipped policies carry the user name bounded by
 * {@link SubjectKeyCanonicalizer#boundedForAudit(String)} - a name within
 * {@link SubjectKeyCanonicalizer#MAX_RAW_LENGTH} unchanged, a longer one as its start and the
 * digest key the throttle counts it on.
 */
@DisplayName("SL015 - login audit events carry a bounded user name")
class LoginFailureAuditUsernameBoundTest {

  private static final Instant T0 = Instant.parse("2026-12-26T09:00:00Z");
  private static final LoginAttemptConfiguration CONFIG = LoginAttemptConfiguration.defaults();
  private static final String ADDRESS = "192.0.2.15";
  private static final int HUGE = 1_000_000;
  /** Longest name the audit keeps: start, separator and digest key. */
  private static final int LONGEST_AUDITED = SubjectKeyCanonicalizer.AUDIT_PREFIX_LENGTH
      + SubjectKeyCanonicalizer.AUDIT_OVERLONG_SEPARATOR.length()
      + SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH;

  private RingBufferAuditSink sink;
  private CompositeAuditService audit;

  @BeforeEach
  void setUp() {
    sink = new RingBufferAuditSink(1_000);
    audit = new CompositeAuditService(sink);
    JCustosServiceResolver.resetAll();
    // the no-op policy publishes through the registered service
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("acceptance 1-3: a name of 1 000 000 characters is bounded in every policy's events")
  void hugeNameIsBoundedInEveryPolicy() {
    String name = "n".repeat(HUGE);
    Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
    List<LoginAttemptPolicy> policies = List.of(
        new InMemoryLoginAttemptPolicy(CONFIG, clock, audit),
        new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore(), CONFIG,
            TenantId.DEFAULT, clock, SubjectKeyCanonicalizer.defaults(), audit),
        NoopLoginAttemptPolicy.INSTANCE);
    String throttleKey = SubjectKeyCanonicalizer.defaults().canonicalize(name);

    for (LoginAttemptPolicy policy : policies) {
      sink.clear();
      for (int i = 0; i < CONFIG.failureThreshold(); i++) {
        LoginAttemptContext attempt = new LoginAttemptContext(name, ADDRESS, null, T0);
        policy.beforeAttempt(attempt);
        policy.recordFailure(attempt);
      }

      List<String> names = auditedNames();
      String label = policy.getClass().getSimpleName();
      assertTrue(names.size() >= CONFIG.failureThreshold(), label + ": " + names.size());
      long total = 0;
      for (String audited : names) {
        assertTrue(audited.length() <= LONGEST_AUDITED, label + ": " + audited.length());
        assertTrue(audited.endsWith(SubjectKeyCanonicalizer.AUDIT_OVERLONG_SEPARATOR
            + throttleKey), label + ": the digest is not the throttle key");
        assertTrue(audited.startsWith("n".repeat(SubjectKeyCanonicalizer.AUDIT_PREFIX_LENGTH)));
        total += audited.length();
      }
      assertTrue(total < CONFIG.failureThreshold() * (SubjectKeyCanonicalizer.MAX_RAW_LENGTH
          + 100L), label + ": " + total + " user-name characters in the audit");
    }
  }

  @Test
  @DisplayName("the lockout of the over-long name is audited with the bounded name as well")
  void limitReachedCarriesTheBoundedName() {
    String name = "m".repeat(10_000);
    InMemoryLoginAttemptPolicy policy =
        new InMemoryLoginAttemptPolicy(CONFIG, Clock.fixed(T0, ZoneOffset.UTC), audit);
    for (int i = 0; i < CONFIG.failureThreshold(); i++) {
      LoginAttemptContext attempt = new LoginAttemptContext(name, ADDRESS, null, T0);
      policy.beforeAttempt(attempt);
      policy.recordFailure(attempt);
    }

    List<BruteForceLimitReached> limits = events().stream()
        .filter(BruteForceLimitReached.class::isInstance)
        .map(BruteForceLimitReached.class::cast)
        .toList();
    assertEquals(1, limits.size());
    assertEquals(SubjectKeyCanonicalizer.boundedForAudit(name), limits.getFirst().username());
  }

  @Test
  @DisplayName("acceptance 4: short names and names at the bound are kept; the cut keeps surrogate pairs")
  void boundaries() {
    assertEquals("", SubjectKeyCanonicalizer.boundedForAudit(null));
    String twenty = "alice.example.person";
    assertEquals(twenty, SubjectKeyCanonicalizer.boundedForAudit(twenty));
    String atBound = "x".repeat(SubjectKeyCanonicalizer.MAX_RAW_LENGTH);
    assertEquals(atBound, SubjectKeyCanonicalizer.boundedForAudit(atBound));

    // a surrogate pair at code units 127/128: the cut must not keep its high half alone
    String pairAtCut = "y".repeat(SubjectKeyCanonicalizer.AUDIT_PREFIX_LENGTH - 1)
        + "😀" + "z".repeat(500);
    String bounded = SubjectKeyCanonicalizer.boundedForAudit(pairAtCut);
    String kept = bounded.substring(0,
        bounded.indexOf(SubjectKeyCanonicalizer.AUDIT_OVERLONG_SEPARATOR));
    assertEquals(SubjectKeyCanonicalizer.AUDIT_PREFIX_LENGTH - 1, kept.length());
    assertFalse(Character.isHighSurrogate(kept.charAt(kept.length() - 1)));
    assertTrue(bounded.endsWith(SubjectKeyCanonicalizer.defaults().canonicalize(pairAtCut)));
  }

  private List<AuditEvent> events() {
    return sink.query(AuditQuery.all());
  }

  private List<String> auditedNames() {
    return events().stream()
        .map(event -> switch (event) {
          case LoginFailed failed -> failed.username();
          case BruteForceLimitReached limit -> limit.username();
          default -> null;
        })
        .filter(name -> name != null && !name.isEmpty())
        .toList();
  }
}
