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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.audit.AuditSinkFailureProbe;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC080 (CWE-613): {@link SweepingSessionStore} keeps a {@code REVOKED} record until both the
 * retention counted from the revocation and the absolute lifetime of the session are over. Until
 * 00.86.00 a retention shorter than the lifetime removed the mark while the token was still
 * valid, and a node that never saw the session served it again. Real {@link InMemorySessionStore},
 * real {@link TimeoutSessionPolicy} (absolute lifetime 8 h), retention 1 h, a settable clock.
 */
@DisplayName("SC080 - a REVOKED mark is kept until the absolute lifetime of its session is over")
class SweepingSessionStoreRevokedRetentionTest {

  private static final Instant T0 = Instant.parse("2026-12-28T08:00:00Z");
  private static final Duration LIFETIME = Duration.ofHours(8);
  private static final Duration RETENTION = Duration.ofHours(1);
  private static final SubjectId ALICE = SubjectId.of("alice-sc080");
  private static final SessionId SID = new SessionId("sid-sc080");

  @Test
  @DisplayName("revoked at T0 + 2 h: still REVOKED at T0 + 3 h + 1 s, gone after T0 + 8 h")
  void earlyRevocation_isKeptUntilTheLifetimeEnds() {
    Fixture f = new Fixture();
    f.raw.save(active().revokedAt(T0.plus(Duration.ofHours(2))));

    f.clock.now = T0.plus(Duration.ofHours(3)).plusSeconds(1);
    assertEquals(SessionStatus.REVOKED, f.store.findById(SID).orElseThrow().status(),
        "until 00.86.00 the mark was gone here, five hours before the session ended");
    assertEquals(1, f.store.findBySubject(TenantId.DEFAULT, ALICE).size());
    assertEquals(1, f.store.findByTenant(TenantId.DEFAULT).size());
    assertEquals(0, f.store.sweepAll());
    f.clock.now = T0.plus(LIFETIME).minusSeconds(1);
    assertEquals(1, f.store.findAll().size());

    f.clock.now = T0.plus(LIFETIME).plusSeconds(1);
    assertTrue(f.store.findById(SID).isEmpty(), "both the retention and the lifetime are over");
    assertTrue(f.raw.findById(SID).isEmpty());
  }

  @Test
  @DisplayName("revoked at T0 + 7 h 30 min: the retention still counts from the revocation")
  void lateRevocation_keepsItsRetention() {
    Fixture f = new Fixture();
    Instant revokedAt = T0.plus(Duration.ofMinutes(450));
    f.raw.save(active().revokedAt(revokedAt));

    f.clock.now = T0.plus(LIFETIME).plusSeconds(1);
    assertEquals(SessionStatus.REVOKED, f.store.findById(SID).orElseThrow().status());
    f.clock.now = revokedAt.plus(RETENTION).plusSeconds(1);
    assertEquals(1, f.store.sweepAll(), "sweepAll removes it once both have passed");
    assertTrue(f.raw.findById(SID).isEmpty());
  }

  @Test
  @DisplayName("an EXPIRED record keeps the retention alone - it revokes nothing")
  void expiredRecord_keepsTheRetentionAlone() {
    Fixture f = new Fixture();
    f.raw.save(active().withLastActivityAt(T0.plus(Duration.ofHours(1)))
        .withStatus(SessionStatus.EXPIRED));

    f.clock.now = T0.plus(Duration.ofHours(2)).plusSeconds(1);
    assertTrue(f.store.findById(SID).isEmpty());
  }

  @Test
  @DisplayName("a policy that judges no lifetime keeps the retention alone, so the store stays bounded")
  void policyWithoutLifetime_keepsTheRetentionAlone() {
    // SB28: only beforeNavigation is implemented, evaluate is the default that judges nothing
    SessionPolicy<String> inheritsEvaluate = context -> SessionDecision.Continue.INSTANCE;
    for (SessionPolicy<String> policy : List.of(inheritsEvaluate,
        NoopSessionPolicy.<String>instance())) {
      Fixture f = new Fixture(policy);
      f.raw.save(active().revokedAt(T0.plus(Duration.ofHours(2))));

      f.clock.now = T0.plus(Duration.ofHours(3)).plusSeconds(1);
      assertTrue(f.store.findById(SID).isEmpty(), policy.getClass().getName());
    }
  }

  private static SessionRecord active() {
    return new SessionRecord(SID, ALICE, TenantId.DEFAULT, T0, T0, JCustosVersion.INITIAL,
        SessionStatus.ACTIVE);
  }

  private static final class Fixture {
    final MutableClock clock = new MutableClock(T0);
    final InMemorySessionStore raw = new InMemorySessionStore();
    final SweepingSessionStore store;

    /** Over a {@link TimeoutSessionPolicy} with an absolute lifetime of 8 h on the fixture clock. */
    Fixture() {
      this(null);
    }

    Fixture(SessionPolicy<String> given) {
      SessionPolicy<String> policy = given != null
          ? given
          : new TimeoutSessionPolicy<>(new TimeoutSessionPolicy.Config(Duration.ofMinutes(30),
              LIFETIME, false, "/login"), clock, NoopJCustosAuditService.INSTANCE);
      store = AuditSinkFailureProbe.captureStdErr(() -> new SweepingSessionStore(
          raw, policy, RETENTION, clock, NoopJCustosAuditService.INSTANCE)).result();
    }
  }

  private static final class MutableClock extends Clock {
    Instant now;

    MutableClock(Instant now) {
      this.now = now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
