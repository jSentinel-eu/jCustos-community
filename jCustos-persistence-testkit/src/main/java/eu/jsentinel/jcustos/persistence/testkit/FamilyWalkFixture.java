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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A real {@link TokenService} over the store under test, with a real
 * {@link Sha256TokenHasher}, a hand-moved clock and a collecting audit sink;
 * used by the {@code SB09} cases of {@link RefreshTokenStoreContract}.
 */
final class FamilyWalkFixture {

  /** More rotations than the family walk's safety bound of 10 000 hops (SB09). */
  static final int THIEF_ROTATIONS = 10_050;

  final TokenHasher hasher = new Sha256TokenHasher();
  final List<AuditEvent> published = new ArrayList<>();
  final MovableClock clock;
  final RefreshTokenStore store;
  final TokenService service;

  FamilyWalkFixture(RefreshTokenStore store, Instant start) {
    this.store = store;
    this.clock = new MovableClock(start);
    AtomicLong counter = new AtomicLong();
    JCustosAuditService audit = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        published.add(event);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.copyOf(published);
      }
    };
    this.service = new TokenService(store, hasher, audit, TenantId.DEFAULT, clock,
        () -> "tok-" + counter.incrementAndGet(), Duration.ofMinutes(15), Duration.ofDays(30));
  }

  /**
   * Issues a token for {@code subject}, rotates it once (the thief, first) and
   * then the newest token {@link #THIEF_ROTATIONS} more times.
   *
   * @return the stolen token the owner still holds, and the thief's newest
   */
  String[] stealAndRotate(SubjectId subject) {
    String stolen = service.issue(subject).refreshToken();
    String head = stolen;
    for (int i = 0; i <= THIEF_ROTATIONS; i++) {
      clock.advance();
      head = service.rotate(head).orElseThrow().refreshToken();
    }
    clock.advance();
    return new String[] {stolen, head};
  }

  boolean isActive(String plain) {
    return store.findByHash(hasher.hash(plain.toCharArray()))
        .map(r -> r.isActive(clock.instant()))
        .orElse(false);
  }

  long refusals(InternalAuditEventType type) {
    return published.stream()
        .filter(CredentialVerificationFailed.class::isInstance)
        .map(CredentialVerificationFailed.class::cast)
        .filter(e -> e.internalAuditEventType() == type)
        .count();
  }

  /** A clock the tests move by hand; one second per {@link #advance()}. */
  static final class MovableClock extends Clock {
    private volatile Instant now;

    MovableClock(Instant start) {
      this.now = start;
    }

    void advance() {
      now = now.plusSeconds(1);
    }

    void set(Instant instant) {
      now = instant;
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
