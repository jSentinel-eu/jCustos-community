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
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC016 (CWE-613, CWE-367): {@link TokenService#issue(SubjectId, Instant)} judges a revocation
 * against the instant of the authentication, not of the call. A sign-in whose password step
 * predates a {@link TokenService#revokeAll(SubjectId)} - a password reset while the second
 * factor was outstanding - gets no pair. Real {@link InMemoryRefreshTokenStore}, real
 * {@link Sha256TokenHasher}, an adjustable clock; no mocks.
 */
@DisplayName("TokenService.issue(subject, authenticatedAt) - SC016")
class TokenServiceAuthenticatedAtTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");
  private static final Duration ACCESS_TTL = Duration.ofMinutes(15);
  private static final Duration REFRESH_TTL = Duration.ofDays(30);

  /** A clock the test moves by hand. */
  private static final class AdjustableClock extends Clock {
    private final AtomicReference<Instant> now = new AtomicReference<>(T0);

    @Override public ZoneId getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(ZoneId zone) { return this; }
    @Override public Instant instant() { return now.get(); }

    void set(Instant instant) {
      now.set(instant);
    }
  }

  private static final class NoAudit implements JCustosAuditService {
    @Override public void publish(AuditEvent event) { }
    @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
  }

  private final TokenHasher hasher = new Sha256TokenHasher();
  private final InMemoryRefreshTokenStore store = new InMemoryRefreshTokenStore();
  private final AdjustableClock clock = new AdjustableClock();
  private final AtomicLong counter = new AtomicLong();
  private final TokenService service = new TokenService(
      store, hasher, new NoAudit(), TenantId.DEFAULT, clock,
      () -> "tok-" + counter.incrementAndGet(), ACCESS_TTL, REFRESH_TTL);

  private RefreshTokenRecord stored(TokenService.TokenPair pair) {
    return store.findByHash(hasher.hash(pair.refreshToken().toCharArray())).orElseThrow();
  }

  @Test
  @DisplayName("an authentication older than the revocation gets no pair, and nothing is stored")
  void authenticationBeforeRevocation_isRefused() {
    TokenService.TokenPair before = service.issue(ALICE);
    Instant authenticatedAt = T0;
    clock.set(T0.plusSeconds(30));
    service.revokeAll(ALICE);
    clock.set(T0.plusSeconds(60));

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> service.issue(ALICE, authenticatedAt));
    assertTrue(refused.getMessage().startsWith(TokenService.SUPERSEDED_CODE), refused.getMessage());
    assertTrue(service.rotate(before.refreshToken()).isEmpty(),
        "the pair issued before the revocation stays revoked");
    // the refused call drew tok-3 (access) and tok-4 (refresh)
    assertFalse(store.findByHash(hasher.hash("tok-4".toCharArray())).isPresent(),
        "no record of the refused sign-in may have been stored");
  }

  @Test
  @DisplayName("the call without an instant still serves the same late sign-in - why the overload exists")
  void callWithoutInstant_judgesTheCallInstant() {
    clock.set(T0.plusSeconds(30));
    service.revokeAll(ALICE);
    clock.set(T0.plusSeconds(60));

    TokenService.TokenPair pair = service.issue(ALICE);
    assertEquals(T0.plusSeconds(60), stored(pair).createdAt());
  }

  @Test
  @DisplayName("an authentication at the instant of the mark is served, as JS-SEC-129 fixed")
  void authenticationAtTheMark_isServed() {
    Instant mark = T0.plusSeconds(30);
    clock.set(mark);
    service.revokeAll(ALICE);
    clock.set(T0.plusSeconds(60));

    TokenService.TokenPair pair = service.issue(ALICE, mark);
    assertTrue(service.rotate(pair.refreshToken()).isPresent(), "the pair is live");
  }

  @Test
  @DisplayName("both lifetimes count from issuance, the record from the authentication")
  void lifetimesCountFromIssuance() {
    Instant issuedAt = T0.plusSeconds(60);
    clock.set(issuedAt);

    TokenService.TokenPair pair = service.issue(ALICE, T0);

    assertEquals(issuedAt.plus(REFRESH_TTL), pair.refreshExpiresAt());
    assertEquals(issuedAt.plus(ACCESS_TTL), pair.accessExpiresAt());
    RefreshTokenRecord record = stored(pair);
    assertEquals(T0, record.createdAt());
    assertEquals(issuedAt.plus(REFRESH_TTL), record.expiresAt());
  }

  @Test
  @DisplayName("an instant in the future is capped at the current instant")
  void futureInstant_isCapped() {
    Instant now = T0.plusSeconds(60);
    clock.set(now);

    TokenService.TokenPair pair = service.issue(ALICE, now.plusSeconds(5));

    assertEquals(now, stored(pair).createdAt());
  }

  @Test
  @DisplayName("a future instant does not slip past a mark set at the current instant")
  void futureInstant_doesNotPassAMarkInThePast() {
    clock.set(T0.plusSeconds(30));
    service.revokeAll(ALICE);
    clock.set(T0.plusSeconds(29));

    assertThrows(IllegalStateException.class,
        () -> service.issue(ALICE, T0.plusSeconds(3600)),
        "capped at the clock, the record predates the mark and is refused");
    // the refused call drew tok-1 (access) and tok-2 (refresh)
    assertFalse(store.findByHash(hasher.hash("tok-2".toCharArray())).isPresent());
  }
}
