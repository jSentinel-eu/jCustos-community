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
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB09 (CWE-613, CWE-294, CWE-754): the family walk of {@link TokenService}
 * must not end silently. A chain rotated more often than the safety bound, a
 * cyclic chain and a link to a missing successor each end in a subject-wide
 * revocation with the "invalid before" mark and an audit event; a complete
 * walk revokes the family alone. Real {@link InMemoryRefreshTokenStore},
 * real {@link Sha256TokenHasher}, no mocks.
 */
@DisplayName("SB09 — TokenService family walk fails closed")
class TokenServiceFamilyWalkTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
  /** More rotations than the safety bound of the walk. */
  private static final int THIEF_ROTATIONS = TokenService.MAX_FAMILY_HOPS + 50;

  private final TokenHasher hasher = new Sha256TokenHasher();
  private final InMemoryRefreshTokenStore store = new InMemoryRefreshTokenStore();
  private final CollectingAuditService audit = new CollectingAuditService();
  private final MutableClock clock = new MutableClock(T0);
  private final TokenService service = new TokenService(
      store, hasher, audit, TenantId.DEFAULT, clock, sequentialSource("tok-"),
      Duration.ofMinutes(15), Duration.ofDays(30));

  @Test
  @DisplayName("a replay of a token followed by more rotations than the bound leaves no token of the thief alive")
  void replayAfterLongChainRevokesHead() {
    Chain chain = stealAndRotate();

    assertTrue(service.rotate(chain.stolen()).isEmpty(), "the owner's replay is refused");

    assertEquals(1, refusals(InternalAuditEventType.REFRESH_TOKEN_REPLAY),
        "exactly one replay event; got " + refusalTypes());
    assertEquals(1, refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE),
        "the incomplete walk is audited; got " + refusalTypes());
    assertTrue(service.rotate(chain.head()).isEmpty(),
        "the thief's newest token must not rotate after the replay");
    assertNoActiveRecord(chain.all());
  }

  @Test
  @DisplayName("a logout with a token followed by more rotations than the bound ends the whole chain")
  void logoutAfterLongChainRevokesHead() {
    Chain chain = stealAndRotate();

    service.revoke(chain.stolen());

    assertTrue(service.rotate(chain.head()).isEmpty(),
        "the thief's newest token must not rotate after the logout");
    assertNoActiveRecord(chain.all());
    assertEquals(1, refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE),
        "the incomplete walk is audited; got " + refusalTypes());
  }

  @Test
  @DisplayName("a cyclic chain A -> B -> A terminates, is reported and revokes every token of the subject")
  void cyclicChainFailsClosed() {
    TokenService.TokenPair other = service.issue(ALICE);
    TokenService.TokenPair bobs = service.issue(BOB);
    String a = hasher.hash("plain-a".toCharArray());
    String b = hasher.hash("plain-b".toCharArray());
    store.save(record(a, ALICE));
    store.save(record(b, ALICE));
    assertTrue(store.markReplaced(a, b, T0));
    assertTrue(store.markReplaced(b, a, T0));
    clock.set(T0.plusSeconds(60));

    assertTrue(service.rotate("plain-a").isEmpty());

    assertEquals(1, refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE),
        "the cycle is reported; got " + refusalTypes());
    assertEquals(1, refusals(InternalAuditEventType.REFRESH_TOKEN_REPLAY));
    assertTrue(service.rotate(other.refreshToken()).isEmpty(),
        "an unrelated token of the subject is revoked as well");
    assertTrue(service.rotate(bobs.refreshToken()).isPresent(),
        "another subject is untouched");

    // The fallback leaves the "invalid before" mark: an issue that read its
    // clock before the revocation cannot store a token afterwards.
    TokenService late = new TokenService(store, hasher, audit, TenantId.DEFAULT,
        Clock.fixed(T0.plusSeconds(30), ZoneOffset.UTC), sequentialSource("late-"),
        Duration.ofMinutes(15), Duration.ofDays(30));
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> late.issue(ALICE));
    assertTrue(refused.getMessage().startsWith(TokenService.SUPERSEDED_CODE));
  }

  @Test
  @DisplayName("a link to a successor the store does not hold ends in a subject-wide revocation")
  void missingSuccessorFailsClosed() {
    TokenService.TokenPair other = service.issue(ALICE);
    String a = hasher.hash("plain-a".toCharArray());
    store.save(record(a, ALICE));
    assertTrue(store.markReplaced(a, hasher.hash("never-stored".toCharArray()), T0));
    clock.set(T0.plusSeconds(60));

    assertTrue(service.rotate("plain-a").isEmpty());

    assertEquals(1, refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE),
        "the broken chain is reported; got " + refusalTypes());
    assertTrue(service.rotate(other.refreshToken()).isEmpty(),
        "every token of the subject is revoked");
  }

  @Test
  @DisplayName("a complete walk revokes the family alone and reports nothing extra")
  void completeWalkRevokesFamilyOnly() {
    TokenService.TokenPair otherDevice = service.issue(ALICE);
    TokenService.TokenPair first = service.issue(ALICE);
    String stolen = first.refreshToken();
    String head = stolen;
    for (int i = 0; i < 5; i++) {
      clock.advance();
      head = service.rotate(head).orElseThrow().refreshToken();
    }
    clock.advance();

    assertTrue(service.rotate(stolen).isEmpty());

    assertEquals(0, refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE));
    assertEquals(1, refusals(InternalAuditEventType.REFRESH_TOKEN_REPLAY));
    assertTrue(service.rotate(head).isEmpty(), "the family head is revoked");
    assertTrue(service.rotate(otherDevice.refreshToken()).isPresent(),
        "a token of another family of the subject stays usable");
  }

  // ---------------------------------------------------------------------------

  /**
   * The owner's token is stolen; the thief rotates it first and then the newest
   * token {@link #THIEF_ROTATIONS} more times.
   */
  private Chain stealAndRotate() {
    TokenService.TokenPair issued = service.issue(ALICE);
    clock.advance();
    // The thief rotates the stolen token first; the owner still holds it.
    String stolen = issued.refreshToken();
    List<String> all = new ArrayList<>();
    all.add(stolen);
    String head = service.rotate(stolen).orElseThrow().refreshToken();
    all.add(head);
    for (int i = 0; i < THIEF_ROTATIONS; i++) {
      clock.advance();
      head = service.rotate(head).orElseThrow().refreshToken();
      all.add(head);
    }
    clock.advance();
    return new Chain(stolen, head, all);
  }

  private record Chain(String stolen, String head, List<String> all) {
  }

  private void assertNoActiveRecord(List<String> plains) {
    Instant now = clock.instant();
    for (String plain : plains) {
      Optional<RefreshTokenRecord> found = store.findByHash(hasher.hash(plain.toCharArray()));
      assertFalse(found.isPresent() && found.get().isActive(now),
          "no refresh token of the subject may stay active");
    }
  }

  private static RefreshTokenRecord record(String hash, SubjectId subject) {
    return new RefreshTokenRecord(hash, TenantId.DEFAULT, subject, T0,
        T0.plus(Duration.ofDays(30)), Optional.empty(), Optional.empty());
  }

  private long refusals(InternalAuditEventType type) {
    return audit.published.stream()
        .filter(CredentialVerificationFailed.class::isInstance)
        .map(CredentialVerificationFailed.class::cast)
        .filter(e -> e.internalAuditEventType() == type)
        .count();
  }

  private List<InternalAuditEventType> refusalTypes() {
    return audit.published.stream()
        .filter(CredentialVerificationFailed.class::isInstance)
        .map(e -> ((CredentialVerificationFailed) e).internalAuditEventType())
        .toList();
  }

  private static Supplier<String> sequentialSource(String prefix) {
    AtomicLong counter = new AtomicLong();
    return () -> prefix + counter.incrementAndGet();
  }

  /** A clock the test moves by hand; one second per {@link #advance()}. */
  private static final class MutableClock extends Clock {
    private volatile Instant now;

    MutableClock(Instant start) {
      this.now = start;
    }

    void advance() {
      now = now.plusSeconds(1);
    }

    void set(Instant instant) {
      now = instant;
    }

    @Override public ZoneId getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(ZoneId zone) { return this; }
    @Override public Instant instant() { return now; }
  }

  private static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> published = new ArrayList<>();
    @Override public void publish(AuditEvent event) { published.add(event); }
    @Override public List<AuditEvent> query(AuditQuery query) { return List.copyOf(published); }
  }
}
