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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("DemoSubjectResolver — resolveSessionMetadata + DemoTokenStore lifetime")
class DemoSessionMetadataTest {

  private static final Instant T0 = Instant.parse("2026-05-10T10:00:00Z");
  private static final Duration IDLE = Duration.ofMinutes(30);
  private static final Duration LIFETIME = Duration.ofHours(12);

  @AfterEach
  void clearPolicy() {
    JCustosServiceResolver.setSessionPolicy(null);
  }

  @Test
  @DisplayName("resolveMetadata returns empty for unknown / null tokens")
  void unknownToken() {
    DemoTokenStore store = new DemoTokenStore(Clock.fixed(T0, ZoneOffset.UTC));

    assertTrue(store.resolveMetadata(null).isEmpty());
    assertTrue(store.resolveMetadata("").isEmpty());
    assertTrue(store.resolveMetadata("not-a-real-token").isEmpty());
  }

  @Test
  @DisplayName("issue stamps createdAt and lastActivityAt to the current clock instant")
  void issueStampsTimestamps() {
    DemoTokenStore store = new DemoTokenStore(Clock.fixed(T0, ZoneOffset.UTC));
    DemoUser user = aUser();

    String token = store.issue(user);

    DemoTokenStore.Metadata m = store.resolveMetadata(token).orElseThrow();
    assertEquals(T0, m.createdAt());
    assertEquals(T0, m.lastActivityAt());
    assertEquals(user, m.user());
  }

  @Test
  @DisplayName("markActivity bumps lastActivityAt and reports the previous value")
  void markActivityBumpsAndReportsPrevious() {
    MutableClock clock = new MutableClock(T0);
    DemoTokenStore store = new DemoTokenStore(clock);
    String token = store.issue(aUser());

    clock.advance(Duration.ofMinutes(7));
    Optional<Instant> previous = store.markActivity(token);

    assertEquals(Optional.of(T0), previous,
        "previous lastActivityAt must be the original creation instant");
    DemoTokenStore.Metadata after = store.resolveMetadata(token).orElseThrow();
    assertEquals(T0.plus(Duration.ofMinutes(7)), after.lastActivityAt());
    assertEquals(T0, after.createdAt(),
        "createdAt is set once and must not be touched by markActivity");
  }

  @Test
  @DisplayName("markActivity is a no-op for unknown tokens")
  void markActivityNoopOnUnknown() {
    DemoTokenStore store = new DemoTokenStore(Clock.fixed(T0, ZoneOffset.UTC));

    Optional<Instant> previous = store.markActivity("not-a-token");

    assertTrue(previous.isEmpty());
  }

  @Test
  @DisplayName("SB39: resolveSessionMetadata only reads; recordActivity records the accepted request")
  void resolverReadsAndRecordActivityBumps() {
    MutableClock clock = new MutableClock(T0);
    registerPolicy(clock);
    DemoTokenStore tokens = new DemoTokenStore(clock);
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());

    DemoUser user = aUser();
    String token = tokens.issue(user);

    // Some time has elapsed before the request - less than the idle timeout
    clock.advance(Duration.ofMinutes(20));

    Optional<SessionMetadata> metadata = resolver.resolveSessionMetadata(
        bearerRequest(token));

    SessionMetadata snapshot = metadata.orElseThrow();
    assertEquals(user.username(), snapshot.subjectId());
    assertEquals(T0, snapshot.createdAt());
    assertEquals(T0, snapshot.lastActivityAt(),
        "snapshot must reflect the lastActivityAt as it stood *before* this request");

    // SB39: resolving the session for the decision records nothing - the request may still
    // be refused with 403
    assertEquals(T0, tokens.resolveMetadata(token).orElseThrow().lastActivityAt(),
        "resolveSessionMetadata must not record activity");

    // The router records the activity once the filter has accepted the request
    assertTrue(resolver.recordActivity(bearerRequest(token)));
    assertEquals(T0.plus(Duration.ofMinutes(20)),
        tokens.resolveMetadata(token).orElseThrow().lastActivityAt());
  }

  @Test
  @DisplayName("SB39: recordActivity leaves an expired session alone and ignores unknown or missing tokens")
  void recordActivityNeverRevivesAnExpiredSession() {
    MutableClock clock = new MutableClock(T0);
    registerPolicy(clock);
    DemoTokenStore tokens = new DemoTokenStore(clock);
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    String token = tokens.issue(aUser());

    clock.advance(IDLE.plusMinutes(1));

    assertFalse(resolver.recordActivity(bearerRequest(token)),
        "an idle-expired session must not be refreshed");
    assertEquals(T0, tokens.resolveMetadata(token).orElseThrow().lastActivityAt());
    assertFalse(resolver.recordActivity(bearerRequest("unknown-token")));
    assertFalse(resolver.recordActivity(new SimpleRestRequest("GET", "/api/me", Map.of(), Map.of())));
  }

  @Test
  @DisplayName("SB33: past the idle timeout the old snapshot is reported, nothing is refreshed and the token is revoked")
  void idleExpiredSessionIsRevokedNotRefreshed() {
    MutableClock clock = new MutableClock(T0);
    TimeoutSessionPolicy<Object> policy = registerPolicy(clock);
    InMemorySessionStore sessionStore = new InMemorySessionStore();
    DemoTokenStore tokens = new DemoTokenStore(clock, sessionStore);
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    String token = tokens.issue(aUser());
    SessionId sessionId = SessionId.of(DemoTokenStore.sessionReference(token));

    clock.advance(IDLE.plusMinutes(1));
    SessionMetadata snapshot = resolver.resolveSessionMetadata(bearerRequest(token)).orElseThrow();

    assertEquals(T0, snapshot.lastActivityAt(),
        "the refused request must see the real idle gap");
    assertInstanceOf(SessionPolicyDecision.IdleTimeout.class, policy.evaluate(snapshot),
        "the filter must reach the same decision on the returned snapshot");
    assertTrue(tokens.resolveMetadata(token).isEmpty(),
        "the refused request must not refresh the session - it ends it");
    assertTrue(tokens.resolve(token).isEmpty());
    assertTrue(sessionStore.findById(sessionId).isEmpty(), "the session record must be deleted");
    assertTrue(resolver.resolveSessionMetadata(bearerRequest(token)).isEmpty(),
        "a retry with the same token must find no session to revive");
  }

  @Test
  @DisplayName("SB33: regular activity keeps a session alive, but not past the absolute lifetime")
  void absoluteLifetimeEndsAnActiveSession() {
    MutableClock clock = new MutableClock(T0);
    TimeoutSessionPolicy<Object> policy = registerPolicy(clock);
    DemoTokenStore tokens = new DemoTokenStore(clock);
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    String token = tokens.issue(aUser());

    Duration step = Duration.ofMinutes(20);
    for (Duration elapsed = step; elapsed.compareTo(LIFETIME) <= 0; elapsed = elapsed.plus(step)) {
      clock.advance(step);
      SessionMetadata snapshot = resolver.resolveSessionMetadata(bearerRequest(token)).orElseThrow();
      assertInstanceOf(SessionPolicyDecision.Active.class, policy.evaluate(snapshot),
          "activity below the idle timeout must keep the session alive at " + elapsed);
      // the accepted request records its activity (SB39), as the router does
      resolver.recordActivity(bearerRequest(token));
    }
    clock.advance(step);
    SessionMetadata snapshot = resolver.resolveSessionMetadata(bearerRequest(token)).orElseThrow();

    assertInstanceOf(SessionPolicyDecision.AbsoluteLifetimeExceeded.class, policy.evaluate(snapshot));
    assertTrue(tokens.resolve(token).isEmpty(), "the session past its lifetime must be revoked");
  }

  @Test
  @DisplayName("SB33: issuing a token sweeps the tokens the expiry policy no longer rates Active")
  void issueSweepsExpiredTokens() {
    MutableClock clock = new MutableClock(T0);
    TimeoutSessionPolicy<Object> policy = policy(clock);
    InMemorySessionStore sessionStore = new InMemorySessionStore();
    DemoTokenStore tokens = new DemoTokenStore(clock, sessionStore, () -> policy);
    DemoUser user = aUser();
    List<String> stale = new ArrayList<>();
    for (int i = 0; i < 50; i++) {
      stale.add(tokens.issue(user));
    }
    String kept = tokens.issue(user);
    assertEquals(51, sessionStore.findAll().size());

    clock.advance(IDLE.minusMinutes(5));
    tokens.markActivity(kept);
    clock.advance(Duration.ofMinutes(6));
    String fresh = tokens.issue(user);

    stale.forEach(token -> assertTrue(tokens.resolveMetadata(token).isEmpty(),
        "an idle-expired token must be swept"));
    assertTrue(tokens.resolve(kept).isPresent(), "a token with recent activity must survive");
    assertTrue(tokens.resolve(fresh).isPresent());
    assertEquals(2, sessionStore.findAll().size(), "only the live sessions keep a record");
    assertEquals(
        List.of(DemoTokenStore.sessionReference(kept), DemoTokenStore.sessionReference(fresh))
            .stream().sorted().toList(),
        tokens.sessionsOf(SubjectId.of(user.username())).stream().sorted().toList(),
        "the per-subject index must forget the swept sessions");
  }

  @Test
  @DisplayName("SB33: a store without an expiry policy sweeps nothing; revokeExpired(null) revokes nothing")
  void noExpiryPolicyNoSweep() {
    MutableClock clock = new MutableClock(T0);
    DemoTokenStore tokens = new DemoTokenStore(clock, new InMemorySessionStore());
    String first = tokens.issue(aUser());
    clock.advance(LIFETIME.plusHours(1));
    tokens.issue(aUser());

    assertTrue(tokens.resolve(first).isPresent());
    assertEquals(0, tokens.revokeExpired(null));
    assertEquals(1, tokens.revokeExpired(policy(clock)),
        "the explicit sweep revokes the expired token only");
    assertTrue(tokens.resolve(first).isEmpty());
  }

  @Test
  @DisplayName("resolveSessionMetadata returns empty when no Bearer token is supplied")
  void noTokenNoMetadata() {
    DemoTokenStore tokens = new DemoTokenStore(Clock.fixed(T0, ZoneOffset.UTC));
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());

    Optional<SessionMetadata> metadata = resolver.resolveSessionMetadata(
        new SimpleRestRequest("GET", "/api/me", Map.of(), Map.of()));

    assertTrue(metadata.isEmpty());
  }

  // ── Helpers ───────────────────────────────────────────────────

  /** The demo's policy class with its default thresholds, on the test clock. */
  static TimeoutSessionPolicy<Object> policy(Clock clock) {
    return new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(IDLE, LIFETIME, true, "/login"), clock, null);
  }

  /** Registers {@link #policy(Clock)} where the resolver and the REST filters look it up. */
  static TimeoutSessionPolicy<Object> registerPolicy(Clock clock) {
    TimeoutSessionPolicy<Object> policy = policy(clock);
    JCustosServiceResolver.setSessionPolicy(policy);
    return policy;
  }

  static DemoUser aUser() {
    DemoUserStore users = new DemoUserStore(PasswordHashingServices.defaults(),
        DemoUserStore.InsecureSeed.DEMO_ACCOUNTS_AND_ADMINISTRATOR);
    return users.authenticate("admin", "admin").orElseThrow();
  }

  private static RestRequest bearerRequest(String token) {
    return new SimpleRestRequest(
        "GET", "/api/me",
        Map.of("Authorization", "Bearer " + token),
        Map.of());
  }

  record SimpleRestRequest(
      String method,
      String path,
      Map<String, String> headers,
      Map<String, String> queryParameters
  ) implements RestRequest {

    @Override
    public Map<String, String> headers() {
      return headers;
    }

    @Override
    public Map<String, String> queryParameters() {
      return queryParameters;
    }

    @Override
    public String method() {
      return method;
    }

    @Override
    public String path() {
      return path;
    }
  }

  /** Test clock whose instant can be advanced manually. */
  static final class MutableClock extends Clock {
    private Instant now;

    MutableClock(Instant start) {
      this.now = start;
    }

    void advance(Duration delta) {
      this.now = now.plus(delta);
    }

    @Override
    public Instant instant() {
      return now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }
  }
}
