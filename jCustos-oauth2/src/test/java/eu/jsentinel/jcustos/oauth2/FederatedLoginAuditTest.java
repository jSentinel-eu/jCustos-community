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
package eu.jsentinel.jcustos.oauth2;

/*-
 * #%L
 * jCustos OAuth2 — RP flows (token endpoint, auth-code, refresh, device)
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PIT V00.87.00: {@link FederatedLoginAudit} (SL183) on its own, with a recording audit service
 * and a clock the test moves: the reason codes, the event of a first refusal, the bundles of a key
 * and of the aggregate, the sweep on a request thread, the flush, the logins and back-channel
 * logouts, and an audit service that cannot be resolved or fails. The adapters' tests in
 * {@code jCustos-oauth2-rest}, {@code jCustos-oauth2-vaadin} and {@code jCustos-identity-oidc}
 * exercise the class through the shared instance; these pin its own rules. No mocking framework.
 */
@DisplayName("FederatedLoginAudit - events, reasons and throttling of the federated sign-in (SL183)")
class FederatedLoginAuditTest {

  private static final Instant T0 = Instant.parse("2026-12-30T10:00:00Z");
  private static final Duration INTERVAL = Duration.ofSeconds(1);
  private static final String ADDRESS = "203.0.113.7";

  private final MutableClock clock = new MutableClock();
  private final List<AuditEvent> events = new ArrayList<>();
  private final JCustosAuditService recording = new JCustosAuditService() {
    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  };

  /** A clock the test sets. */
  private static final class MutableClock extends Clock {
    private Instant now = T0;

    @Override
    public ZoneOffset getZone() {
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

    void advance(Duration by) {
      now = now.plus(by);
    }
  }

  private FederatedLoginAudit audit(int maxTrackedKeys) {
    return new FederatedLoginAudit(INTERVAL, maxTrackedKeys, clock, () -> recording);
  }

  private List<AuditEvent> drain() {
    List<AuditEvent> drained = List.copyOf(events);
    events.clear();
    return drained;
  }

  @Test
  @DisplayName("shared() is one process-wide instance")
  void sharedIsOneInstance() {
    assertNotNull(FederatedLoginAudit.shared());
    assertSame(FederatedLoginAudit.shared(), FederatedLoginAudit.shared());
  }

  @Test
  @DisplayName("reasonFor maps each refusal of the flow to its fixed code")
  void reasonForEachError() {
    assertEquals(FederatedLoginAudit.REASON_ISSUER_MISMATCH, FederatedLoginAudit.reasonFor(
        new OAuth2Error.StateInvalid(HttpAuthorizationCodeFlow.ISSUER_MISMATCH + ": other issuer")));
    assertEquals(FederatedLoginAudit.REASON_ISSUER_MISMATCH, FederatedLoginAudit.reasonFor(
        new OAuth2Error.StateInvalid(HttpAuthorizationCodeFlow.ISSUER_MISSING)));
    assertEquals(FederatedLoginAudit.REASON_STATE_INVALID, FederatedLoginAudit.reasonFor(
        new OAuth2Error.StateInvalid("unknown state")));
    assertEquals(FederatedLoginAudit.REASON_AUTHORIZATION_DENIED, FederatedLoginAudit.reasonFor(
        new OAuth2Error.AuthorizationDenied("access_denied")));
    assertEquals(FederatedLoginAudit.REASON_TOKEN_ENDPOINT, FederatedLoginAudit.reasonFor(
        new OAuth2Error.ProtocolError("invalid_grant")));
    assertThrows(NullPointerException.class, () -> FederatedLoginAudit.reasonFor(null));
  }

  @Test
  @DisplayName("idTokenReason drops the oidc/ prefix, keeps any other code and bounds the result")
  void idTokenReasonCodes() {
    assertEquals("oauth2/id-token-jwt-invalid", FederatedLoginAudit.idTokenReason("oidc/jwt-invalid"));
    assertEquals("oauth2/id-token-other/code", FederatedLoginAudit.idTokenReason("other/code"));
    assertEquals(FederatedLoginAudit.REASON_ID_TOKEN_PREFIX, FederatedLoginAudit.idTokenReason(null));
    assertEquals(FederatedLoginAudit.REASON_ID_TOKEN_PREFIX, FederatedLoginAudit.idTokenReason(""));
    String bounded = FederatedLoginAudit.idTokenReason("oidc/" + "x".repeat(500));
    assertEquals(128, bounded.length());
    assertTrue(bounded.startsWith(FederatedLoginAudit.REASON_ID_TOKEN_PREFIX + "x"), bounded);
  }

  @Test
  @DisplayName("the first refused callback of a key is a LoginFailed without account, dated by the clock")
  void firstRefusedCallback() {
    FederatedLoginAudit audit = audit(10);
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, ADDRESS);

    List<AuditEvent> published = drain();
    assertEquals(1, published.size(), published.toString());
    LoginFailed failed = (LoginFailed) published.get(0);
    assertEquals(T0, failed.timestamp());
    assertEquals("", failed.username());
    assertEquals(ADDRESS, failed.clientAddress());
    assertEquals(FederatedLoginAudit.REASON_STATE_INVALID, failed.reason());
  }

  @Test
  @DisplayName("a refused callback without an address carries none; a missing reason is refused")
  void refusedCallbackWithoutAddress() {
    FederatedLoginAudit audit = audit(10);
    audit.callbackRefused(FederatedLoginAudit.REASON_BINDING_MISMATCH, null);

    List<AuditEvent> published = drain();
    assertEquals(1, published.size(), published.toString());
    LoginFailed failed = (LoginFailed) published.get(0);
    assertNull(failed.clientAddress());
    assertEquals(FederatedLoginAudit.REASON_BINDING_MISMATCH, failed.reason());
    assertThrows(NullPointerException.class, () -> audit.callbackRefused(null, ADDRESS));
  }

  @Test
  @DisplayName("refusals within the interval are held back and published as one RateLimitExceeded")
  void repeatedRefusalsAreBundled() {
    FederatedLoginAudit audit = audit(10);
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, ADDRESS);
    drain();
    clock.advance(Duration.ofMillis(200));
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, ADDRESS);
    assertEquals(List.of(), drain(), "a second refusal within the interval is only counted");

    clock.advance(Duration.ofSeconds(2));
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, ADDRESS);
    List<AuditEvent> published = drain();
    assertEquals(1, published.size(), published.toString());
    RateLimitExceeded bundle = (RateLimitExceeded) published.get(0);
    assertEquals(clock.instant(), bundle.timestamp());
    assertEquals("oauth2:state-invalid", bundle.scope());
    assertEquals(ADDRESS, bundle.subjectId());
    assertEquals(1, bundle.limit());
    assertEquals(INTERVAL, bundle.window());
    assertEquals(2, bundle.eventsInWindow());
  }

  @Test
  @DisplayName("the scope of a reason without the oauth2/ prefix is the reason itself after oauth2:")
  void scopeOfAForeignReason() {
    FederatedLoginAudit audit = audit(10);
    audit.callbackRefused("custom-reason", ADDRESS);
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused("custom-reason", ADDRESS);
    drain();

    audit.flushRefusalAudit();
    List<AuditEvent> published = drain();
    assertEquals(1, published.size(), published.toString());
    // a held-back single refusal is published as a first refusal again
    LoginFailed held = (LoginFailed) published.get(0);
    assertEquals("custom-reason", held.reason());

    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused("custom-reason", ADDRESS);
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused("custom-reason", ADDRESS);
    audit.flushRefusalAudit();
    RateLimitExceeded bundle = (RateLimitExceeded) drain().get(0);
    assertEquals("oauth2:custom-reason", bundle.scope());
    assertEquals(2, bundle.eventsInWindow());
  }

  @Test
  @DisplayName("flushRefusalAudit publishes what is held back, and nothing when nothing is")
  void flushPublishesHeldBackCounts() {
    FederatedLoginAudit audit = audit(10);
    audit.flushRefusalAudit();
    assertEquals(List.of(), drain());

    audit.callbackRefused(FederatedLoginAudit.REASON_ISSUER_MISMATCH, ADDRESS);
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused(FederatedLoginAudit.REASON_ISSUER_MISMATCH, ADDRESS);
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused(FederatedLoginAudit.REASON_ISSUER_MISMATCH, ADDRESS);
    drain();

    audit.flushRefusalAudit();
    List<AuditEvent> published = drain();
    assertEquals(1, published.size(), published.toString());
    RateLimitExceeded bundle = (RateLimitExceeded) published.get(0);
    assertEquals("oauth2:issuer-mismatch", bundle.scope());
    assertEquals(2, bundle.eventsInWindow());
    assertEquals(clock.instant(), bundle.timestamp());
  }

  @Test
  @DisplayName("a refusal after the sweep interval also publishes what other keys hold back")
  void sweepOnTheRequestThread() {
    FederatedLoginAudit audit = audit(10);
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, "198.51.100.1");
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, "198.51.100.1");
    drain();

    // within the sweep interval: another key's first refusal publishes only itself
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused(FederatedLoginAudit.REASON_TOKEN_ENDPOINT, "198.51.100.2");
    List<AuditEvent> early = drain();
    assertEquals(1, early.size(), early.toString());
    assertEquals("198.51.100.2", ((LoginFailed) early.get(0)).clientAddress());

    // after it: the first refusal of a third key sweeps the held-back count of the first key
    clock.advance(Duration.ofSeconds(2));
    audit.callbackRefused(FederatedLoginAudit.REASON_AUTHORIZATION_DENIED, "198.51.100.3");
    List<AuditEvent> swept = drain();
    assertEquals(2, swept.size(), swept.toString());
    assertEquals("198.51.100.3", ((LoginFailed) swept.get(0)).clientAddress());
    LoginFailed held = (LoginFailed) swept.get(1);
    assertEquals("198.51.100.1", held.clientAddress());
    assertEquals(FederatedLoginAudit.REASON_STATE_INVALID, held.reason());

    // the sweep that just ran moves the next one an interval on
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused(FederatedLoginAudit.REASON_AUTHORIZATION_DENIED, "198.51.100.3");
    clock.advance(Duration.ofMillis(100));
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, "198.51.100.9");
    List<AuditEvent> next = drain();
    assertEquals(1, next.size(), next.toString());
    assertEquals("198.51.100.9", ((LoginFailed) next.get(0)).clientAddress());
  }

  @Test
  @DisplayName("refusals beyond the tracked keys go into one aggregate RateLimitExceeded")
  void aggregateBeyondTheBound() {
    FederatedLoginAudit audit = audit(1);
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, "198.51.100.1");
    drain();
    audit.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, "198.51.100.2");

    List<AuditEvent> published = drain();
    assertEquals(1, published.size(), published.toString());
    RateLimitExceeded aggregate = (RateLimitExceeded) published.get(0);
    assertEquals(FederatedLoginAudit.SCOPE_AGGREGATE, aggregate.scope());
    assertEquals("", aggregate.subjectId());
    assertEquals(1, aggregate.limit());
    assertEquals(INTERVAL, aggregate.window());
    assertEquals(1, aggregate.eventsInWindow());
  }

  @Test
  @DisplayName("a refused logout token is an AccessDenied on the logout route; repeats are bundled")
  void refusedLogoutTokens() {
    FederatedLoginAudit audit = audit(10);
    audit.backChannelLogoutRejected("oidc/logout-token-invalid");

    List<AuditEvent> first = drain();
    assertEquals(1, first.size(), first.toString());
    AccessDenied denied = (AccessDenied) first.get(0);
    assertEquals(T0, denied.timestamp());
    assertNull(denied.subjectId());
    assertEquals(FederatedLoginAudit.BACK_CHANNEL_LOGOUT_ROUTE, denied.route());
    assertEquals("oidc/logout-token-invalid", denied.reason());

    clock.advance(Duration.ofMillis(100));
    audit.backChannelLogoutRejected("oidc/logout-token-invalid");
    clock.advance(Duration.ofMillis(100));
    audit.backChannelLogoutRejected("oidc/logout-token-invalid");
    audit.flushRefusalAudit();
    List<AuditEvent> bundled = drain();
    assertEquals(1, bundled.size(), bundled.toString());
    RateLimitExceeded bundle = (RateLimitExceeded) bundled.get(0);
    assertEquals(FederatedLoginAudit.SCOPE_BACK_CHANNEL_LOGOUT_REJECTED, bundle.scope());
    assertEquals("", bundle.subjectId());
    assertEquals(2, bundle.eventsInWindow());
    assertThrows(NullPointerException.class, () -> audit.backChannelLogoutRejected(null));
  }

  @Test
  @DisplayName("a completed login is a LoginSucceeded with the session reference, never throttled")
  void completedLogins() {
    FederatedLoginAudit audit = audit(10);
    audit.loginSucceeded("acct-alice", ADDRESS, "raw-session-42");
    audit.loginSucceeded("acct-alice", ADDRESS, "raw-session-42");

    List<AuditEvent> published = drain();
    assertEquals(2, published.size(), published.toString());
    LoginSucceeded login = (LoginSucceeded) published.get(0);
    assertEquals(T0, login.timestamp());
    assertEquals("acct-alice", login.username());
    assertEquals(ADDRESS, login.clientAddress());
    assertEquals(SessionRef.ofNullable("raw-session-42"), login.sessionId());
    assertThrows(NullPointerException.class, () -> audit.loginSucceeded(null, ADDRESS, null));
  }

  @Test
  @DisplayName("an accepted logout token ends each session with a SessionInvalidated")
  void acceptedLogoutToken() {
    FederatedLoginAudit audit = audit(10);
    audit.backChannelLogoutAccepted("alice", List.of("s-1", "s-2"));

    List<AuditEvent> published = drain();
    assertEquals(2, published.size(), published.toString());
    for (int i = 0; i < 2; i++) {
      SessionInvalidated ended = (SessionInvalidated) published.get(i);
      assertEquals(T0, ended.timestamp());
      assertEquals("alice", ended.subjectId());
      assertEquals(SessionRef.ofNullable("s-" + (i + 1)), ended.sessionId());
      assertEquals(FederatedLoginAudit.REASON_BACK_CHANNEL_LOGOUT, ended.reason());
    }
    audit.backChannelLogoutAccepted("alice", List.of());
    assertEquals(List.of(), drain());
    assertThrows(NullPointerException.class, () -> audit.backChannelLogoutAccepted(null, List.of()));
  }

  @Test
  @DisplayName("an audit service that cannot be resolved or fails never reaches the caller")
  void unavailableOrFailingAuditService() {
    FederatedLoginAudit unresolved = new FederatedLoginAudit(INTERVAL, 10, clock, () -> {
      throw new IllegalStateException("no audit service");
    });
    assertDoesNotThrow(() -> unresolved.callbackRefused(FederatedLoginAudit.REASON_STATE_INVALID, ADDRESS));
    assertDoesNotThrow(() -> unresolved.loginSucceeded("acct-alice", ADDRESS, null));

    FederatedLoginAudit failing = new FederatedLoginAudit(INTERVAL, 10, clock,
        () -> new JCustosAuditService() {
          @Override
          public void publish(AuditEvent event) {
            throw new IllegalStateException("sink down");
          }

          @Override
          public List<AuditEvent> query(AuditQuery query) {
            return List.of();
          }
        });
    assertDoesNotThrow(() -> failing.backChannelLogoutRejected("oidc/jwt-invalid"));
    assertDoesNotThrow(() -> failing.backChannelLogoutAccepted("alice", List.of("s-1")));

    // the resolver is asked at publication time: a later service receives the next event
    List<JCustosAuditService> current = new ArrayList<>();
    FederatedLoginAudit late = new FederatedLoginAudit(INTERVAL, 10, clock, () -> current.get(0));
    late.loginSucceeded("acct-bob", null, null);
    current.add(recording);
    late.loginSucceeded("acct-bob", null, null);
    List<AuditEvent> published = drain();
    assertEquals(1, published.size(), published.toString());
    assertEquals("acct-bob", ((LoginSucceeded) published.get(0)).username());
  }

  @Test
  @DisplayName("the constructor refuses a missing clock or audit service")
  void constructorRefusesMissingCollaborators() {
    assertThrows(NullPointerException.class,
        () -> new FederatedLoginAudit(INTERVAL, 10, null, () -> recording));
    assertThrows(NullPointerException.class,
        () -> new FederatedLoginAudit(INTERVAL, 10, clock, null));
  }
}
