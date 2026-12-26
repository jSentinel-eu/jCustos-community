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
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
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


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JwksClient;
import eu.jsentinel.jcustos.jwt.api.JwksRefreshResult;
import eu.jsentinel.jcustos.jwt.api.JwsAlgorithm;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.oauth2.FederatedLoginAudit;
import eu.jsentinel.jcustos.oidc.api.BackChannelLogoutOutcome;
import eu.jsentinel.jcustos.replay.impl.InMemoryJtiStore;

import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL183: the Back-Channel Logout receiver audits every token it accepts or refuses. Real
 * RSA-signed logout tokens, the real {@link NimbusJwtValidator}, {@link InMemoryJtiStore} and
 * {@link InMemorySessionRegistry}, a {@link FederatedLoginAudit} of its own publishing into a
 * recording audit service; no mocking framework.
 */
@DisplayName("SL183 — back-channel logout leaves an audit trail")
class BackChannelLogoutAuditTest {

  private static final String ISSUER = "https://op.example.com";
  private static final String CLIENT = "rp-client-1";
  private static final String KID = "k-logout-audit";
  private static final Instant NOW = Instant.parse("2026-06-27T12:00:00Z");
  private static final String RP_SESSION_1 = "rp-session-raw-1";
  private static final String RP_SESSION_2 = "rp-session-raw-2";

  private final RSAKey rsa = newKey();
  private final AtomicInteger jti = new AtomicInteger();
  private final List<AuditEvent> events = new ArrayList<>();
  private final FederatedLoginAudit audit = new FederatedLoginAudit(Duration.ofSeconds(1), 100,
      Clock.fixed(NOW, ZoneOffset.UTC), () -> new JCustosAuditService() {
        @Override public void publish(AuditEvent event) {
          events.add(event);
        }

        @Override public List<AuditEvent> query(AuditQuery query) {
          return List.copyOf(events);
        }
      });

  private static RSAKey newKey() {
    try {
      return new RSAKeyGenerator(2048).keyID(KID).generate();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private DefaultLogoutTokenValidator validator() {
    JwksClient keys = new JwksClient() {
      @Override
      public Optional<PublicKey> findKey(String kid, JwsAlgorithm alg) {
        try {
          return KID.equals(kid) ? Optional.of(rsa.toRSAPublicKey()) : Optional.empty();
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      }

      @Override
      public JwksRefreshResult refreshOnce() {
        return new JwksRefreshResult(1, NOW, Duration.ofMinutes(5), Optional.empty());
      }
    };
    NimbusJwtValidator jwt = new NimbusJwtValidator(AlgorithmProfile.STRICT_MODERN.toAllowList(),
        keys, new ClaimExpectations(Optional.of(ISSUER), Set.of(CLIENT), false, false, false,
        false, ClockSkewPolicy.DEFAULT, Optional.empty()), () -> NOW);
    return new DefaultLogoutTokenValidator(jwt, ISSUER, CLIENT,
        new InMemoryJtiStore(1000, () -> NOW), () -> NOW);
  }

  private String sign(JWTClaimsSet.Builder claims) {
    try {
      claims.issuer(ISSUER).audience(CLIENT).issueTime(Date.from(NOW))
          .expirationTime(Date.from(NOW.plusSeconds(120)))
          .jwtID("jti-audit-" + jti.incrementAndGet());
      SignedJWT token = new SignedJWT(
          new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KID).build(), claims.build());
      token.sign(new RSASSASigner(rsa));
      return token.serialize();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static JWTClaimsSet.Builder logoutClaims() {
    return new JWTClaimsSet.Builder()
        .subject("alice")
        .claim("events", Map.of(DefaultLogoutTokenValidator.BACKCHANNEL_LOGOUT_EVENT, Map.of()));
  }

  @Test
  @DisplayName("an accepted token: one SessionInvalidated per ended session, subject and session reference")
  void acceptedTokenAuditsEachSession() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry();
    registry.register(ISSUER, "alice", Optional.of("sid-1"), RP_SESSION_1);
    registry.register(ISSUER, "alice", Optional.of("sid-2"), RP_SESSION_2);
    BackChannelLogoutReceiver receiver = new BackChannelLogoutReceiver(validator(), registry, audit);

    BackChannelLogoutOutcome outcome = receiver.receive(sign(logoutClaims()));

    assertEquals(Set.of(RP_SESSION_1, RP_SESSION_2),
        assertInstanceOf(BackChannelLogoutOutcome.Accepted.class, outcome).terminatedSessionIds());
    List<SessionInvalidated> invalidated = events.stream()
        .filter(SessionInvalidated.class::isInstance).map(SessionInvalidated.class::cast).toList();
    assertEquals(2, invalidated.size(), events.toString());
    for (SessionInvalidated event : invalidated) {
      assertEquals("alice", event.subjectId());
      assertEquals(FederatedLoginAudit.REASON_BACK_CHANNEL_LOGOUT, event.reason());
    }
    assertEquals(Set.of(SessionRef.of(RP_SESSION_1), SessionRef.of(RP_SESSION_2)),
        Set.copyOf(invalidated.stream().map(SessionInvalidated::sessionId).toList()));
    assertFalse(events.toString().contains(RP_SESSION_1), "no raw session id in the audit");
  }

  @Test
  @DisplayName("a refused token: AccessDenied on the back-channel route with the validator code, never the token")
  void refusedTokenAuditsAccessDenied() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry();
    registry.register(ISSUER, "alice", Optional.of("sid-1"), RP_SESSION_1);
    BackChannelLogoutReceiver receiver = new BackChannelLogoutReceiver(validator(), registry, audit);
    String idTokenShaped = sign(new JWTClaimsSet.Builder().subject("alice"));

    BackChannelLogoutOutcome outcome = receiver.receive(idTokenShaped);

    BackChannelLogoutOutcome.Rejected rejected =
        assertInstanceOf(BackChannelLogoutOutcome.Rejected.class, outcome);
    assertEquals(1, events.size(), events.toString());
    AccessDenied denied = assertInstanceOf(AccessDenied.class, events.getFirst());
    assertEquals(FederatedLoginAudit.BACK_CHANNEL_LOGOUT_ROUTE, denied.route());
    assertEquals(rejected.error().code(), denied.reason());
    assertFalse(events.toString().contains(idTokenShaped));
  }

  @Test
  @DisplayName("a replayed token is refused and audited like any other refusal")
  void replayAudited() {
    InMemorySessionRegistry registry = new InMemorySessionRegistry();
    registry.register(ISSUER, "alice", Optional.of("sid-1"), RP_SESSION_1);
    BackChannelLogoutReceiver receiver = new BackChannelLogoutReceiver(validator(), registry, audit);
    String token = sign(logoutClaims());
    receiver.receive(token);
    events.clear();

    assertInstanceOf(BackChannelLogoutOutcome.Rejected.class, receiver.receive(token));
    assertEquals(1, events.size(), events.toString());
    assertInstanceOf(AccessDenied.class, events.getFirst());
  }

  @Test
  @DisplayName("200 forged tokens give one AccessDenied plus one counted bundle after the flush")
  void floodIsThrottled() {
    BackChannelLogoutReceiver receiver =
        new BackChannelLogoutReceiver(validator(), new InMemorySessionRegistry(), audit);
    for (int i = 0; i < 200; i++) {
      receiver.receive("not-a-jwt-" + i);
    }
    assertEquals(1, events.size(), "events before the flush: " + events);

    audit.flushRefusalAudit();
    assertEquals(2, events.size(), events.toString());
    RateLimitExceeded bundle = assertInstanceOf(RateLimitExceeded.class, events.get(1));
    assertEquals(FederatedLoginAudit.SCOPE_BACK_CHANNEL_LOGOUT_REJECTED, bundle.scope());
    assertEquals(199, bundle.eventsInWindow());
  }

  @Test
  @DisplayName("a failing audit sink never changes the outcome")
  void failingSinkKeepsOutcome() {
    FederatedLoginAudit failing = new FederatedLoginAudit(Duration.ofSeconds(1), 100,
        Clock.fixed(NOW, ZoneOffset.UTC), () -> {
          throw new IllegalStateException("no audit service");
        });
    InMemorySessionRegistry registry = new InMemorySessionRegistry();
    registry.register(ISSUER, "alice", Optional.of("sid-1"), RP_SESSION_1);
    BackChannelLogoutReceiver receiver = new BackChannelLogoutReceiver(validator(), registry, failing);

    assertTrue(receiver.receive(sign(logoutClaims())) instanceof BackChannelLogoutOutcome.Accepted);
    assertTrue(receiver.receive("garbage") instanceof BackChannelLogoutOutcome.Rejected);
  }
}
