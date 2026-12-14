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
package eu.jsentinel.jcustos.webauthn.rest;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.RedeemedEnrolment;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The enrolment sessions of the REST endpoints: bounded, short-lived, never beyond the link,
 * keyed by the hash of the token only. A real redeemed link from a real in-memory link store;
 * the time source is a settable {@link Clock}, no mock.
 */
@DisplayName("S10b - enrolment sessions")
class EnrolmentSessionsTest {

  private static final Duration TTL = Duration.ofMinutes(15);

  /** A clock the test moves forward. */
  private static final class SettableClock extends Clock {
    private Instant now = Instant.parse("2026-12-14T10:00:00Z");

    void advance(Duration by) {
      now = now.plus(by);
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

  private final SettableClock clock = new SettableClock();

  /** A link redeemed for real, issued for {@code lifetime}. */
  private RedeemedEnrolment redeemed(Duration lifetime) {
    EnrolmentLinkStore links = EnrolmentLinkStore.inMemory(clock);
    SecretValue token = links.issue(TenantId.DEFAULT, SubjectId.of("dave"), "example.com",
            EnrolmentLinkPurpose.ADMIN_RESET, Optional.of(SubjectId.of("root")), lifetime)
        .fold(issued -> issued.token(), refusal -> {
          throw new AssertionError(refusal);
        });
    EnrolmentLinkRecord consumed = links.redeem(TenantId.DEFAULT, "example.com", token)
        .fold(record -> record, refusal -> {
          throw new AssertionError(refusal);
        });
    return new RedeemedEnrolment(consumed, AuthenticationProof.enrolmentLink(clock.instant()));
  }

  private EnrolmentSessions sessions(int capacity) {
    return new EnrolmentSessions(new SecureRandom(), clock, TTL, capacity);
  }

  @Test
  @DisplayName("a reservation is no session; once activated, the token finds the redeemed link")
  void reserveActivateFind() {
    EnrolmentSessions sessions = sessions(10);
    String token = sessions.reserve().orElseThrow();
    assertTrue(sessions.find(token).isEmpty(), "a reservation admits nothing");

    RedeemedEnrolment enrolment = redeemed(Duration.ofHours(24));
    EnrolmentSessions.Opened opened = sessions.activate(token, enrolment).orElseThrow();

    assertEquals(token, opened.token());
    assertEquals(clock.instant().plus(TTL), opened.expiresAt());
    assertEquals(enrolment, sessions.find(token).orElseThrow());
    assertFalse(opened.toString().contains(token));
    assertTrue(sessions.activate(token, enrolment).isEmpty(), "activated once");
  }

  @Test
  @DisplayName("a session ends with its own lifetime, and never after its link")
  void expiry() {
    EnrolmentSessions sessions = sessions(10);
    String token = sessions.reserve().orElseThrow();
    sessions.activate(token, redeemed(Duration.ofHours(24))).orElseThrow();
    clock.advance(TTL);
    assertTrue(sessions.find(token).isEmpty());
    assertEquals(0, sessions.size(), "an expired session is removed on access");

    String shortLived = sessions.reserve().orElseThrow();
    EnrolmentSessions.Opened opened =
        sessions.activate(shortLived, redeemed(Duration.ofMinutes(3))).orElseThrow();
    assertEquals(clock.instant().plus(Duration.ofMinutes(3)), opened.expiresAt());
  }

  @Test
  @DisplayName("a full map refuses a reservation instead of displacing one; expired ones make room")
  void capacity() {
    EnrolmentSessions sessions = sessions(2);
    String first = sessions.reserve().orElseThrow();
    String second = sessions.reserve().orElseThrow();
    assertNotEquals(first, second);
    assertTrue(sessions.reserve().isEmpty());

    sessions.release(first);
    assertTrue(sessions.reserve().isPresent());
    assertTrue(sessions.reserve().isEmpty());

    clock.advance(EnrolmentSessions.RESERVATION_TTL);
    assertTrue(sessions.reserve().isPresent(), "expired reservations are purged when full");
  }

  @Test
  @DisplayName("a reservation that waited too long is not activated; release keeps a session")
  void lateActivationAndRelease() {
    EnrolmentSessions sessions = sessions(10);
    String late = sessions.reserve().orElseThrow();
    clock.advance(EnrolmentSessions.RESERVATION_TTL);
    assertTrue(sessions.activate(late, redeemed(Duration.ofHours(1))).isEmpty());

    String token = sessions.reserve().orElseThrow();
    sessions.activate(token, redeemed(Duration.ofHours(1))).orElseThrow();
    sessions.release(token);
    assertTrue(sessions.find(token).isPresent(), "release gives up reservations only");
    sessions.close(token);
    assertTrue(sessions.find(token).isEmpty());
  }

  @Test
  @DisplayName("unknown, empty and overlong tokens find nothing; bad configuration is refused")
  void edges() {
    EnrolmentSessions sessions = sessions(1);
    assertTrue(sessions.find(null).isEmpty());
    assertTrue(sessions.find("").isEmpty());
    assertTrue(sessions.find("x".repeat(EnrolmentSessions.MAX_TOKEN_LENGTH + 1)).isEmpty());
    assertTrue(sessions.find("unknown").isEmpty());
    assertThrows(IllegalArgumentException.class,
        () -> new EnrolmentSessions(new SecureRandom(), clock, Duration.ZERO, 1));
    assertThrows(IllegalArgumentException.class,
        () -> new EnrolmentSessions(new SecureRandom(), clock, TTL, 0));
  }
}
