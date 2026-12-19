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
package eu.jsentinel.jcustos.oauth2.vaadin;

/*-
 * #%L
 * jCustos OAuth2 — Vaadin callback adapter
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

import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.UncheckedIOException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The bookkeeping of {@link FederatedStepUp} with the session: the waiting and the recently
 * completed step-ups, the retry guard after a failure, the clock that travels with the session and
 * the write-back of every change to the session attribute.
 *
 * <p>The session is a real {@link VaadinSession} whose attributes are kept serialised, as a
 * replicated or persisted session keeps them: a change that is not written back with
 * {@code setAttribute} is lost, exactly as it would be across a cluster. No mocking framework.
 */
@DisplayName("B4/RF16 — the step-ups of a session are bounded, timed with their clock and written back")
class FederatedStepUpPendingTest {

  private static final Instant T0 = Instant.parse("2026-12-14T08:00:00Z");
  private static final Clock FIXED = Clock.fixed(T0, ZoneOffset.UTC);

  /** A session that holds its attributes serialised, as a replicated session store does. */
  private static final class SerializingVaadinSession extends VaadinSession {
    private final Map<String, byte[]> attributes = new HashMap<>();

    SerializingVaadinSession() {
      super(null);
    }

    @Override public void setAttribute(String name, Object value) {
      if (value == null) {
        attributes.remove(name);
      } else {
        attributes.put(name, serialize(value));
      }
    }

    @Override public Object getAttribute(String name) {
      byte[] bytes = attributes.get(name);
      return bytes == null ? null : deserialize(bytes);
    }
  }

  @AfterEach
  void unbind() {
    VaadinSession.setCurrent(null);
  }

  // ── the callback side: take, completed, failed, now ─────────────────────

  @Test
  @DisplayName("a taken step-up is gone from the session, so its callback is answered once")
  void take_writesTheRemovalBack() {
    SerializingVaadinSession session = new SerializingVaadinSession();
    FederatedStepUp.Pending waiting = new FederatedStepUp.Pending();
    waiting.useClock(FIXED);
    waiting.add("state-1", entry("b4-target", T0), T0);
    session.setAttribute(FederatedStepUp.SESSION_ATTRIBUTE, waiting);

    assertEquals("b4-target", FederatedStepUp.take(session, "state-1").orElseThrow()
        .returnLocation());
    assertTrue(FederatedStepUp.take(session, "state-1").isEmpty(),
        "a second callback with the same state finds nothing");
  }

  @Test
  @DisplayName("a completed step-up is remembered with the session, also when none waited before")
  void completed_isRememberedWithTheSession() {
    SerializingVaadinSession session = new SerializingVaadinSession();

    FederatedStepUp.completed(session, "b4-target");

    FederatedStepUp.Pending stored = assertInstanceOf(FederatedStepUp.Pending.class,
        session.getAttribute(FederatedStepUp.SESSION_ATTRIBUTE));
    assertTrue(stored.recentlyCompleted("b4-target", Instant.now()));
    assertFalse(stored.recentlyCompleted("b4-other", Instant.now()));
  }

  @Test
  @DisplayName("a failed step-up is remembered with the session, also when none waited before")
  void failed_isRememberedWithTheSession() {
    SerializingVaadinSession session = new SerializingVaadinSession();

    FederatedStepUp.failed(session);

    FederatedStepUp.Pending stored = assertInstanceOf(FederatedStepUp.Pending.class,
        session.getAttribute(FederatedStepUp.SESSION_ATTRIBUTE));
    assertTrue(stored.recentlyFailed(Instant.now()));
  }

  @Test
  @DisplayName("the callback side reads the time from the clock of the session's step-ups")
  void now_usesTheClockOfTheSession() {
    Instant before = Instant.now();
    assertFalse(FederatedStepUp.now(null).isBefore(before), "without a session: the system clock");
    SerializingVaadinSession session = new SerializingVaadinSession();
    assertFalse(FederatedStepUp.now(session).isBefore(before),
        "without step-ups: the system clock");

    FederatedStepUp.Pending waiting = new FederatedStepUp.Pending();
    waiting.useClock(FIXED);
    session.setAttribute(FederatedStepUp.SESSION_ATTRIBUTE, waiting);

    assertEquals(T0, FederatedStepUp.now(session), "the clock travels with the session");
  }

  // ── the begin side: isPending and the refusals before any flow call ─────

  @Test
  @DisplayName("isPending answers for a waiting, unexpired step-up of the current session only")
  void isPending() {
    FederatedStepUp stepUp = new FederatedStepUp(unusedFlow(), FIXED);
    assertFalse(stepUp.isPending("state-1"), "no session");

    SerializingVaadinSession session = new SerializingVaadinSession();
    VaadinSession.setCurrent(session);
    assertFalse(stepUp.isPending("state-1"), "no step-up waits");
    FederatedStepUp.Pending waiting = new FederatedStepUp.Pending();
    waiting.add("state-1", entry("b4-target", T0), T0);
    session.setAttribute(FederatedStepUp.SESSION_ATTRIBUTE, waiting);

    assertTrue(stepUp.isPending("state-1"));
    assertFalse(stepUp.isPending("state-2"));
    assertFalse(stepUp.isPending(null));
    FederatedStepUp later = new FederatedStepUp(unusedFlow(),
        Clock.fixed(T0.plus(FederatedStepUp.PENDING_TTL).plusSeconds(1), ZoneOffset.UTC));
    assertFalse(later.isPending("state-1"), "expired after PENDING_TTL");
  }

  @Test
  @DisplayName("no step-up without a VaadinSession; the flow is never asked")
  void begin_withoutSession_fails() {
    FederatedStepUp stepUp = new FederatedStepUp(unusedFlow());

    assertEquals("no VaadinSession is bound to the thread",
        stepUp.begin(StartRequestParams.empty(), "b4-target").fold(ok -> "", e -> e));
    assertEquals("no VaadinSession is bound to the thread",
        stepUp.begin(StartRequestParams.empty(), "b4-target",
            new FederatedStepUp.Challenge("TargetView", "MFA")).fold(ok -> "", e -> e));
  }

  @Test
  @DisplayName("a return location with a control character is refused; a space in the query is encoded and kept")
  void checkedReturnLocation() {
    assertEquals(Optional.of("b4-target?tab=keys"),
        FederatedStepUp.checkedReturnLocation("b4-target?tab=keys"));
    assertEquals(Optional.of("b4-target?q=a%20b"),
        FederatedStepUp.checkedReturnLocation("b4-target?q=a b"),
        "a space is no control character; Vaadin encodes it in the query");
    assertTrue(FederatedStepUp.checkedReturnLocation("b4-target\u001f").isEmpty());
    assertTrue(FederatedStepUp.checkedReturnLocation("b4-target\u007f").isEmpty());
  }

  @Test
  @DisplayName("f7b881e0: percent-encoded dot segments and separators are refused; a browser would resolve them")
  void checkedReturnLocation_encodedTraversal() {
    for (String traversal : List.of("b4-target/%2e%2e/admin", "b4-target/%2E%2E/admin",
        "b4-target/.%2e/admin", "b4-target/%2e./admin", "%2e%2e/admin", "b4-target/%2e/admin",
        "b4-target%2f..%2fadmin", "b4-target/%2F/admin", "b4-target/%5c/admin",
        "b4-target/%zz/admin")) {
      assertTrue(FederatedStepUp.checkedReturnLocation(traversal).isEmpty(), traversal);
    }
    assertEquals(Optional.of("b4-target/%2e%2ex/admin"),
        FederatedStepUp.checkedReturnLocation("b4-target/%2e%2ex/admin"),
        "a segment that merely starts with two dots is no dot segment");
    assertEquals(Optional.of("b4-target/a+b"),
        FederatedStepUp.checkedReturnLocation("b4-target/a+b"),
        "a plus sign in a path is a plus sign, not a space");
    assertTrue(FederatedStepUp.checkedReturnLocation("b4-target?next=%2e%2e").isPresent(),
        "the query is not part of the path a browser normalises");
  }

  // ── Entry ──────────────────────────────────────────────────────────

  @Test
  @DisplayName("an entry without a challenge audits the path of its return location, never an invented one")
  void entry_auditRoute() {
    assertEquals("b4-target", entry("b4-target?tab=keys", T0).auditRoute());
    assertEquals(FederatedStepUp.FEDERATED_METHOD, entry("b4-target", T0).auditMethod());
    assertNull(entry("b4-target/../admin", T0).auditRoute(),
        "a location Vaadin refuses names no route");
  }

  // ── Pending: bounds and purging ───────────────────────────────────

  @Test
  @DisplayName("an expired step-up is purged before the bound is applied, so it never displaces a live one")
  void add_purgesBeforeBounding() {
    FederatedStepUp.Pending waiting = new FederatedStepUp.Pending();
    waiting.add("live-0", entry("b4-target?i=0", T0), T0);
    // begun with another step-up's clock, already past PENDING_TTL on this one
    waiting.add("expired", entry("b4-target?i=x", T0.minus(Duration.ofMinutes(11))), T0);
    for (int i = 1; i < FederatedStepUp.MAX_PENDING; i++) {
      waiting.add("live-" + i, entry("b4-target?i=" + i, T0), T0);
    }

    for (int i = 0; i < FederatedStepUp.MAX_PENDING; i++) {
      assertTrue(waiting.peek("live-" + i, T0).isPresent(), "live-" + i);
    }
    assertTrue(waiting.peek("expired", T0).isEmpty());
  }

  @Test
  @DisplayName("MAX_PENDING completed locations are remembered; one more drops the oldest")
  void complete_isBounded() {
    FederatedStepUp.Pending waiting = new FederatedStepUp.Pending();
    for (int i = 0; i < FederatedStepUp.MAX_PENDING; i++) {
      waiting.complete("b4-target?i=" + i, T0);
    }
    for (int i = 0; i < FederatedStepUp.MAX_PENDING; i++) {
      assertTrue(waiting.recentlyCompleted("b4-target?i=" + i, T0), "i=" + i);
    }

    waiting.complete("b4-target?i=new", T0);

    assertFalse(waiting.recentlyCompleted("b4-target?i=0", T0), "the oldest is dropped");
    assertTrue(waiting.recentlyCompleted("b4-target?i=1", T0));
    assertTrue(waiting.recentlyCompleted("b4-target?i=new", T0));
  }

  @Test
  @DisplayName("a completion older than RETRY_INTERVAL is purged and never displaces a recent one")
  void complete_purgesStaleCompletions() {
    Instant later = T0.plus(Duration.ofMinutes(5));
    FederatedStepUp.Pending waiting = new FederatedStepUp.Pending();
    waiting.complete("b4-target?i=0", later);
    // completed with another step-up's clock, long past RETRY_INTERVAL on this one
    waiting.complete("b4-target?i=stale", T0);
    for (int i = 1; i < FederatedStepUp.MAX_PENDING; i++) {
      waiting.complete("b4-target?i=" + i, later);
    }

    for (int i = 0; i < FederatedStepUp.MAX_PENDING; i++) {
      assertTrue(waiting.recentlyCompleted("b4-target?i=" + i, later), "i=" + i);
    }
  }

  @Test
  @DisplayName("purging keeps a failure that is younger than RETRY_INTERVAL")
  void purge_keepsARecentFailure() {
    FederatedStepUp.Pending waiting = new FederatedStepUp.Pending();
    waiting.fail(T0);
    Instant soon = T0.plusSeconds(10);

    waiting.complete("b4-target", soon);

    assertTrue(waiting.recentlyFailed(soon), "the retry guard still holds");
    Instant afterInterval = T0.plus(FederatedStepUp.RETRY_INTERVAL).plusSeconds(1);
    waiting.complete("b4-other", afterInterval);
    assertFalse(waiting.recentlyFailed(afterInterval));
  }

  // ── Pending: the clock with serialisation ────────────────────────────

  @Test
  @DisplayName("a serialisable clock travels with the session; a non-serialisable one is left behind")
  void clock_survivesSerializationOnlyWhenSerializable() {
    FederatedStepUp.Pending withFixed = new FederatedStepUp.Pending();
    withFixed.useClock(FIXED);
    assertEquals(T0, roundTrip(withFixed).now());

    FederatedStepUp.Pending withOwn = new FederatedStepUp.Pending();
    withOwn.useClock(new NonSerializableClock(T0));
    assertEquals(T0, withOwn.now(), "before serialisation the step-up's own clock");
    Instant before = Instant.now();
    FederatedStepUp.Pending copy = roundTrip(withOwn);
    assertFalse(copy.now().isBefore(before), "after it the system clock takes its place");

    FederatedStepUp.Pending without = new FederatedStepUp.Pending();
    assertFalse(without.now().isBefore(before), "never a clock: the system clock");
  }

  // ── helpers ────────────────────────────────────────────────────

  private static FederatedStepUp.Entry entry(String returnLocation, Instant startedAt) {
    return new FederatedStepUp.Entry("https://idp.example", "alice", "alice", returnLocation,
        startedAt, null, null);
  }

  /** A flow that must never be reached: every call fails the test (JDK proxy, no mocks). */
  private static AuthorizationCodeFlow unusedFlow() {
    return (AuthorizationCodeFlow) Proxy.newProxyInstance(
        AuthorizationCodeFlow.class.getClassLoader(), new Class<?>[] {AuthorizationCodeFlow.class},
        (proxy, method, args) -> {
          throw new AssertionError("the flow must not be called: " + method.getName());
        });
  }

  @SuppressWarnings("unchecked")
  private static <T> T roundTrip(T value) {
    return (T) deserialize(serialize(value));
  }

  private static byte[] serialize(Object value) {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(value);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return bytes.toByteArray();
  }

  private static Object deserialize(byte[] bytes) {
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
      return in.readObject();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException(e);
    }
  }

  /** A clock of the application that is not serialisable. */
  private static final class NonSerializableClock extends Clock {
    private final Instant now;

    NonSerializableClock(Instant now) {
      this.now = now;
    }

    @Override public ZoneOffset getZone() {
      return ZoneOffset.UTC;
    }

    @Override public Clock withZone(ZoneId zone) {
      throw new UnsupportedOperationException("a test clock in UTC");
    }

    @Override public Instant instant() {
      return now;
    }
  }
}
