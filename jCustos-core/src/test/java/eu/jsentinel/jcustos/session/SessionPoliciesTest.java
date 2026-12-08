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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB28 (CWE-684, CWE-613, CWE-636): a {@link SessionPolicy} that implements only the
 * abstract {@code beforeNavigation} inherits an {@code evaluate} that answers {@code Active}
 * for every session. {@link SessionPolicies} recognises such a policy, so the bootstrap and
 * the adapters can report it.
 */
@DisplayName("SessionPolicies - recognising a policy that inherits evaluate (SB28)")
class SessionPoliciesTest {

  private static final Instant NOW = Instant.parse("2026-12-08T12:00:00Z");

  @Test
  @DisplayName("a policy with beforeNavigation only inherits evaluate and keeps a 30-day-old session Active")
  void beforeNavigationOnly_isRecognised() {
    BeforeNavigationOnlyPolicy policy = new BeforeNavigationOnlyPolicy();
    SessionMetadata stale = new SessionMetadata("alice",
        NOW.minus(Duration.ofDays(30)), NOW.minus(Duration.ofDays(29)));

    assertInstanceOf(SessionPolicyDecision.Active.class, policy.evaluate(stale),
        "the trap itself: the inherited default ends no session");
    assertEquals(0, policy.calls.get(), "no adapter path calls beforeNavigation");
    assertFalse(SessionPolicies.overridesEvaluate(policy));
    assertTrue(SessionPolicies.inheritsDefaultEvaluate(policy));
  }

  @Test
  @DisplayName("a lambda policy inherits evaluate as well")
  void lambdaPolicy_isRecognised() {
    SessionPolicy<Object> lambda = context -> new SessionDecision.Invalidate("idle", "/login");

    assertTrue(SessionPolicies.inheritsDefaultEvaluate(lambda));
  }

  @Test
  @DisplayName("a subclass of an abstract base that inherits evaluate is recognised")
  void inheritedThroughAbstractBase_isRecognised() {
    assertTrue(SessionPolicies.inheritsDefaultEvaluate(new ConcreteOfAbstractBase()));
  }

  @Test
  @DisplayName("TimeoutSessionPolicy, a delegating policy and an overriding subclass are not reported")
  void overridingPolicies_areNotReported() {
    TimeoutSessionPolicy<Object> timeout = TimeoutSessionPolicy.secureDefault("/login");

    assertTrue(SessionPolicies.overridesEvaluate(timeout));
    assertFalse(SessionPolicies.inheritsDefaultEvaluate(timeout));
    assertFalse(SessionPolicies.inheritsDefaultEvaluate(new DelegatingToTimeout(timeout)));
    assertFalse(SessionPolicies.inheritsDefaultEvaluate(new OverridingSubclass()),
        "the override of a subclass counts even though its superclass inherits evaluate");
  }

  @Test
  @DisplayName("NoopSessionPolicy is the deliberate opt-out and is not reported as inheriting evaluate")
  void noop_isTheOptOut() {
    NoopSessionPolicy<Object> noop = NoopSessionPolicy.instance();

    assertFalse(SessionPolicies.overridesEvaluate(noop), "it does inherit the default");
    assertFalse(SessionPolicies.inheritsDefaultEvaluate(noop), "but registering it is deliberate");
  }

  @Test
  @DisplayName("the message names the policy class, the site and the remedy")
  void message_namesClassSiteAndRemedy() {
    String message = SessionPolicies.inheritedEvaluateMessage(
        new BeforeNavigationOnlyPolicy(), "SessionLifetimeListener");

    assertTrue(message.contains(BeforeNavigationOnlyPolicy.class.getName()), message);
    assertTrue(message.contains("SessionLifetimeListener"), message);
    assertTrue(message.contains("evaluate(SessionMetadata)"), message);
    assertTrue(message.contains("TimeoutSessionPolicy"), message);
  }

  @Test
  @DisplayName("SweepingSessionStore warns once when built with a policy that inherits evaluate, and not for TimeoutSessionPolicy")
  void sweepingStore_warnsAtConstruction() {
    String inert = capturingStdErr(() ->
        new SweepingSessionStore(new InMemorySessionStore(), new BeforeNavigationOnlyPolicy()));
    String enforcing = capturingStdErr(() ->
        new SweepingSessionStore(new InMemorySessionStore(), TimeoutSessionPolicy.secureDefault("/login")));

    assertTrue(inert.contains("does not override evaluate"),
        "the sweep would expire nothing, so the store says so: " + inert);
    assertTrue(inert.contains(BeforeNavigationOnlyPolicy.class.getName()), inert);
    assertFalse(enforcing.contains("does not override evaluate"), enforcing);
  }

  /** Runs {@code action} and returns what slf4j-simple wrote to {@code System.err} meanwhile. */
  private static String capturingStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  // ── fixtures ──

  /** Written after the class contract: the timeout logic lives in beforeNavigation alone. */
  static final class BeforeNavigationOnlyPolicy implements SessionPolicy<Object> {
    final AtomicInteger calls = new AtomicInteger();

    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      calls.incrementAndGet();
      return new SessionDecision.Invalidate("idle", "/login");
    }
  }

  abstract static class AbstractBase implements SessionPolicy<Object> {
    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      return SessionDecision.Continue.INSTANCE;
    }
  }

  static final class ConcreteOfAbstractBase extends AbstractBase {
  }

  static class InheritingBase extends AbstractBase {
  }

  static final class OverridingSubclass extends InheritingBase {
    @Override
    public SessionPolicyDecision evaluate(SessionMetadata metadata) {
      return SessionPolicyDecision.idleTimeout();
    }
  }

  /** Delegates the lifetime check to the shipped policy - one of the documented remedies. */
  static final class DelegatingToTimeout implements SessionPolicy<Object> {
    private final TimeoutSessionPolicy<Object> delegate;

    DelegatingToTimeout(TimeoutSessionPolicy<Object> delegate) {
      this.delegate = delegate;
    }

    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      return SessionDecision.Continue.INSTANCE;
    }

    @Override
    public SessionPolicyDecision evaluate(SessionMetadata metadata) {
      return delegate.evaluate(metadata);
    }
  }
}
