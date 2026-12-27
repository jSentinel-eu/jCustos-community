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


import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * The audit trail of the federated sign-in (SL183, CWE-778, since 00.87.00): the events the
 * OAuth2 callbacks of the REST and the Vaadin adapter and the OIDC Back-Channel Logout publish.
 * Up to 00.86.00 only the step-up at the identity provider was audited; an ordinary federated
 * login, every refused callback - login-CSRF, mix-up and replay attempts among them - and every
 * back-channel logout left no event, so neither the audit store nor the signed event bus nor an
 * SIEM had anything to alert on.
 *
 * <p><strong>Events</strong> (decision SL183-D2, option a): only variants that exist already, so
 * that audit chain, canonicalisation and event bridge are unchanged.</p>
 * <ul>
 *   <li>A refused callback is a {@link LoginFailed} with an empty user name - the callback names
 *       no account - the client address and one of the fixed reason codes of this class, never a
 *       value of the request: {@link #REASON_CALLBACK_REFUSED}, {@link #REASON_BINDING_MISMATCH},
 *       {@link #REASON_STATE_INVALID}, {@link #REASON_ISSUER_MISMATCH},
 *       {@link #REASON_AUTHORIZATION_DENIED}, {@link #REASON_TOKEN_ENDPOINT},
 *       {@link #REASON_ID_TOKEN_PREFIX} plus the code of the ID-token validator, and in the
 *       Vaadin adapter {@link #REASON_STEP_UP_EXPIRED}, {@link #REASON_ROTATION_FAILED},
 *       {@link #REASON_SNAPSHOT_CAPTURE_FAILED} and {@link #REASON_ON_TOKENS_FAILED}.</li>
 *   <li>A completed federated login is a {@link LoginSucceeded} with the local account and the
 *       reference of the session (decision SL183-D1).</li>
 *   <li>A refused logout token is an {@link AccessDenied} on the route
 *       {@link #BACK_CHANNEL_LOGOUT_ROUTE} with the code of the validator; an accepted one ends
 *       each session with a {@link SessionInvalidated} for the reason
 *       {@link #REASON_BACK_CHANNEL_LOGOUT}.</li>
 * </ul>
 *
 * <p><strong>Throttling (SB55, SB66, CWE-779).</strong> Every refusal can be triggered without
 * an account, so refusals pass a {@link RefusalAuditThrottle} keyed by reason and client address:
 * the first refusal of a key is published at once as above, further refusals within
 * {@link RefusalAuditThrottle#INTERVAL} are counted and published as one
 * {@link RateLimitExceeded} whose scope is {@code oauth2:} plus the reason without its
 * {@code oauth2/} prefix (for a logout token {@link #SCOPE_BACK_CHANNEL_LOGOUT_REJECTED}), whose
 * subject is the client address and whose {@code eventsInWindow} is the count. At most
 * {@link #MAX_TRACKED_KEYS} keys are tracked; beyond that the refusals go into one aggregate
 * {@code RateLimitExceeded} with the scope {@link #SCOPE_AGGREGATE}. Held-back counts are
 * published by the next refusal of the key, by the first refusal a second after the previous
 * sweep (at most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events), and by
 * {@link #flushRefusalAudit()}. Successful logins are not throttled.</p>
 *
 * <p>A failing audit sink never changes the answer of a callback; it is counted and logged by
 * {@link SafeAuditPublisher}. Thread-safe. The adapters share {@link #shared()}.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class FederatedLoginAudit implements HasLogger {

  /** A callback whose parameters are refused before the flow runs (repeated or missing state). */
  public static final String REASON_CALLBACK_REFUSED = "oauth2/callback-refused";
  /** A callback without the binding cookie of the browser that started the flow (login-CSRF). */
  public static final String REASON_BINDING_MISMATCH = "oauth2/binding-mismatch";
  /** An unknown, consumed or expired {@code state} (replay). */
  public static final String REASON_STATE_INVALID = "oauth2/state-invalid";
  /** A response naming another issuer, or none where one is required (mix-up, RFC 9207). */
  public static final String REASON_ISSUER_MISMATCH = "oauth2/issuer-mismatch";
  /** The identity provider answered with {@code error=...}, for example {@code access_denied}. */
  public static final String REASON_AUTHORIZATION_DENIED = "oauth2/authorization-denied";
  /** The code exchange at the token endpoint failed. */
  public static final String REASON_TOKEN_ENDPOINT = "oauth2/token-endpoint";
  /** Prefix of a refused ID token; the code of the validator follows without its {@code oidc/}. */
  public static final String REASON_ID_TOKEN_PREFIX = "oauth2/id-token-";
  /** The callback of a step-up that no longer waits in the session (Vaadin). */
  public static final String REASON_STEP_UP_EXPIRED = "oauth2/step-up-expired";
  /** The session id could not be rotated after the callback; the login was undone (Vaadin). */
  public static final String REASON_ROTATION_FAILED = "oauth2/rotation-failed";
  /**
   * The security-version snapshot could not be captured after the callback while drift
   * detection is configured; the session was ended (Vaadin, SL212).
   *
   * @since 00.87.00
   */
  public static final String REASON_SNAPSHOT_CAPTURE_FAILED = "oauth2/version-snapshot-failed";
  /**
   * The application's {@code onTokens} threw; the session was ended (Vaadin, SL214).
   *
   * @since 00.87.00
   */
  public static final String REASON_ON_TOKENS_FAILED = "oauth2/on-tokens-failed";
  /** Route of the {@link AccessDenied} of a refused logout token. */
  public static final String BACK_CHANNEL_LOGOUT_ROUTE = "oidc/backchannel-logout";
  /** Reason of the {@link SessionInvalidated} of a session a logout token ended. */
  public static final String REASON_BACK_CHANNEL_LOGOUT = "BackChannelLogout";
  /** Scope of a bundle of refused logout tokens. */
  public static final String SCOPE_BACK_CHANNEL_LOGOUT_REJECTED = "oidc:backchannel-logout-rejected";
  /** Scope of the aggregate of refusals beyond {@link #MAX_TRACKED_KEYS}. */
  public static final String SCOPE_AGGREGATE = "oauth2:federated-refusals";
  /** Keys tracked individually by {@link #shared()}. */
  public static final int MAX_TRACKED_KEYS = 10_000;

  private static final String OAUTH2_PREFIX = "oauth2/";
  private static final String OIDC_PREFIX = "oidc/";
  private static final String SCOPE_PREFIX = "oauth2:";
  private static final String NO_ACCOUNT = "";
  private static final String NO_ADDRESS = "";

  private static final FederatedLoginAudit SHARED = new FederatedLoginAudit(
      RefusalAuditThrottle.INTERVAL, MAX_TRACKED_KEYS, Clock.systemUTC(),
      JCustosServiceResolver::securityAuditService);

  /** What a refusal belongs to; decides the event of its first refusal and of its bundle. */
  private enum Kind { CALLBACK, BACK_CHANNEL }

  /** Throttle key: reason (or validator code) and client address. */
  private record Key(Kind kind, String reason, String clientAddress) {
  }

  private final Duration interval;
  private final Clock clock;
  private final Supplier<JCustosAuditService> auditService;
  private final RefusalAuditThrottle<Key> throttle;
  private final SafeAuditPublisher publisher = new SafeAuditPublisher(FederatedLoginAudit.class);
  private final Object sweepLock = new Object();
  private Instant nextSweep = Instant.MIN;

  /**
   * An audit of its own, for an application that keeps the counts apart or a test.
   *
   * @param interval       at most one event per key within this interval; positive
   * @param maxTrackedKeys keys whose counts are kept individually; at least one
   * @param clock          dates the events
   * @param auditService   resolves the audit service at publication time
   */
  public FederatedLoginAudit(Duration interval, int maxTrackedKeys, Clock clock,
                             Supplier<JCustosAuditService> auditService) {
    this.throttle = new RefusalAuditThrottle<>(interval, maxTrackedKeys);
    this.interval = interval;
    this.clock = Objects.requireNonNull(clock, "clock");
    this.auditService = Objects.requireNonNull(auditService, "auditService");
  }

  /**
   * @return the process-wide instance the shipped adapters use; it publishes to
   *     {@link JCustosServiceResolver#securityAuditService()}
   */
  public static FederatedLoginAudit shared() {
    return SHARED;
  }

  /**
   * The reason code of a callback the flow refused.
   *
   * @param error the error of {@code AuthorizationCodeFlow.handleCallback}
   * @return one of the reason constants of this class
   */
  public static String reasonFor(OAuth2Error error) {
    Objects.requireNonNull(error, "error");
    return switch (error) {
      case OAuth2Error.StateInvalid invalid -> invalid.detail().startsWith(HttpAuthorizationCodeFlow.ISSUER_MISMATCH)
          || invalid.detail().startsWith(HttpAuthorizationCodeFlow.ISSUER_MISSING)
          ? REASON_ISSUER_MISMATCH
          : REASON_STATE_INVALID;
      case OAuth2Error.AuthorizationDenied ignored -> REASON_AUTHORIZATION_DENIED;
      default -> REASON_TOKEN_ENDPOINT;
    };
  }

  /**
   * The reason code of a refused ID token.
   *
   * @param idTokenErrorCode the code of the validator, such as {@code oidc/jwt-invalid}
   * @return {@link #REASON_ID_TOKEN_PREFIX} followed by the code without {@code oidc/}
   */
  public static String idTokenReason(String idTokenErrorCode) {
    String code = idTokenErrorCode == null ? "" : idTokenErrorCode;
    if (code.startsWith(OIDC_PREFIX)) {
      code = code.substring(OIDC_PREFIX.length());
    }
    return LogFieldScrubber.scrubAndBound(REASON_ID_TOKEN_PREFIX + code);
  }

  /**
   * Records a refused callback.
   *
   * @param reason        one of the reason constants of this class
   * @param clientAddress the client address, or {@code null} when unknown
   */
  public void callbackRefused(String reason, String clientAddress) {
    refused(new Key(Kind.CALLBACK, Objects.requireNonNull(reason, "reason"),
        clientAddress == null ? NO_ADDRESS : clientAddress));
  }

  /**
   * Records a refused logout token.
   *
   * @param validatorCode the code of the logout-token validator
   */
  public void backChannelLogoutRejected(String validatorCode) {
    refused(new Key(Kind.BACK_CHANNEL, LogFieldScrubber.scrubAndBound(
        Objects.requireNonNull(validatorCode, "validatorCode")), NO_ADDRESS));
  }

  /**
   * Records a completed federated login; not throttled.
   *
   * @param subjectId     the local account; non-blank
   * @param clientAddress the client address, or {@code null} when unknown
   * @param sessionId     the session of the login, reduced to its reference by the event; or
   *                      {@code null}
   */
  public void loginSucceeded(String subjectId, String clientAddress, String sessionId) {
    Objects.requireNonNull(subjectId, "subjectId");
    publish(() -> new LoginSucceeded(clock.instant(), subjectId, clientAddress, sessionId));
  }

  /**
   * Records the sessions an accepted logout token ended; not throttled - the token is signed and
   * its {@code jti} single-use.
   *
   * @param subject    the {@code sub} of the logout token, or the issuer when it names none
   * @param sessionIds the ended RP sessions, each reduced to its reference by the event
   */
  public void backChannelLogoutAccepted(String subject, Collection<String> sessionIds) {
    Objects.requireNonNull(subject, "subject");
    for (String sessionId : sessionIds) {
      publish(() -> new SessionInvalidated(clock.instant(), subject, sessionId,
          REASON_BACK_CHANNEL_LOGOUT));
    }
  }

  /** Publishes every count still held back, for a shutdown or a test. */
  public void flushRefusalAudit() {
    publishAll(throttle.flushAll(clock.instant()));
  }

  private void refused(Key key) {
    Instant now = clock.instant();
    List<RefusalAuditThrottle.Publication<Key>> publications =
        new ArrayList<>(throttle.refused(key, now));
    if (sweepDue(now)) {
      publications.addAll(throttle.flushDue(now, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP));
    }
    publishAll(publications);
  }

  private boolean sweepDue(Instant now) {
    synchronized (sweepLock) {
      if (now.isBefore(nextSweep)) {
        return false;
      }
      nextSweep = now.plus(interval);
      return true;
    }
  }

  private void publishAll(List<RefusalAuditThrottle.Publication<Key>> publications) {
    for (RefusalAuditThrottle.Publication<Key> publication : publications) {
      publish(() -> eventFor(publication));
    }
  }

  private AuditEvent eventFor(RefusalAuditThrottle.Publication<Key> publication) {
    Instant now = clock.instant();
    return switch (publication) {
      case RefusalAuditThrottle.Publication.OfKey<Key> ofKey when ofKey.refusals() == 1 ->
          firstRefusal(now, ofKey.key());
      case RefusalAuditThrottle.Publication.OfKey<Key> ofKey -> new RateLimitExceeded(now,
          scopeOf(ofKey.key()), ofKey.key().clientAddress(), 1, interval, ofKey.refusals());
      case RefusalAuditThrottle.Publication.Aggregate<Key> aggregate -> new RateLimitExceeded(now,
          SCOPE_AGGREGATE, NO_ADDRESS, 1, interval, aggregate.refusals());
    };
  }

  private static AuditEvent firstRefusal(Instant now, Key key) {
    return switch (key.kind()) {
      case CALLBACK -> new LoginFailed(now, NO_ACCOUNT,
          key.clientAddress().isEmpty() ? null : key.clientAddress(), key.reason());
      case BACK_CHANNEL -> new AccessDenied(now, null, BACK_CHANNEL_LOGOUT_ROUTE, key.reason());
    };
  }

  private static String scopeOf(Key key) {
    return switch (key.kind()) {
      case CALLBACK -> SCOPE_PREFIX + (key.reason().startsWith(OAUTH2_PREFIX)
          ? key.reason().substring(OAUTH2_PREFIX.length())
          : key.reason());
      case BACK_CHANNEL -> SCOPE_BACK_CHANNEL_LOGOUT_REJECTED;
    };
  }

  private void publish(Supplier<? extends AuditEvent> event) {
    JCustosAuditService service;
    try {
      service = auditService.get();
    } catch (RuntimeException unresolved) {
      logger().warn("oauth2/federated-audit-unavailable: no audit service ({})",
          unresolved.getClass().getName());
      return;
    }
    publisher.publish(service, event);
  }
}
