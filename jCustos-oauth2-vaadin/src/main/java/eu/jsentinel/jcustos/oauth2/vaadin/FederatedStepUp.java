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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.router.InvalidLocationException;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.server.VaadinSession;

import java.io.Serial;
import java.io.Serializable;
import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.Optional;

/**
 * Step-up at the identity provider for a session that signed in through OpenID Connect
 * (TOTP/bridge concept B.1, item 4, since 00.86.00). When a federated session needs a stronger or
 * fresher login - {@code @OidcAuthenticated(minimumLevel = ..., maxAge = ...)} answers
 * {@code StepUpRequired} - the browser is sent back to the identity provider with a new
 * authorisation request that carries {@code acr_values}, {@code max_age} and {@code prompt}, and
 * the callback returns the user to the route they were going to.
 *
 * <p><strong>Same subject, or no session.</strong> {@link #begin(StartRequestParams, String)}
 * remembers, with the {@link VaadinSession} and under the {@code state} of the request, the
 * {@code iss}/{@code sub} of the session's federated login ({@link VaadinFederatedLogin#currentSubject()})
 * and the route to return to. {@link AbstractOAuth2CallbackView} recognises the callback of that
 * request by its {@code state}:
 * <ul>
 *   <li>the validated ID token names the same {@code iss} and {@code sub}: the facts of the login
 *       and the {@code FEDERATED} proof in the session's assurance are replaced, the session id is
 *       rotated as after every login, and the view forwards to the remembered route;</li>
 *   <li>any other {@code iss} or {@code sub}: the session is ended -
 *       {@code FederatedStepUpSubjectMismatch} is audited, then {@code SessionInvalidated} with the
 *       reason {@value AbstractOAuth2CallbackView#REASON_STEP_UP_SUBJECT_MISMATCH} - and the view
 *       forwards to its error target. A step-up never turns one person's session into another
 *       person's;</li>
 *   <li>the callback hands the view no facts or no {@code sub} (an {@code onTokens} that does not
 *       call {@code validateIdToken}/{@code recordFederatedLogin}): the subject cannot be compared,
 *       and the session is ended in the same way with
 *       {@value AbstractOAuth2CallbackView#REASON_STEP_UP_UNVERIFIED} (fail closed);</li>
 *   <li>a refused ID token - for example without the requested {@code acr} - ends the session as
 *       for every callback ({@value AbstractOAuth2CallbackView#REASON_ID_TOKEN_REFUSED}); an error
 *       answer of the provider ({@code access_denied}, the user cancelled) leaves the session as
 *       it was and forwards to the error target.</li>
 * </ul>
 *
 * <p><strong>When a step-up is not offered.</strong> {@code begin} fails - and the caller leaves
 * the step-up to the {@code AuthorizationListener}, which reroutes to the step-up route as
 * before - without a session, without a federated login recorded with its subject, with
 * {@code prompt=none} (a provider answers it with {@code login_required}, never with a new
 * login), with a return location that is not a relative route of the application, and when a
 * step-up for the same return location completed less than {@link #RETRY_INTERVAL} ago: a
 * provider that cannot deliver what the route asks for would otherwise send the browser round in
 * a loop.
 *
 * <p><strong>Several identity providers.</strong> One {@code FederatedStepUp} sends to the provider
 * of its flow. {@link #forIssuer(String)} binds it to that provider's issuer, and {@code begin}
 * then refuses a session that signed in elsewhere; without the binding such a session would be
 * sent to the wrong provider and ended by the callback, because the answer names another issuer.
 *
 * <p><strong>A step-up stays a step-up.</strong> The request always carries a fresh
 * {@code nonce} of its own, marked as the nonce of a step-up; a {@code nonce} in {@code params} is
 * replaced. The flow keeps that nonce with the {@code state} for as long as it accepts the
 * {@code state}, so the callback view recognises the callback of a step-up even when it is no
 * longer remembered here: at most {@link #MAX_PENDING} step-ups wait per session (the oldest is
 * dropped for a new one) and each waits at most {@link #PENDING_TTL}, while the flow's own
 * {@code state} lifetime ({@code OAuth2ClientConfig.stateTtl}) may be longer. Such a callback - a
 * step-up whose {@code iss}/{@code sub} can no longer be compared - is refused before
 * {@code onTokens} runs: nothing of it reaches the session, the session stays as it was and the
 * view forwards to its error target. It never becomes an ordinary login. The remembered step-ups
 * are {@link Serializable} and travel with the session.
 *
 * <p><strong>One clock.</strong> {@link #PENDING_TTL} and {@link #RETRY_INTERVAL} are judged with
 * the clock of this step-up on both sides: the waiting step-ups of a session remember the clock of
 * the step-up last begun in it, and the callback view reads the time from there. A clock that is
 * not {@link Serializable} is not carried over a serialisation of the session; after it the UTC
 * system clock takes its place until the next {@code begin}. All clocks of {@link Clock} itself
 * are serialisable.
 *
 * <p><strong>The class decides nothing.</strong> After the return the {@code AuthorizationListener}
 * evaluates the route again with the new facts; a provider that did not deliver what the route
 * asks for leads to the step-up route, not into the route.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class FederatedStepUp implements HasLogger {

  /** How long a started step-up waits for its callback. */
  public static final Duration PENDING_TTL = Duration.ofMinutes(10);

  /** The most step-ups that wait per session; the oldest is dropped for a new one. */
  public static final int MAX_PENDING = 4;

  /**
   * How long after a completed step-up a new step-up for the same return location is refused, so
   * that a provider that cannot meet the requirement does not send the browser round in a loop.
   */
  public static final Duration RETRY_INTERVAL = Duration.ofMinutes(1);

  /** The {@link VaadinSession} attribute that holds the waiting step-ups. */
  public static final String SESSION_ATTRIBUTE = FederatedStepUp.class.getName() + ".pending";

  /**
   * The prefix that marks the {@code nonce} of a step-up request. The flow returns the nonce with
   * the {@code state} ({@code CallbackResult.nonce()}), so the callback view recognises a step-up
   * whose waiting entry has expired or was dropped.
   */
  static final String NONCE_PREFIX = "jcustos-step-up.";

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final int NONCE_BYTES = 32;

  private final AuthorizationCodeFlow flow;
  private final Clock clock;
  /** The issuer whose sessions this step-up serves; empty for any. */
  private final Optional<String> issuer;

  /**
   * A step-up through {@code flow}, timed with the UTC system clock.
   *
   * @param flow the authorisation-code flow of the identity provider the session signed in at;
   *             non-null. Its state store must bind the {@code state} to the session, as
   *             {@link VaadinSessionStateStore} does, and its callback must return the
   *             {@code nonce} of the request ({@code CallbackResult.nonce()}), as
   *             {@code HttpAuthorizationCodeFlow} does
   */
  public FederatedStepUp(AuthorizationCodeFlow flow) {
    this(flow, Clock.systemUTC());
  }

  /**
   * A step-up through {@code flow} with its own clock.
   *
   * @param flow  see {@link #FederatedStepUp(AuthorizationCodeFlow)}
   * @param clock dates the step-up for {@link #PENDING_TTL} and {@link #RETRY_INTERVAL}, on the
   *              callback side as well; non-null. Pass a {@link Serializable} clock when sessions
   *              are serialised (every clock of {@link Clock} itself is)
   */
  public FederatedStepUp(AuthorizationCodeFlow flow, Clock clock) {
    this(flow, clock, Optional.empty());
  }

  private FederatedStepUp(AuthorizationCodeFlow flow, Clock clock, Optional<String> issuer) {
    this.flow = Objects.requireNonNull(flow, "flow");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.issuer = Objects.requireNonNull(issuer, "issuer");
  }

  /**
   * A copy that serves only sessions whose federated login came from {@code issuer} - the issuer
   * of this flow's identity provider.
   *
   * @param issuer the issuer, compared exactly with the session's {@code iss}; non-blank
   * @return the copy
   */
  public FederatedStepUp forIssuer(String issuer) {
    Objects.requireNonNull(issuer, "issuer");
    if (issuer.isBlank()) {
      throw new IllegalArgumentException("issuer must not be blank");
    }
    return new FederatedStepUp(flow, clock, Optional.of(issuer));
  }

  /**
   * Starts a step-up for the session bound to the current thread: builds the authorisation request
   * and remembers it with the session. Call it on the UI thread (with the session locked).
   *
   * @param params         the requested authentication - {@code acr_values}, {@code max_age},
   *                       {@code prompt} - and further parameters; its {@code resumeTarget} is
   *                       replaced by {@code returnLocation} and its {@code nonce} by a fresh
   *                       step-up nonce; non-null
   * @param returnLocation the route to return to after the step-up, relative to the application
   *                       and with its query string, as {@link Location#getPathWithQueryParameters()}
   *                       gives it; non-null
   * @return where the browser must go, or the reason why no step-up is offered
   */
  public Result<URI, String> begin(StartRequestParams params, String returnLocation) {
    Objects.requireNonNull(params, "params");
    Objects.requireNonNull(returnLocation, "returnLocation");
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Result.failure("no VaadinSession is bound to the thread");
    }
    if (params.prompt().contains(AuthorizationCodeFlow.Prompt.NONE)) {
      return Result.failure("prompt=none cannot step up a login");
    }
    Optional<String> location = checkedReturnLocation(returnLocation);
    if (location.isEmpty()) {
      return Result.failure("the return location is not a relative route of the application");
    }
    Optional<FederatedSubject> upstream = VaadinFederatedLogin.currentSubject();
    Optional<Object> subject = CurrentSubject.current();
    if (upstream.isEmpty() || subject.isEmpty()) {
      return Result.failure("the session holds no federated login with its subject");
    }
    if (issuer.isPresent() && !issuer.get().equals(upstream.get().issuer())) {
      return Result.failure("the session signed in at another identity provider");
    }
    Pending waiting = pending(session);
    waiting.useClock(clock);
    Instant now = clock.instant();
    if (waiting.recentlyCompleted(location.get(), now)) {
      return Result.failure("a step-up for this route completed less than "
          + RETRY_INTERVAL.toSeconds() + " seconds ago");
    }
    StartRequestParams request = new StartRequestParams(params.additionalScopes(),
        params.additionalParams(), Optional.of(newNonce()),
        Optional.of(URI.create(location.get())), params.acrValues(), params.maxAge(),
        params.prompt());
    AuthorizationCodeFlow.AuthorizationRequest started = flow.startRequest(request);
    waiting.add(started.stateKey(), new Entry(upstream.get().issuer(), upstream.get().subject(),
        CurrentSubject.subjectIdOf(subject.get()), location.get(), now), now);
    session.setAttribute(SESSION_ATTRIBUTE, waiting);
    logger().info("step-up/federated: the session is sent to its identity provider for a step-up "
        + "(acr_values={}, max_age={}, prompt={})", request.acrValues(),
        request.maxAge().map(Duration::toSeconds).map(String::valueOf).orElse("-"),
        request.promptParameter().orElse("-"));
    return Result.success(started.redirectTo());
  }

  /**
   * {@link #begin(StartRequestParams, String)} and, on success, sends the browser of {@code ui}
   * to the identity provider.
   *
   * @param ui             the UI whose browser leaves for the identity provider; non-null
   * @param params         see {@link #begin(StartRequestParams, String)}
   * @param returnLocation see {@link #begin(StartRequestParams, String)}
   * @return the address the browser was sent to, or the reason why no step-up is offered - then
   *     nothing happened
   */
  public Result<URI, String> redirect(UI ui, StartRequestParams params, String returnLocation) {
    Objects.requireNonNull(ui, "ui");
    Result<URI, String> started = begin(params, returnLocation);
    started.toOptional().ifPresent(uri -> ui.getPage().setLocation(uri));
    return started;
  }

  /**
   * Whether a step-up started by this class waits for the callback with {@code state} in the
   * current session. For diagnostics and tests; the callback view takes the step-up itself.
   *
   * @param state the {@code state} of the request
   * @return {@code true} while it waits and has not expired
   */
  public boolean isPending(String state) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null || state == null) {
      return false;
    }
    return session.getAttribute(SESSION_ATTRIBUTE) instanceof Pending waiting
        && waiting.peek(state, clock.instant()).isPresent();
  }

  // ---------------------------------------------------------------------------------------
  // callback side (AbstractOAuth2CallbackView)

  /**
   * Takes the step-up that waits for the callback with {@code state}, judged with the clock of
   * the session's step-ups; it is removed whether it has expired or not.
   */
  static Optional<Entry> take(VaadinSession session, String state) {
    if (session == null || state == null
        || !(session.getAttribute(SESSION_ATTRIBUTE) instanceof Pending waiting)) {
      return Optional.empty();
    }
    Optional<Entry> taken = waiting.take(state, waiting.now());
    session.setAttribute(SESSION_ATTRIBUTE, waiting);
    return taken;
  }

  /**
   * Records that the step-up for {@code location} completed, for {@link #RETRY_INTERVAL}, dated
   * with the clock of the session's step-ups.
   */
  static void completed(VaadinSession session, String location) {
    if (session == null) {
      return;
    }
    Pending waiting = pending(session);
    waiting.complete(location, waiting.now());
    session.setAttribute(SESSION_ATTRIBUTE, waiting);
  }

  /**
   * Whether {@code nonce} - the nonce the flow returned with the {@code state} of a callback - is
   * the nonce of a step-up request built by this class.
   */
  static boolean isStepUpNonce(Optional<String> nonce) {
    return nonce.filter(value -> value.startsWith(NONCE_PREFIX)).isPresent();
  }

  /**
   * A relative route of the application: no scheme, no authority, no leading slash, no
   * backslash, no control character, no {@code ..} segment, and a valid Vaadin {@link Location}.
   */
  static Optional<String> checkedReturnLocation(String returnLocation) {
    if (returnLocation.startsWith("/") || returnLocation.contains("\\")
        || returnLocation.contains("://") || returnLocation.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
      return Optional.empty();
    }
    try {
      Location location = new Location(returnLocation);
      if (location.getSegments().stream().anyMatch(segment -> segment.equals(".."))) {
        return Optional.empty();
      }
      String normalized = location.getPathWithQueryParameters();
      URI uri = URI.create(normalized);
      if (uri.isAbsolute() || uri.getRawAuthority() != null) {
        return Optional.empty();
      }
      return Optional.of(normalized);
    } catch (InvalidLocationException | IllegalArgumentException invalid) {
      return Optional.empty();
    }
  }

  private static Pending pending(VaadinSession session) {
    return session.getAttribute(SESSION_ATTRIBUTE) instanceof Pending waiting
        ? waiting
        : new Pending();
  }

  private static String newNonce() {
    byte[] bytes = new byte[NONCE_BYTES];
    RANDOM.nextBytes(bytes);
    return NONCE_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /**
   * One step-up that waits for its callback: the {@code iss}/{@code sub} the new ID token must
   * name, the subject id of the account, the route to return to and when it started.
   */
  record Entry(String issuer, String subject, String subjectId, String returnLocation,
               Instant startedAt) implements Serializable {

    FederatedSubject expected() {
      return new FederatedSubject(issuer, subject);
    }
  }

  /** The waiting and the recently completed step-ups of one session. */
  static final class Pending implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final LinkedHashMap<String, Entry> byState = new LinkedHashMap<>();
    private final LinkedHashMap<String, Instant> completedAt = new LinkedHashMap<>();
    /** The clock of the step-up last begun; not serialised (a clock need not be serialisable). */
    private transient Clock clock;
    /** The same clock when it is serialisable, so that it travels with the session. */
    private Clock serializableClock;

    void useClock(Clock stepUpClock) {
      clock = stepUpClock;
      serializableClock = stepUpClock instanceof Serializable ? stepUpClock : null;
    }

    /** The time on the clock of the session's step-ups; the UTC system clock without one. */
    Instant now() {
      if (clock != null) {
        return clock.instant();
      }
      return serializableClock != null ? serializableClock.instant() : Instant.now();
    }

    void add(String state, Entry entry, Instant now) {
      purge(now);
      byState.put(state, entry);
      while (byState.size() > MAX_PENDING) {
        Iterator<String> oldest = byState.keySet().iterator();
        oldest.next();
        oldest.remove();
      }
    }

    Optional<Entry> take(String state, Instant now) {
      Entry entry = byState.remove(state);
      purge(now);
      return Optional.ofNullable(entry).filter(found -> isAlive(found, now));
    }

    Optional<Entry> peek(String state, Instant now) {
      return Optional.ofNullable(byState.get(state)).filter(found -> isAlive(found, now));
    }

    void complete(String location, Instant now) {
      purge(now);
      completedAt.remove(location);
      completedAt.put(location, now);
      while (completedAt.size() > MAX_PENDING) {
        Iterator<String> oldest = completedAt.keySet().iterator();
        oldest.next();
        oldest.remove();
      }
    }

    boolean recentlyCompleted(String location, Instant now) {
      Instant at = completedAt.get(location);
      return at != null && !now.isAfter(at.plus(RETRY_INTERVAL)) && !now.isBefore(at);
    }

    private void purge(Instant now) {
      byState.values().removeIf(entry -> !isAlive(entry, now));
      completedAt.values().removeIf(at -> now.isAfter(at.plus(RETRY_INTERVAL)));
    }

    private static boolean isAlive(Entry entry, Instant now) {
      return !now.isAfter(entry.startedAt().plus(PENDING_TTL))
          && !now.isBefore(entry.startedAt().minus(PENDING_TTL));
    }
  }
}
