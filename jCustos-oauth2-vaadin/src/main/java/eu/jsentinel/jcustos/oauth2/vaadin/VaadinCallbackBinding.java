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
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinResponse;
import com.vaadin.flow.server.VaadinService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import jakarta.servlet.http.Cookie;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.Objects;

/**
 * Binds the OAuth2 {@code state} of a Vaadin login to the browser that started it (SL220,
 * CWE-352, CWE-565) - the Vaadin counterpart of {@code CallbackStateBinding} in
 * {@code jCustos-oauth2-rest}.
 *
 * <p>The pending {@code state} lives in the {@code VaadinSession}, and the session follows the
 * session cookie of the container. A sibling subdomain, or a network attacker against a host
 * without HSTS preload, can plant that cookie for the parent domain - the attacker's own session
 * with the attacker's own pending {@code state} - and send the victim to the callback: the login
 * completes, and the victim works in the attacker's account (login CSRF). The rotation of the
 * session id after the login (JS-SEC-146) does not prevent that.
 *
 * <p>When the login starts, {@link #bind(String, Duration)} writes the cookie
 * {@value #COOKIE_NAME} with the base64url-encoded SHA-256 hash of the {@code state} and the
 * attributes {@code Path=/; Secure; HttpOnly; SameSite=Lax} and no {@code Domain}; the
 * {@code __Host-} prefix makes the browser refuse the same cookie from a sibling subdomain.
 * {@link VaadinSessionStateStore} does so on every {@code bind}, so the standard wiring needs no
 * code (decision SL220-D1). The callback ({@link AbstractOAuth2CallbackView}) accepts the
 * {@code state} only when {@link #matches(String)} finds exactly one such cookie whose value
 * equals the hash of the {@code state} (constant-time comparison), and {@link #clear()} deletes
 * the cookie after the login.
 *
 * <p>An application that keeps the {@code state} in a {@code StateStore} of its own calls
 * {@link #bind(String, Duration)} with the state key of {@code startRequest(..)} itself. A login
 * started without an HTTP response - a pure WebSocket transport - cannot set the cookie; the
 * attempt is logged as {@value #LOG_BINDING_UNAVAILABLE} and the callback fails closed. Over
 * plain HTTP on another host than {@code localhost} the browser discards the {@code Secure}
 * cookie as well.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class VaadinCallbackBinding {

  /** Prefix that pins the cookie to the origin (the rule of {@code CallbackStateBinding}). */
  public static final String HOST_COOKIE_PREFIX = "__Host-";
  /** Name of the binding cookie; the same name the REST adapter uses. */
  public static final String COOKIE_NAME = HOST_COOKIE_PREFIX + "JCustosOAuth2State";
  /** Log code of a callback whose {@code state} is not bound to the browser. */
  public static final String LOG_STATE_UNBOUND = "oauth2/state-unbound";
  /** Log code of a login start that has no response to carry the cookie. */
  public static final String LOG_BINDING_UNAVAILABLE = "oauth2/state-binding-unavailable";

  static final String COOKIE_PATH = "/";
  static final String SAME_SITE_ATTRIBUTE = "SameSite";
  static final String SAME_SITE_LAX = "Lax";
  private static final String DIGEST = "SHA-256";

  private VaadinCallbackBinding() {
    throw new AssertionError("no instances");
  }

  /**
   * Writes the binding cookie for {@code state} to the current Vaadin response.
   *
   * @param state the state key of {@code startRequest(..)}; non-null
   * @param ttl   the lifetime of the pending state, the cookie's {@code Max-Age}; non-null
   * @return {@code true} when the cookie was written; {@code false} without a current response
   *     (logged as {@value #LOG_BINDING_UNAVAILABLE}) - the callback of this state then fails
   *     closed
   */
  public static boolean bind(String state, Duration ttl) {
    Objects.requireNonNull(state, "state");
    Objects.requireNonNull(ttl, "ttl");
    VaadinResponse response = VaadinService.getCurrentResponse();
    if (response == null) {
      HasLogger.staticLogger().warn("{}: no HTTP response to carry the binding cookie; the "
          + "callback of this login will be refused", LOG_BINDING_UNAVAILABLE);
      return false;
    }
    response.addCookie(cookie(valueOf(state), (int) Math.min(Integer.MAX_VALUE,
        Math.max(1L, ttl.toSeconds()))));
    return true;
  }

  /**
   * Whether the current Vaadin request carries the binding cookie of {@code state}: exactly one
   * cookie named {@value #COOKIE_NAME} whose value equals the hash of {@code state}. Two such
   * cookies never match - with two candidates the binding would be whichever one an attacker
   * planted first.
   *
   * @param state the {@code state} parameter of the callback; non-null
   * @return {@code true} only for a request bound to this {@code state}
   */
  public static boolean matches(String state) {
    Objects.requireNonNull(state, "state");
    VaadinRequest request = VaadinService.getCurrentRequest();
    Cookie[] cookies = request == null ? null : request.getCookies();
    if (cookies == null) {
      return false;
    }
    Cookie found = null;
    for (Cookie cookie : cookies) {
      if (cookie != null && COOKIE_NAME.equals(cookie.getName())) {
        if (found != null) {
          return false;
        }
        found = cookie;
      }
    }
    if (found == null || found.getValue() == null) {
      return false;
    }
    return MessageDigest.isEqual(valueOf(state).getBytes(StandardCharsets.US_ASCII),
        found.getValue().getBytes(StandardCharsets.US_ASCII));
  }

  /** Deletes the binding cookie in the current Vaadin response ({@code Max-Age=0}), if any. */
  public static void clear() {
    VaadinResponse response = VaadinService.getCurrentResponse();
    if (response != null) {
      response.addCookie(cookie("", 0));
    }
  }

  /** @return the cookie value for {@code state}: base64url (no padding) of its SHA-256 hash */
  static String valueOf(String state) {
    try {
      byte[] hash = MessageDigest.getInstance(DIGEST).digest(state.getBytes(StandardCharsets.UTF_8));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    } catch (NoSuchAlgorithmException missing) {
      throw new IllegalStateException(DIGEST + " is not available", missing);
    }
  }

  private static Cookie cookie(String value, int maxAgeSeconds) {
    Cookie cookie = new Cookie(COOKIE_NAME, value);
    cookie.setPath(COOKIE_PATH);
    cookie.setSecure(true);
    cookie.setHttpOnly(true);
    cookie.setMaxAge(maxAgeSeconds);
    cookie.setAttribute(SAME_SITE_ATTRIBUTE, SAME_SITE_LAX);
    return cookie;
  }
}
