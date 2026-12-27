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
package eu.jsentinel.jcustos.identity.oidc.vaadin;

/*-
 * #%L
 * jCustos identity OIDC — Vaadin adapter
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

import com.vaadin.browserless.mocks.MockRequest;
import com.vaadin.browserless.mocks.MockResponse;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletRequest;
import com.vaadin.flow.server.VaadinServletResponse;
import eu.jsentinel.jcustos.oauth2.api.StateEntry;
import eu.jsentinel.jcustos.oauth2.vaadin.VaadinCallbackBinding;
import eu.jsentinel.jcustos.oauth2.vaadin.VaadinSessionStateStore;
import eu.jsentinel.jcustos.oauth2.api.StateStore;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletRequestWrapper;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.ServletResponseWrapper;
import jakarta.servlet.http.Cookie;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * SL220 test support: what a browser does with the binding cookie. Browserless tests run every
 * step on the same mock request and response, and nothing carries a {@code Set-Cookie} of the
 * response into the next request. This jar does - for the {@code __Host-JCustosOAuth2State}
 * cookie only, replacing an earlier one as a browser does, and dropping it on {@code Max-Age=0}.
 * It decorates the real {@link VaadinSessionStateStore}; no behaviour of jCustos is replaced.
 */
final class BrowserCookieJar implements StateStore {

  private final StateStore delegate;

  BrowserCookieJar(StateStore delegate) {
    this.delegate = Objects.requireNonNull(delegate, "delegate");
  }

  /** The real store, with the browser's handling of the binding cookie after each bind. */
  static BrowserCookieJar around(VaadinSessionStateStore store) {
    return new BrowserCookieJar(store);
  }

  @Override
  public void bind(String stateKey, StateEntry entry, Duration ttl) {
    delegate.bind(stateKey, entry, ttl);
    carryOver();
  }

  @Override
  public Optional<StateEntry> consume(String stateKey) {
    return delegate.consume(stateKey);
  }

  @Override
  public void clear() {
    delegate.clear();
  }

  /** Moves the binding cookies the response set into the current request, as a browser would. */
  static void carryOver() {
    MockResponse response = mockResponse();
    MockRequest request = mockRequest();
    List<Cookie> set = new ArrayList<>();
    for (Cookie cookie : response.getCookies()) {
      if (VaadinCallbackBinding.COOKIE_NAME.equals(cookie.getName())) {
        set.add(cookie);
      }
    }
    if (set.isEmpty()) {
      return;
    }
    response.getCookies().removeAll(set);
    Cookie last = set.getLast();
    List<Cookie> kept = new ArrayList<>();
    if (request.getCookiesInt() != null) {
      for (Cookie cookie : request.getCookiesInt()) {
        if (!VaadinCallbackBinding.COOKIE_NAME.equals(cookie.getName())) {
          kept.add(cookie);
        }
      }
    }
    if (last.getMaxAge() != 0) {
      kept.add(new Cookie(last.getName(), last.getValue()));
    }
    request.setCookiesInt(kept.toArray(Cookie[]::new));
  }

  /** Puts {@code cookie} on the current request as one more cookie (a planted or second one). */
  static void send(Cookie cookie) {
    mockRequest().addCookie(cookie);
  }

  /** Removes every binding cookie from the current request (the browser lacks the cookie). */
  static void forget() {
    MockRequest request = mockRequest();
    if (request.getCookiesInt() == null) {
      return;
    }
    List<Cookie> kept = new ArrayList<>();
    for (Cookie cookie : request.getCookiesInt()) {
      if (!VaadinCallbackBinding.COOKIE_NAME.equals(cookie.getName())) {
        kept.add(cookie);
      }
    }
    request.setCookiesInt(kept.toArray(Cookie[]::new));
  }

  /** @return the binding cookies the current response set, in order */
  static List<Cookie> setOnResponse() {
    List<Cookie> set = new ArrayList<>();
    for (Cookie cookie : mockResponse().getCookies()) {
      if (VaadinCallbackBinding.COOKIE_NAME.equals(cookie.getName())) {
        set.add(cookie);
      }
    }
    return set;
  }

  /** @return the binding cookies the current request carries */
  static List<Cookie> sentWithRequest() {
    Cookie[] cookies = mockRequest().getCookiesInt();
    List<Cookie> sent = new ArrayList<>();
    if (cookies != null) {
      for (Cookie cookie : cookies) {
        if (VaadinCallbackBinding.COOKIE_NAME.equals(cookie.getName())) {
          sent.add(cookie);
        }
      }
    }
    return sent;
  }

  private static MockRequest mockRequest() {
    ServletRequest request = ((VaadinServletRequest) VaadinService.getCurrentRequest()).getRequest();
    while (!(request instanceof MockRequest) && request instanceof ServletRequestWrapper wrapper) {
      request = wrapper.getRequest();
    }
    return (MockRequest) request;
  }

  private static MockResponse mockResponse() {
    ServletResponse response =
        ((VaadinServletResponse) VaadinService.getCurrentResponse()).getResponse();
    while (!(response instanceof MockResponse) && response instanceof ServletResponseWrapper wrapper) {
      response = wrapper.getResponse();
    }
    return (MockResponse) response;
  }
}
