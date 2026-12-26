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
package eu.jsentinel.jcustos.credential.propagation.vaadin;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OidcAccessToken;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.propagation.oidc.cache.InMemoryTokenExchangeCache;
import eu.jsentinel.jcustos.propagation.oidc.strategy.JCustosPropagationException;
import eu.jsentinel.jcustos.propagation.oidc.strategy.TokenExchangeStrategy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * SL193 (CWE-613, CWE-672), acceptance test 5 of the finding, end to end and without mocks: a
 * credential with a five-minute expiry is bound with the real {@link VaadinSessionTokenCredentialStore}
 * into the real {@link VaadinSession} of a Browserless UI. A button of a view propagates a call
 * through the real {@link TokenExchangeStrategy} with a real {@link InMemoryTokenExchangeCache}
 * against a token endpoint on a loopback JDK {@link HttpServer} that counts its requests.
 *
 * <p>While the credential is valid, the first click exchanges it and the second is answered from
 * the cache. Once the clock has passed the credential's expiry, the click fails hard with
 * {@link JCustosPropagationException} ({@link TokenExchangeStrategy#SUBJECT_TOKEN_EXPIRED}), the
 * exchanged token is not forwarded from the cache, and the token endpoint is not asked again -
 * although the credential is still in the session. Up to 00.86.00 the exchanged token travelled on
 * for its whole hour.
 */
@DisplayName("SL193 - an expired credential in a Vaadin session is not propagated")
class VaadinSessionCredentialExpiryBrowserlessTest extends BrowserlessTest {

  private static final Instant START = Instant.parse("2026-12-26T10:00:00Z");
  private static final String CONTENT_TYPE = "Content-Type";
  private static final String BEARER_PREFIX = "Bearer ";
  private static final String FAILED = "failed";

  /** {@code @PropagateToken(strategy = "exchange", audience = "billing")}. */
  private static final OutboundCall BILLING_CALL =
      new OutboundCall("BillingClient", "charge", "billing", Map.of());

  private final AtomicInteger exchanges = new AtomicInteger();
  private final MutableClock clock = new MutableClock(START);
  private HttpServer server;
  private TokenExchangeStrategy strategy;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    System.setProperty("jcustos.dev", "true");
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/token", this::answer);
    server.start();
    URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
    strategy = new TokenExchangeStrategy(endpoint,
        new ClientAuthentication.ClientSecretPost("backend", SecretValue.ofString("s3cret")),
        HttpClient.newHttpClient(), new InMemoryTokenExchangeCache(clock, 0), clock);
  }

  @AfterEach
  void stop() {
    server.stop(0);
    System.clearProperty("jcustos.dev");
    JCustosServiceResolver.resetAll();
  }

  private void answer(HttpExchange exchange) throws IOException {
    exchange.getRequestBody().readAllBytes();
    byte[] body = ("{\"access_token\":\"EXCHANGED-" + exchanges.incrementAndGet()
        + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}").getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set(CONTENT_TYPE, MediaType.APPLICATION_JSON.mime());
    exchange.sendResponseHeaders(HttpStatus.OK.code(), body.length);
    try (OutputStream os = exchange.getResponseBody()) {
      os.write(body);
    }
  }

  @Test
  @DisplayName("bound in the session, exchanged once, served from the cache; past the expiry the call fails hard")
  void expiredSessionCredentialFailsHard() {
    TokenCredentialStore store = new VaadinSessionTokenCredentialStore();
    PropagatingView view = new PropagatingView(store, strategy);
    UI.getCurrent().add(view);

    // the credential an OIDC sign-in binds: valid for five minutes
    store.bind(new OidcAccessToken("subject-access-token", Optional.of(START.plusSeconds(300)),
        Optional.of("billing"), Optional.empty(), Optional.empty()));
    assertNotNull(VaadinSession.getCurrent().getAttribute(VaadinSessionTokenCredentialStore.ATTR_KEY),
        "the credential lives in the real Vaadin session");

    test(view.call).click();
    assertEquals(BEARER_PREFIX + "EXCHANGED-1", view.result.getText());
    clock.advance(Duration.ofSeconds(60));
    test(view.call).click();
    assertEquals(BEARER_PREFIX + "EXCHANGED-1", view.result.getText(), "answered from the cache");
    assertEquals(1, exchanges.get());

    clock.advance(Duration.ofSeconds(241)); // 301 s after START: the credential has expired
    test(view.call).click();
    assertEquals(FAILED, view.result.getText(), "the exchanged token is not forwarded any more");
    JCustosPropagationException failure =
        assertInstanceOf(JCustosPropagationException.class, view.failure);
    assertEquals(TokenExchangeStrategy.SUBJECT_TOKEN_EXPIRED, failure.getMessage());
    assertEquals(0, failure.httpStatus(), "no request was sent");
    assertEquals(1, exchanges.get(), "the token endpoint is not asked for an expired subject token");
    assertNotNull(VaadinSession.getCurrent().getAttribute(VaadinSessionTokenCredentialStore.ATTR_KEY),
        "the store keeps the credential; the strategy refuses it");
  }

  @Test
  @DisplayName("control: a renewed credential bound into the same session is exchanged again")
  void renewedCredentialIsExchanged() {
    TokenCredentialStore store = new VaadinSessionTokenCredentialStore();
    PropagatingView view = new PropagatingView(store, strategy);
    UI.getCurrent().add(view);
    store.bind(new OidcAccessToken("subject-access-token", Optional.of(START.plusSeconds(300)),
        Optional.of("billing"), Optional.empty(), Optional.empty()));
    test(view.call).click();
    clock.advance(Duration.ofSeconds(301));

    store.bind(new OidcAccessToken("renewed-access-token", Optional.of(clock.instant().plusSeconds(300)),
        Optional.of("billing"), Optional.empty(), Optional.empty()));
    test(view.call).click();
    assertNull(view.failure);
    assertEquals(BEARER_PREFIX + "EXCHANGED-2", view.result.getText());
    assertEquals(2, exchanges.get());
  }

  /** A view whose button makes the propagated call, as an application's service client would. */
  static final class PropagatingView extends Div {
    final Button call = new Button("charge");
    final Span result = new Span();
    RuntimeException failure;

    PropagatingView(TokenCredentialStore store, TokenExchangeStrategy strategy) {
      add(call, result);
      call.addClickListener(click -> {
        failure = null;
        try {
          result.setText(strategy.resolve(BILLING_CALL, store.current())
              .map(HeaderValue::value).orElse(""));
        } catch (JCustosPropagationException refused) {
          failure = refused;
          result.setText(FAILED);
        }
      });
    }
  }

  /** A clock the test moves forward. */
  private static final class MutableClock extends Clock {
    private volatile Instant now;

    MutableClock(Instant now) {
      this.now = now;
    }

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
}
