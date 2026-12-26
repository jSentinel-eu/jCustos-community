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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.IntrospectionResult;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.api.PkceVerifier;
import eu.jsentinel.jcustos.oauth2.api.TokenResponse;
import eu.jsentinel.jcustos.oauth2.api.TokenTypeHint;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL190 and SL194 through the real clients of this module: a JDK {@link HttpServer} on loopback
 * plays the token and introspection endpoint, a real {@link JdkInMemoryStateStore} holds the
 * state. Foreign {@code error} values reach {@link OAuth2Error#code()}, {@code message()} and
 * {@code toString()} only in the RFC 6749 §5.2 grammar and bounded; the request and introspection
 * records print neither state, nonce and code challenge nor user name, client id and token id.
 * Synthetic values only, no mocks.
 */
@DisplayName("SL190/SL194 — foreign error values and masked records through the real clients")
class OAuth2ForeignValueToStringTest {

  private static final Instant NOW = Instant.parse("2026-12-26T12:00:00Z");
  private static final Pattern PROTOCOL_CODE =
      Pattern.compile("^oauth2/protocol-error:[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,64}$");
  private static final String FORGED = "FORGED 2026-12-22T10:00:01Z WARN audit AccountLocked";

  private HttpServer server;
  private URI tokenEndpoint;
  private URI introspectEndpoint;
  private volatile HttpStatus tokenStatus = HttpStatus.BAD_REQUEST;
  private volatile String tokenBody = "{}";

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/token", exchange -> respond(exchange, tokenStatus, tokenBody));
    server.createContext("/introspect", exchange -> respond(exchange, HttpStatus.OK,
        "{\"active\":true,\"scope\":\"read write\",\"client_id\":\"client-synthetic-77\","
            + "\"username\":\"jane.synthetic\",\"exp\":1798286400,\"jti\":\"jti-synthetic-42\","
            + "\"iss\":\"https://op.example\"}"));
    server.start();
    String base = "http://127.0.0.1:" + server.getAddress().getPort();
    tokenEndpoint = URI.create(base + "/token");
    introspectEndpoint = URI.create(base + "/introspect");
    System.setProperty("jcustos.dev", "true");
  }

  @AfterEach
  void stop() {
    server.stop(0);
    System.clearProperty("jcustos.dev");
  }

  private static void respond(HttpExchange exchange, HttpStatus status, String body)
      throws IOException {
    exchange.getRequestBody().readAllBytes();
    byte[] out = body.getBytes(StandardCharsets.UTF_8);
    exchange.sendResponseHeaders(status.code(), out.length);
    try (OutputStream os = exchange.getResponseBody()) {
      os.write(out);
    }
  }

  private HttpTokenEndpointClient tokenClient() {
    return new HttpTokenEndpointClient(tokenEndpoint, new ClientAuthentication.NoneAuthentication("rp"),
        HttpClient.newHttpClient(), () -> NOW);
  }

  private OAuth2Error exchangeFailure() {
    Result<TokenResponse, OAuth2Error> r = tokenClient().exchangeCode("code-synthetic",
        URI.create("https://app.example/cb"), PkceVerifier.generate());
    return r.fold(ok -> {
      throw new AssertionError("expected a failure, got " + ok);
    }, e -> e);
  }

  private static void assertSingleLine(String text) {
    assertFalse(text.contains("\r") || text.contains("\n"), "line break in: " + text);
  }

  @Test
  @DisplayName("(a) a token-endpoint error with CR/LF becomes invalid_error_code")
  void protocolErrorWithLineBreakIsNormalised() {
    tokenBody = "{\"error\":\"invalid_grant\\r\\n" + FORGED + "\"}";

    OAuth2Error error = exchangeFailure();

    OAuth2Error.ProtocolError protocol = assertInstanceOf(OAuth2Error.ProtocolError.class, error);
    assertTrue(PROTOCOL_CODE.matcher(protocol.code()).matches(), protocol.code());
    assertEquals("oauth2/protocol-error:" + OAuth2Error.INVALID_ERROR_CODE, protocol.code());
    assertSingleLine(protocol.message());
    assertSingleLine(protocol.toString());
    assertFalse(protocol.toString().contains("FORGED"), protocol.toString());
  }

  @Test
  @DisplayName("(b) a token-endpoint error of 100 000 characters yields a bounded code")
  void overlongProtocolErrorIsBounded() {
    tokenBody = "{\"error\":\"" + "x".repeat(100_000) + "\"}";

    OAuth2Error error = exchangeFailure();

    OAuth2Error.ProtocolError protocol = assertInstanceOf(OAuth2Error.ProtocolError.class, error);
    assertTrue(protocol.code().length() <= "oauth2/protocol-error:".length()
        + OAuth2Error.MAX_ERROR_CODE_LENGTH, "code too long: " + protocol.code().length());
    assertTrue(protocol.message().length() < 200, "message too long");
    assertTrue(protocol.toString().length() < 200, "toString too long");
  }

  @Test
  @DisplayName("(c) a standard token-endpoint error is kept unchanged")
  void standardProtocolErrorIsKept() {
    tokenBody = "{\"error\":\"invalid_grant\"}";

    OAuth2Error error = exchangeFailure();

    assertEquals("oauth2/protocol-error:invalid_grant", error.code());
    assertEquals("invalid_grant",
        assertInstanceOf(OAuth2Error.ProtocolError.class, error).oauthError());
  }

  private HttpAuthorizationCodeFlow flow(JdkInMemoryStateStore store) {
    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication("rp"),
        Optional.of(URI.create("https://idp.example:8443/authorize")),
        tokenEndpoint,
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10));
    return new HttpAuthorizationCodeFlow(config, tokenClient(), store, () -> NOW);
  }

  private static OAuth2Error callbackFailure(HttpAuthorizationCodeFlow flow, String errorValue) {
    AuthorizationCodeFlow.CallbackParams params = AuthorizationCodeFlow.CallbackParams
        .fromMultiValued(Map.of("state", List.of("x"), "error", List.of(errorValue)))
        .getOrThrow();
    Result<CallbackResult, OAuth2Error> r = flow.handleCallback(params);
    return r.fold(ok -> {
      throw new AssertionError("expected a failure, got " + ok);
    }, e -> e);
  }

  @Test
  @DisplayName("(d) an anonymous callback error with CR/LF and 5000 characters is normalised")
  void forgedCallbackErrorIsNormalised() {
    HttpAuthorizationCodeFlow flow = flow(new JdkInMemoryStateStore(100, () -> NOW));

    OAuth2Error forged = callbackFailure(flow,
        "access_denied\r\n" + FORGED + "y".repeat(5000));

    OAuth2Error.AuthorizationDenied denied =
        assertInstanceOf(OAuth2Error.AuthorizationDenied.class, forged);
    assertSingleLine(denied.toString());
    assertTrue(denied.toString().length() < 200, "toString too long: " + denied.toString().length());
    assertEquals(OAuth2Error.INVALID_ERROR_CODE, denied.oauthError());

    OAuth2Error plain = callbackFailure(flow, "access_denied");
    assertEquals("access_denied",
        assertInstanceOf(OAuth2Error.AuthorizationDenied.class, plain).oauthError());
    assertEquals("AuthorizationDenied[oauthError=access_denied]", plain.toString());
  }

  @Test
  @DisplayName("SL194: toString() of a started request holds neither state nor nonce nor code challenge")
  void authorizationRequestToStringMasksTheQuery() {
    JdkInMemoryStateStore store = new JdkInMemoryStateStore(100, () -> NOW);
    String nonce = "NONCE-synthetic-0123456789";
    AuthorizationCodeFlow.AuthorizationRequest request = flow(store).startRequest(
        new AuthorizationCodeFlow.StartRequestParams(Set.of(), Map.of(), Optional.of(nonce),
            Optional.empty()));
    assertTrue(request.redirectTo().getRawQuery().contains("code_challenge="),
        "precondition: the URL carries the challenge");

    String text = request.toString();

    assertFalse(text.contains(request.stateKey()), "state leaked: " + text);
    assertFalse(text.contains(nonce), "nonce leaked: " + text);
    assertFalse(text.contains("code_challenge="), "challenge leaked: " + text);
    assertEquals("AuthorizationRequest[redirectTo=https://idp.example:8443/authorize, stateKey=***]",
        text);
  }

  @Test
  @DisplayName("SL194: toString() of a real introspection holds no user name, client id or jti")
  void introspectionToStringMasksTheHolder() {
    IntrospectionResult result = new HttpIntrospectionClient(HttpClient.newHttpClient(),
        introspectEndpoint, new ClientAuthentication.NoneAuthentication("rs"))
        .introspect("token-synthetic", TokenTypeHint.ACCESS_TOKEN)
        .toOptional().orElseThrow();
    assertEquals(Optional.of("jane.synthetic"), result.username(), "precondition: parsed");

    String text = result.toString();

    for (String value : List.of("jane.synthetic", "client-synthetic-77", "jti-synthetic-42")) {
      assertFalse(text.contains(value), "value leaked: " + text);
    }
    assertTrue(text.contains("active=true"), text);
    assertTrue(text.contains("scopes=2"), text);
  }
}
