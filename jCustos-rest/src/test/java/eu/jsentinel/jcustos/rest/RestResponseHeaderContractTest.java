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
package eu.jsentinel.jcustos.rest;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER48 (CWE-693): {@link RestResponse#header(String, String)} used to be a default method that
 * did nothing, so an adapter that did not override it answered a step-up with a bare
 * {@code 401} - no RFC 7235 {@code WWW-Authenticate} challenge, no sign on the server. Since
 * 00.87.00 the method is abstract: an adapter without it no longer compiles, and an adapter
 * compiled against an older version fails with {@link AbstractMethodError} instead of
 * answering without the challenge.
 * <p>
 * The adapter "compiled against an older version" is generated here with the class-file API:
 * a real class that implements {@link RestResponse} with {@code status} and {@code body} only,
 * exactly the bytecode such an adapter has. A real JDK {@link HttpServer} on loopback shows that
 * an adapter which writes headers delivers the challenge to the client.
 */
@DisplayName("RestResponse.header is part of the contract (ER48)")
class RestResponseHeaderContractTest {

  private static final String STEP_UP_PATH = "/api/step-up";
  private static final String UNAUTHENTICATED_PATH = "/api/unauthenticated";

  private final HttpClient client = HttpClient.newHttpClient();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(STEP_UP_PATH, exchange -> answer(exchange,
        new AuthorizationDecision.StepUpRequired("fresh proof required", "MFA")));
    server.createContext(UNAUTHENTICATED_PATH, exchange -> answer(exchange,
        new AuthorizationDecision.Unauthenticated("no credential")));
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  @Test
  @DisplayName("header(String, String) is abstract, not a default method")
  void header_isAbstract() throws NoSuchMethodException {
    Method header = RestResponse.class.getMethod("header", String.class, String.class);

    assertFalse(header.isDefault(), "a default would let an adapter drop every header silently");
    assertTrue(Modifier.isAbstract(header.getModifiers()));
  }

  @Test
  @DisplayName("an adapter compiled without header fails at a step-up instead of answering a bare 401")
  void legacyAdapter_stepUp_failsClosed() throws ReflectiveOperationException {
    RestResponse legacy = LegacyAdapter.create();
    HttpStatusDecisionMapper mapper = new HttpStatusDecisionMapper();

    assertThrows(AbstractMethodError.class, () -> mapper.apply(
        new AuthorizationDecision.StepUpRequired("fresh proof required", "MFA"), legacy));
  }

  @Test
  @DisplayName("an adapter compiled without header fails at an unauthenticated request instead of dropping the Bearer challenge")
  void legacyAdapter_unauthenticated_failsClosed() throws ReflectiveOperationException {
    RestResponse legacy = LegacyAdapter.create();
    HttpStatusDecisionMapper mapper = new HttpStatusDecisionMapper();

    assertThrows(AbstractMethodError.class, () -> mapper.apply(
        new AuthorizationDecision.Unauthenticated("no credential"), legacy));
  }

  @Test
  @DisplayName("an adapter compiled without header still passes a granted request, which writes no header")
  void legacyAdapter_granted_passes() throws ReflectiveOperationException {
    RestResponse legacy = LegacyAdapter.create();

    assertTrue(new HttpStatusDecisionMapper().apply(new AuthorizationDecision.Granted(), legacy));
  }

  @Test
  @DisplayName("over HTTP a step-up 401 carries the WWW-Authenticate StepUp challenge")
  void stepUp_overHttp_carriesChallenge() throws Exception {
    HttpResponse<String> response = client.send(
        HttpRequest.newBuilder(URI.create(base + STEP_UP_PATH)).GET().build(),
        HttpResponse.BodyHandlers.ofString());

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertEquals("StepUp method=\"MFA\"",
        response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(null));
  }

  @Test
  @DisplayName("over HTTP an unauthenticated 401 carries the WWW-Authenticate Bearer challenge")
  void unauthenticated_overHttp_carriesChallenge() throws Exception {
    HttpResponse<String> response = client.send(
        HttpRequest.newBuilder(URI.create(base + UNAUTHENTICATED_PATH)).GET().build(),
        HttpResponse.BodyHandlers.ofString());

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertEquals(HttpStatusDecisionMapper.BEARER_CHALLENGE,
        response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(null));
  }

  private static void answer(HttpExchange exchange, AuthorizationDecision decision)
      throws IOException {
    try (exchange) {
      ExchangeResponse response = new ExchangeResponse();
      new HttpStatusDecisionMapper().apply(decision, response);
      response.writeTo(exchange);
    }
  }

  /** The adapter of an application: buffers status and headers, then writes them. */
  private static final class ExchangeResponse implements RestResponse {
    private final Map<String, String> headers = new LinkedHashMap<>();
    private int status = HttpStatus.OK.code();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      // the status and the challenge are what this test looks at
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      exchange.sendResponseHeaders(status, -1);
    }
  }

  /**
   * The bytecode of an adapter compiled against 00.86.00 or earlier: it implements
   * {@link RestResponse} with {@code status(int)} and {@code body(String)} only and relied on
   * the former default of {@code header}.
   */
  private static final class LegacyAdapter {

    private static final ClassDesc SELF =
        ClassDesc.of(RestResponse.class.getPackageName() + ".LegacyHeaderlessRestResponse");
    private static final Class<?> TYPE = define();

    private LegacyAdapter() {
    }

    static RestResponse create() throws ReflectiveOperationException {
      return (RestResponse) TYPE.getConstructor().newInstance();
    }

    private static Class<?> define() {
      byte[] bytes = ClassFile.of().build(SELF, type -> type
          .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_FINAL)
          .withInterfaceSymbols(ClassDesc.of(RestResponse.class.getName()))
          .withField("status", ConstantDescs.CD_int, ClassFile.ACC_PUBLIC)
          .withMethodBody(ConstantDescs.INIT_NAME, ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC,
              code -> code.aload(0)
                  .invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME,
                      ConstantDescs.MTD_void)
                  .return_())
          .withMethodBody("status", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_int),
              ClassFile.ACC_PUBLIC,
              code -> code.aload(0).iload(1).putfield(SELF, "status", ConstantDescs.CD_int)
                  .return_())
          .withMethodBody("body", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String),
              ClassFile.ACC_PUBLIC, code -> code.return_()));
      try {
        return MethodHandles.lookup().defineClass(bytes);
      } catch (IllegalAccessException e) {
        throw new IllegalStateException("cannot define the legacy adapter", e);
      }
    }
  }
}
