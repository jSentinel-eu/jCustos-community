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
package eu.jsentinel.jcustos.demo.restclient;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinRequest;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendConfig;
import eu.jsentinel.jcustos.demo.restclient.backend.HttpDemoBackendClient;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Test support for SB34: a JDK {@link HttpServer} on loopback that stands in for
 * {@code demo-rest}, records the {@code X-Forwarded-For} lines of every request and answers
 * each one with a fixed status - plus a browser request bound to the current thread the way
 * Vaadin binds one while it handles a request.
 */
public final class RecordingBackend implements AutoCloseable {

  private final HttpServer server;
  private final List<List<String>> forwardedPerRequest = new CopyOnWriteArrayList<>();
  private final List<String> paths = new CopyOnWriteArrayList<>();

  private RecordingBackend(HttpServer server) {
    this.server = server;
  }

  /**
   * Starts a backend that answers every {@code /api} request with {@code status}.
   *
   * @param status the status of every answer
   * @return the started backend
   * @throws IOException when the server cannot bind
   */
  public static RecordingBackend start(HttpStatus status) throws IOException {
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    RecordingBackend backend = new RecordingBackend(server);
    server.createContext(DemoEndpoints.API_PREFIX, exchange -> {
      List<String> lines = exchange.getRequestHeaders()
          .get(TrustedProxyClientAddressResolver.X_FORWARDED_FOR);
      backend.paths.add(exchange.getRequestURI().getPath());
      backend.forwardedPerRequest.add(lines == null ? List.of() : List.copyOf(lines));
      exchange.getRequestBody().readAllBytes();
      exchange.sendResponseHeaders(status.code(), -1);
      exchange.close();
    });
    server.start();
    return backend;
  }

  /** @return a real client against this backend */
  public HttpDemoBackendClient client() {
    return new HttpDemoBackendClient(new BackendConfig(
        "http://127.0.0.1:" + server.getAddress().getPort(),
        Duration.ofSeconds(2), Duration.ofSeconds(5)));
  }

  /** @return the {@code X-Forwarded-For} lines of each request, in arrival order */
  public List<List<String>> forwardedPerRequest() {
    return List.copyOf(forwardedPerRequest);
  }

  /** @return the path of each request, in arrival order */
  public List<String> paths() {
    return List.copyOf(paths);
  }

  @Override
  public void close() {
    server.stop(0);
  }

  /**
   * Binds a browser request to the current thread as {@link VaadinRequest#getCurrent()}. The
   * request is a JDK dynamic proxy that answers the peer address and the given headers; every
   * other method returns {@code null}, {@code false} or zero.
   *
   * <p>{@link CurrentInstance} holds the request only through a weak reference, so the caller
   * must keep the returned request reachable until the code under test has run; otherwise a
   * garbage collection in between unbinds it.
   *
   * @param remoteAddress the connection peer
   * @param headers       header lines the browser sent
   * @return the bound request, to be kept reachable by the caller
   */
  public static VaadinRequest bindBrowserRequest(String remoteAddress, Map<String, List<String>> headers) {
    VaadinRequest request = (VaadinRequest) Proxy.newProxyInstance(
        RecordingBackend.class.getClassLoader(), new Class<?>[] {VaadinRequest.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "getRemoteAddr" -> remoteAddress;
          case "getHeader" -> headers.getOrDefault((String) args[0], List.of()).stream()
              .findFirst().orElse(null);
          case "getHeaders" -> Collections.enumeration(
              headers.getOrDefault((String) args[0], List.of()));
          case "getHeaderNames" -> Collections.enumeration(headers.keySet());
          case "toString" -> "browser request from " + remoteAddress;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          default -> defaultValue(method.getReturnType());
        });
    CurrentInstance.set(VaadinRequest.class, request);
    return request;
  }

  private static Object defaultValue(Class<?> type) {
    if (!type.isPrimitive() || type == void.class) {
      return null;
    }
    if (type == boolean.class) {
      return false;
    }
    if (type == char.class) {
      return '\0';
    }
    if (type == long.class) {
      return 0L;
    }
    if (type == float.class) {
      return 0f;
    }
    if (type == double.class) {
      return 0d;
    }
    if (type == byte.class) {
      return (byte) 0;
    }
    if (type == short.class) {
      return (short) 0;
    }
    return 0;
  }
}
