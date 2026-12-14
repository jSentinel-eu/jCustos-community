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
package eu.jsentinel.jcustos.webauthn.rest;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.rest.BodyRestRequest;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestHeaderLines;
import eu.jsentinel.jcustos.rest.RestResponse;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * A real JDK {@link HttpServer} on the loopback interface whose router hands every request
 * below a prefix to one {@link RestHandler}, the way an application mounts a REST handler:
 * headers joined by {@link RestHeaderLines} (a repeated single-value header is refused before
 * the handler runs), the body as bytes, the peer as the remote address.
 */
final class LoopbackServer implements AutoCloseable {

  private final HttpServer server;
  private final String base;

  /** Routes below {@code prefix} to {@code handler}, everything else too (the handler decides). */
  LoopbackServer(RestHandler handler) throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/", exchange -> route(exchange, handler));
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  URI uri(String path) {
    return URI.create(base + path);
  }

  @Override
  public void close() {
    server.stop(0);
  }

  private static void route(HttpExchange exchange, RestHandler handler) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      Map<String, List<String>> lines = exchange.getRequestHeaders();
      if (RestHeaderLines.rejectDuplicates(lines, response)) {
        response.writeTo(exchange);
        return;
      }
      byte[] body;
      try (InputStream in = exchange.getRequestBody()) {
        body = in.readAllBytes();
      }
      handler.handle(new ExchangeRequest(exchange, lines, body), response);
      response.writeTo(exchange);
    }
  }

  /** The request as a transport adapter builds it. */
  private record ExchangeRequest(HttpExchange exchange, Map<String, List<String>> lines,
                                 byte[] body) implements BodyRestRequest {

    @Override
    public byte[] bodyBytes() {
      return body.clone();
    }

    @Override
    public String method() {
      return exchange.getRequestMethod();
    }

    @Override
    public String path() {
      return exchange.getRequestURI().getPath();
    }

    @Override
    public Map<String, String> headers() {
      return RestHeaderLines.joined(lines);
    }

    @Override
    public List<String> headerValues(String name) {
      return RestHeaderLines.values(lines, name);
    }

    @Override
    public Map<String, String> queryParameters() {
      Map<String, String> single = new LinkedHashMap<>();
      queryParameterValues().forEach((name, values) -> single.put(name, values.getFirst()));
      return single;
    }

    /** Every value of every query parameter, URL-decoded, in wire order. */
    @Override
    public Map<String, List<String>> queryParameterValues() {
      String query = exchange.getRequestURI().getRawQuery();
      Map<String, List<String>> values = new LinkedHashMap<>();
      if (query == null || query.isEmpty()) {
        return values;
      }
      for (String pair : query.split("&")) {
        int equals = pair.indexOf('=');
        String name = URLDecoder.decode(equals < 0 ? pair : pair.substring(0, equals),
            StandardCharsets.UTF_8);
        String value = equals < 0 ? "" : URLDecoder.decode(pair.substring(equals + 1),
            StandardCharsets.UTF_8);
        values.computeIfAbsent(name, ignored -> new ArrayList<>()).add(value);
      }
      return values;
    }

    @Override
    public Optional<String> remoteAddress() {
      return Optional.of(exchange.getRemoteAddress().getAddress().getHostAddress());
    }
  }

  /** The response as a transport adapter writes it. */
  private static final class Captured implements RestResponse {
    private int status = 200;
    private String body = "";
    private final Map<String, String> headers = new LinkedHashMap<>();

    @Override
    public void status(int statusCode) {
      status = statusCode;
    }

    @Override
    public void body(String value) {
      body = value == null ? "" : value;
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
      if (bytes.length > 0) {
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(bytes);
        }
      }
    }
  }
}
