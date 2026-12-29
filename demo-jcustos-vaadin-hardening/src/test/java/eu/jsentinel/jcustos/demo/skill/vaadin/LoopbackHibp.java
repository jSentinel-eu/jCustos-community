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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.PasswordPreflight;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * A HaveIBeenPwned range API on the loopback interface (a JDK {@link HttpServer}), answering like
 * the real one: padded with count-0 entries, and with a count for every password it lists. The
 * demo's {@link PasswordPreflight} is pointed at it through
 * {@link PasswordPreflight#HIBP_ENDPOINT_PROPERTY}, so the tests never reach the public API; the
 * module's surefire configuration sets {@code -Djcustos.dev=true}, which admits plain HTTP on
 * loopback. {@link #close()} stops the server and clears the property.
 */
final class LoopbackHibp implements AutoCloseable {

  /** Padding entries of a range answer - a real padded response has at least about 800. */
  private static final int PADDING_ENTRIES = 900;

  private final HttpServer server;
  private final AtomicInteger queries = new AtomicInteger();

  private LoopbackHibp(HttpServer server) {
    this.server = server;
  }

  /** Starts a range API that lists {@code breached} and nothing else, and points the preflight at it. */
  static LoopbackHibp listing(String... breached) throws IOException {
    Set<String> hashes = Stream.of(breached).map(LoopbackHibp::sha1Hex)
        .collect(Collectors.toUnmodifiableSet());
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    LoopbackHibp hibp = new LoopbackHibp(server);
    server.createContext("/range/", exchange -> {
      hibp.queries.incrementAndGet();
      String prefix = exchange.getRequestURI().getPath().substring("/range/".length())
          .toUpperCase(Locale.ROOT);
      StringBuilder body = new StringBuilder();
      for (int i = 0; i < PADDING_ENTRIES; i++) {
        body.append(String.format(Locale.ROOT, "F0%033X", i)).append(":0\r\n");
      }
      for (String hash : hashes) {
        if (hash.startsWith(prefix)) {
          body.append(hash.substring(5)).append(":4711\r\n");
        }
      }
      byte[] bytes = body.toString().getBytes(StandardCharsets.US_ASCII);
      exchange.sendResponseHeaders(HttpStatus.OK.code(), bytes.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(bytes);
      }
    });
    server.start();
    System.setProperty(PasswordPreflight.HIBP_ENDPOINT_PROPERTY,
        "http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
    return hibp;
  }

  /**
   * Points the preflight at a loopback port nobody listens on: the range query fails at once,
   * as behind a firewall that blocks the API.
   */
  static void unreachable() throws IOException {
    HttpServer probe =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    int port = probe.getAddress().getPort();
    probe.stop(0);
    System.setProperty(PasswordPreflight.HIBP_ENDPOINT_PROPERTY,
        "http://127.0.0.1:" + port + "/range/");
  }

  /** How many range queries the server answered. */
  int queries() {
    return queries.get();
  }

  @Override
  public void close() {
    System.clearProperty(PasswordPreflight.HIBP_ENDPOINT_PROPERTY);
    server.stop(0);
  }

  private static String sha1Hex(String value) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-1")
          .digest(value.getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(digest).toUpperCase(Locale.ROOT);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
