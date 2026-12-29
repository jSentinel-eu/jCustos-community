/**
 * Copyright © 2026 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.architecture;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.server.ForwardedRequestCustomizer;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Topology B of {@code docs/security/deployment/reverse-proxy.md} end to end over loopback
 * (SC185, CWE-348, CWE-807) - the counterpart of {@code TrustedProxyTopologyHttpTest}
 * (Topology A) in {@code jCustos-rest}.
 *
 * <p>The application is a real Jetty 12 {@link Server} of the pinned version with a
 * {@link ForwardedRequestCustomizer} in its default settings, answering with the request URI, the
 * {@code Host} header, the server name, the scheme, {@code isSecure()} and the client address it
 * sees. The reverse proxy is a JDK {@link HttpServer} that forwards over a plain socket, so that
 * every header line arrives exactly as the proxy wrote it; the client is a plain socket as well. Its header rules are <b>read from the
 * guide</b>: the {@code nginx} code block of the Topology B section is applied line by line
 * ({@code proxy_set_header <name> <value>;}, {@code ""} removes the header), on top of what nginx
 * does by itself (it replaces {@code Host} and {@code Connection} and passes every other header
 * of the client on); the {@code caddyfile} block is applied ({@code header_up -<name>} removes
 * the header) on top of what Caddy does by itself (it replaces {@code X-Forwarded-For},
 * {@code X-Forwarded-Proto} and {@code X-Forwarded-Host} and passes {@code Host} on).
 *
 * <p>Until 00.86.00 both fragments removed four of the nine headers the customizer reads: behind
 * nginx a client chose the host of the request with {@code X-Forwarded-Host} and made plain HTTP
 * look like TLS with {@code X-Forwarded-Proto}, {@code Proxy-auth-cert} or {@code Proxy-ssl-id};
 * behind Caddy the last two still did. The parameterised test fails for those combinations
 * against the guide of that time. A further test applies the customizer hardening of the guide
 * (its {@code java} block, by reflection) behind a proxy that passes every header on, and one
 * checks that the guide's fragments cover every header a fresh customizer of the pinned Jetty
 * version reads - every {@code String}-typed {@code getForwarded...Header} getter with a
 * default, found by reflection - so that a renamed default or a header added behind a new
 * getter in a later version is noticed.
 *
 * <p>No mocks: real Jetty, a real JDK HTTP server as the proxy, loopback only.
 */
@DisplayName("Topology B - ForwardedRequestCustomizer behind the guide's proxy fragments (SC185)")
class ForwardedCustomizerTopologyHttpTest {

  static final Path GUIDE =
      SerializationSurfaceTest.REACTOR.resolve("docs/security/deployment/reverse-proxy.md");

  private static final String LOOPBACK = "127.0.0.1";
  private static final String PUBLIC_HOST = "app.example";
  private static final String FORGED_HOST = "evil.example";
  private static final String FORGED_ADDRESS = "198.51.100.9";
  private static final String TOPOLOGY_B = "### Topology B";
  private static final String HOST = "Host";
  private static final Set<String> CADDY_SETS_ITSELF =
      Set.of("X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host");
  private static final Pattern NGINX_LINE =
      Pattern.compile("^\\s*proxy_set_header\\s+(\\S+)\\s+(.+?)\\s*;\\s*(#.*)?$");
  /**
   * A header-name getter of {@code ForwardedRequestCustomizer}; {@code getHostHeader} is left out
   * on purpose, as it returns the forced host value rather than the name of a header it reads.
   */
  private static final Pattern HEADER_GETTER = Pattern.compile("getForwarded\\w*Header");
  private static final Pattern CADDY_REMOVE = Pattern.compile("^\\s*header_up\\s+-(\\S+)\\s*$");
  private static final Pattern CUSTOMIZER_CALL =
      Pattern.compile("^\\s*forwarded\\.(set\\w+)\\((null|true|false|\"[^\"]*\")\\);");

  /** A forged header a client sends to the proxy. */
  record Forgery(String name, String value) {
    @Override
    public String toString() {
      return name + ": " + value;
    }
  }

  static final List<Forgery> FORGERIES = List.of(
      new Forgery("X-Forwarded-Host", FORGED_HOST),
      new Forgery("X-Forwarded-Proto", "https"),
      new Forgery("Proxy-auth-cert", "x"),
      new Forgery("Proxy-ssl-id", "x"),
      new Forgery("Forwarded", "for=" + FORGED_ADDRESS + ";host=" + FORGED_HOST + ";proto=https"),
      new Forgery("X-Forwarded-Server", FORGED_HOST),
      new Forgery("X-Forwarded-Port", "444"),
      new Forgery("X-Proxied-Https", "on"),
      new Forgery("X-Forwarded-For", FORGED_ADDRESS));

  /** What the application saw. */
  record Seen(String uri, String host, String serverName, String scheme, boolean secure,
              String remote) {
    static Seen parse(String body) {
      Map<String, String> values = new LinkedHashMap<>();
      body.lines().forEach(line -> {
        int equals = line.indexOf('=');
        values.put(line.substring(0, equals), line.substring(equals + 1));
      });
      return new Seen(values.get("uri"), values.get("host"), values.get("serverName"),
          values.get("scheme"), Boolean.parseBoolean(values.get("secure")), values.get("remote"));
    }
  }

  /** One header line the proxy forwards. */
  private record Header(String name, String value) {
  }

  /** How a proxy turns the client's request headers into the forwarded ones. */
  @FunctionalInterface
  interface ProxyRules {
    List<Header> forward(HttpExchange incoming, String upstreamAuthority);
  }

  private Server application;
  private HttpServer proxy;

  @AfterEach
  void stop() throws Exception {
    if (proxy != null) {
      proxy.stop(0);
    }
    if (application != null) {
      application.stop();
    }
  }

  static Stream<Arguments> fragmentsAndForgeries() {
    List<Arguments> arguments = new ArrayList<>();
    for (String fragment : List.of("nginx", "caddyfile")) {
      for (Forgery forgery : FORGERIES) {
        arguments.add(Arguments.of(fragment, forgery));
      }
    }
    return arguments.stream();
  }

  @ParameterizedTest(name = "{0} fragment, client sends {1}")
  @MethodSource("fragmentsAndForgeries")
  @DisplayName("behind the guide's fragment a forged header changes nothing the application sees")
  void guideFragment_forgedHeaderChangesNothing(String fragment, Forgery forgery)
      throws Exception {
    startApplication(new ForwardedRequestCustomizer());
    startProxy(rulesOf(fragment));

    Seen baseline = throughProxy(null);
    Seen forged = throughProxy(forgery);

    assertFalse(forged.uri().contains(FORGED_HOST), "request URI: " + forged.uri());
    assertNotEquals(FORGED_HOST, forged.host(), "Host header");
    assertNotEquals(FORGED_HOST, forged.serverName(), "server name");
    assertFalse(forged.secure(), "the hop from the test client to the proxy is plain HTTP");
    assertEquals("http", forged.scheme());
    assertNotEquals(FORGED_ADDRESS, forged.remote(), "client address");
    assertEquals(baseline, forged, "a forged " + forgery.name() + " must change nothing");
  }

  @Test
  @DisplayName("negative control: a proxy that passes every header on lets the client choose host and TLS")
  void passThroughProxy_clientChoosesHostAndTls() throws Exception {
    startApplication(new ForwardedRequestCustomizer());
    startProxy(ForwardedCustomizerTopologyHttpTest::passThrough);

    assertEquals(FORGED_HOST, throughProxy(new Forgery("X-Forwarded-Host", FORGED_HOST)).host());
    for (String header : List.of("X-Forwarded-Proto", "Proxy-auth-cert", "Proxy-ssl-id")) {
      Seen seen = throughProxy(new Forgery(header, "https"));
      assertTrue(seen.secure(), header + " passed on must make Jetty report TLS: " + seen);
    }
  }

  @Test
  @DisplayName("the guide's customizer hardening ignores every forged header behind a pass-through proxy")
  void hardenedCustomizer_ignoresForgedHeaders() throws Exception {
    ForwardedRequestCustomizer hardened = hardenedCustomizerFromGuide();
    startApplication(hardened);
    // the hardening keeps X-Forwarded-For and X-Forwarded-Proto; the proxy overwrites both
    startProxy((incoming, upstream) -> {
      List<Header> headers = passThrough(incoming, upstream);
      set(headers, "X-Forwarded-For", peerOf(incoming));
      set(headers, "X-Forwarded-Proto", "http");
      return headers;
    });

    Seen baseline = throughProxy(null);
    assertEquals(PUBLIC_HOST, baseline.serverName(), "setForcedHost fixes the public host");
    for (Forgery forgery : FORGERIES) {
      Seen forged = throughProxy(forgery);
      assertEquals(baseline, forged, "a forged " + forgery + " must change nothing");
    }
  }

  @Test
  @DisplayName("the guide's fragments cover every header a fresh customizer of the pinned Jetty reads")
  void fragmentsCoverEveryCustomizerHeader() throws Exception {
    ForwardedRequestCustomizer fresh = new ForwardedRequestCustomizer();
    List<String> known = List.of(fresh.getForwardedHeader(), fresh.getForwardedForHeader(),
        fresh.getForwardedHostHeader(), fresh.getForwardedServerHeader(),
        fresh.getForwardedPortHeader(), fresh.getForwardedProtoHeader(),
        fresh.getForwardedHttpsHeader(), fresh.getForwardedCipherSuiteHeader(),
        fresh.getForwardedSslSessionIdHeader());
    // every String-typed getForwarded...Header getter with a default value, so a header that a
    // later Jetty adds behind a new getter is caught as well as a renamed default of the nine
    Set<String> read = new TreeSet<>();
    for (Method getter : ForwardedRequestCustomizer.class.getMethods()) {
      if (HEADER_GETTER.matcher(getter.getName()).matches()
          && getter.getParameterCount() == 0
          && getter.getReturnType() == String.class
          && getter.invoke(fresh) instanceof String header) {
        read.add(header);
      }
    }
    assertTrue(read.containsAll(known),
        "the reflective scan must find the known headers " + known + ", found " + read);
    Set<String> nginx = caseless(nginxRules().keySet());
    Set<String> caddy = caseless(caddyRemovals());
    caddy.addAll(caseless(CADDY_SETS_ITSELF));
    String section = topologyB();
    List<String> problems = new ArrayList<>();
    for (String header : read) {
      String key = header.toLowerCase(Locale.ROOT);
      if (!nginx.contains(key)) {
        problems.add("nginx fragment has no proxy_set_header " + header);
      }
      if (!caddy.contains(key)) {
        problems.add("Caddy fragment neither removes nor sets " + header);
      }
      if (!section.contains("`" + header + "`")) {
        problems.add("Topology B does not name " + header);
      }
    }
    assertTrue(problems.isEmpty(), String.join("\n", problems));
  }

  // ── the application ──

  private void startApplication(ForwardedRequestCustomizer customizer) throws Exception {
    application = new Server();
    HttpConfiguration configuration = new HttpConfiguration();
    configuration.addCustomizer(customizer);
    ServerConnector connector =
        new ServerConnector(application, new HttpConnectionFactory(configuration));
    connector.setHost(LOOPBACK);
    connector.setPort(0);
    application.addConnector(connector);
    application.setHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) {
        String body = "uri=" + request.getHttpURI().asString()
            + "\nhost=" + request.getHeaders().get(HttpHeader.HOST)
            + "\nserverName=" + Request.getServerName(request)
            + "\nscheme=" + request.getHttpURI().getScheme()
            + "\nsecure=" + request.isSecure()
            + "\nremote=" + Request.getRemoteAddr(request);
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        response.setStatus(HttpStatus.OK.code());
        response.getHeaders().put(HttpHeader.CONTENT_TYPE, MediaType.TEXT_PLAIN.withCharsetUtf8());
        response.getHeaders().put(HttpHeader.CONTENT_LENGTH, bytes.length);
        response.write(true, ByteBuffer.wrap(bytes), callback);
        return true;
      }
    });
    application.start();
  }

  private int applicationPort() {
    return ((ServerConnector) application.getConnectors()[0]).getLocalPort();
  }

  // ── the proxy ──

  private void startProxy(ProxyRules rules) throws IOException {
    proxy = HttpServer.create(new InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 0);
    proxy.createContext("/", exchange -> {
      String upstream = LOOPBACK + ":" + applicationPort();
      List<Header> headers = rules.forward(exchange, upstream);
      String body = forward(exchange.getRequestURI().getRawPath(), headers);
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", MediaType.TEXT_PLAIN.withCharsetUtf8());
      exchange.sendResponseHeaders(HttpStatus.OK.code(), bytes.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(bytes);
      }
    });
    proxy.start();
  }

  /** Sends the request to the application over a plain socket and returns the response body. */
  private String forward(String path, List<Header> headers) throws IOException {
    StringBuilder request = new StringBuilder("GET ").append(path).append(" HTTP/1.1\r\n");
    for (Header header : headers) {
      request.append(header.name()).append(": ").append(header.value()).append("\r\n");
    }
    request.append("\r\n");
    return exchange(applicationPort(), request.toString());
  }

  /** One HTTP/1.1 exchange over a plain loopback socket; returns the body of a 200 answer. */
  private static String exchange(int port, String request) throws IOException {
    try (Socket socket = new Socket(LOOPBACK, port)) {
      socket.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
      socket.getOutputStream().flush();
      InputStream in = socket.getInputStream();
      String response = new String(in.readAllBytes(), StandardCharsets.UTF_8);
      assertTrue(response.startsWith("HTTP/1.1 " + HttpStatus.OK.code()), response);
      return response.substring(response.indexOf("\r\n\r\n") + 4);
    }
  }

  /** What every proxy starts from: the client's headers, Host and Connection replaced. */
  private static List<Header> passThrough(HttpExchange incoming, String upstreamAuthority) {
    List<Header> headers = new ArrayList<>();
    headers.add(new Header(HOST, upstreamAuthority));
    headers.add(new Header("Connection", "close"));
    incoming.getRequestHeaders().forEach((name, values) -> {
      String lower = name.toLowerCase(Locale.ROOT);
      if (!lower.equals("host") && !lower.equals("connection") && !lower.equals("content-length")) {
        values.forEach(value -> headers.add(new Header(name, value)));
      }
    });
    return headers;
  }

  private ProxyRules rulesOf(String fragment) throws IOException {
    return switch (fragment) {
      case "nginx" -> nginx();
      case "caddyfile" -> caddy();
      default -> throw new IllegalArgumentException(fragment);
    };
  }

  /** nginx with the guide's {@code proxy_set_header} lines. */
  private ProxyRules nginx() throws IOException {
    Map<String, String> rules = nginxRules();
    assertFalse(rules.isEmpty(), "the Topology B nginx fragment sets no header");
    return (incoming, upstream) -> {
      List<Header> headers = passThrough(incoming, upstream);
      rules.forEach((name, value) -> {
        String resolved = nginxValue(value, incoming, upstream);
        if (resolved.isEmpty()) {
          remove(headers, name);
        } else {
          set(headers, name, resolved);
        }
      });
      return headers;
    };
  }

  private static String nginxValue(String value, HttpExchange incoming, String upstream) {
    return switch (value) {
      case "\"\"" -> "";
      case "$remote_addr" -> peerOf(incoming);
      case "$scheme" -> "http";
      case "$server_name" -> PUBLIC_HOST;
      case "$host" -> hostWithoutPort(incoming.getRequestHeaders().getFirst(HOST));
      case "$proxy_host" -> upstream;
      default -> {
        if (value.startsWith("$")) {
          throw new IllegalStateException("the test does not know the nginx variable " + value
              + "; teach it before the guide uses it");
        }
        yield value.replace("\"", "");
      }
    };
  }

  /** Caddy with the guide's {@code header_up -<name>} lines. */
  private ProxyRules caddy() throws IOException {
    List<String> removals = caddyRemovals();
    assertFalse(removals.isEmpty(), "the Topology B Caddy fragment removes no header");
    return (incoming, upstream) -> {
      List<Header> headers = passThrough(incoming, upstream);
      // Caddy passes the client's Host on and sets the three X-Forwarded headers itself
      String clientHost = incoming.getRequestHeaders().getFirst(HOST);
      set(headers, HOST, clientHost);
      set(headers, "X-Forwarded-For", peerOf(incoming));
      set(headers, "X-Forwarded-Proto", "http");
      set(headers, "X-Forwarded-Host", clientHost);
      removals.forEach(name -> remove(headers, name));
      return headers;
    };
  }

  // ── the guide ──

  static String topologyB() throws IOException {
    String guide = Files.readString(GUIDE, StandardCharsets.UTF_8);
    int start = guide.indexOf(TOPOLOGY_B);
    assertTrue(start >= 0, "the guide has no Topology B section");
    int end = guide.indexOf("\n### ", start + TOPOLOGY_B.length());
    return end < 0 ? guide.substring(start) : guide.substring(start, end);
  }

  /** The lines of the first code block of the given language in the Topology B section. */
  static List<String> codeBlock(String language) throws IOException {
    List<String> lines = topologyB().lines().toList();
    List<String> block = new ArrayList<>();
    boolean inside = false;
    for (String line : lines) {
      String trimmed = line.strip();
      if (!inside && trimmed.equals("```" + language)) {
        inside = true;
      } else if (inside && trimmed.equals("```")) {
        return block;
      } else if (inside) {
        block.add(line);
      }
    }
    throw new AssertionError("no ```" + language + " block in the Topology B section");
  }

  static Map<String, String> nginxRules() throws IOException {
    Map<String, String> rules = new LinkedHashMap<>();
    for (String line : codeBlock("nginx")) {
      Matcher matcher = NGINX_LINE.matcher(line);
      if (matcher.matches()) {
        rules.put(matcher.group(1), matcher.group(2));
      }
    }
    return rules;
  }

  static List<String> caddyRemovals() throws IOException {
    List<String> removals = new ArrayList<>();
    for (String line : codeBlock("caddyfile")) {
      Matcher matcher = CADDY_REMOVE.matcher(line);
      if (matcher.matches()) {
        removals.add(matcher.group(1));
      }
    }
    return removals;
  }

  /** The customizer the guide's {@code java} block builds, its setter calls applied by reflection. */
  static ForwardedRequestCustomizer hardenedCustomizerFromGuide() throws Exception {
    ForwardedRequestCustomizer customizer = new ForwardedRequestCustomizer();
    int calls = 0;
    for (String line : codeBlock("java")) {
      Matcher matcher = CUSTOMIZER_CALL.matcher(line);
      if (!matcher.find()) {
        continue;
      }
      String argument = matcher.group(2);
      Function<Class<?>, Object> value = type -> switch (argument) {
        case "null" -> null;
        case "true", "false" -> Boolean.parseBoolean(argument);
        default -> argument.substring(1, argument.length() - 1);
      };
      Method setter = findSetter(matcher.group(1),
          argument.equals("true") || argument.equals("false") ? boolean.class : String.class);
      setter.invoke(customizer, value.apply(setter.getParameterTypes()[0]));
      calls++;
    }
    assertTrue(calls > 0, "the guide's java block calls no setter of the customizer");
    return customizer;
  }

  private static Method findSetter(String name, Class<?> parameter) throws NoSuchMethodException {
    return ForwardedRequestCustomizer.class.getMethod(name, parameter);
  }

  // ── helpers ──

  /**
   * The client: a plain socket, because the JDK HTTP client drops some of the headers a forging
   * client sends (it never sent {@code Proxy-auth-cert}, for example).
   */
  private Seen throughProxy(Forgery forgery) throws IOException {
    StringBuilder request = new StringBuilder("GET /reset HTTP/1.1\r\n")
        .append(HOST).append(": ").append(PUBLIC_HOST).append("\r\n");
    if (forgery != null) {
      request.append(forgery.name()).append(": ").append(forgery.value()).append("\r\n");
    }
    request.append("Connection: close\r\n\r\n");
    return Seen.parse(exchange(proxy.getAddress().getPort(), request.toString()));
  }

  private static String peerOf(HttpExchange exchange) {
    return exchange.getRemoteAddress().getAddress().getHostAddress();
  }

  private static String hostWithoutPort(String host) {
    int colon = host == null ? -1 : host.lastIndexOf(':');
    return colon < 0 ? String.valueOf(host) : host.substring(0, colon);
  }

  private static void set(List<Header> headers, String name, String value) {
    remove(headers, name);
    headers.add(new Header(name, value));
  }

  private static void remove(List<Header> headers, String name) {
    headers.removeIf(header -> header.name().equalsIgnoreCase(name));
  }

  private static Set<String> caseless(java.util.Collection<String> names) {
    Set<String> lower = new TreeSet<>();
    names.forEach(name -> lower.add(name.toLowerCase(Locale.ROOT)));
    return lower;
  }
}
