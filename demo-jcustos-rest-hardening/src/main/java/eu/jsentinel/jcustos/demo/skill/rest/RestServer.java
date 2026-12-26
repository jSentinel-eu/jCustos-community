package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.dx.rest.bootstrap.RestSecurity;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuditHandler;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.BootstrapHandler;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.SessionsHandler;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.UsersHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.MyRestSubjectResolver;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.MyAuthenticationService;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.MyAuthorizationService;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;

/**
 * Persistence-layer REST server — same bootstrap-chain mechanism as
 * layer 1 (delegates audit / sessions / credentials to
 * {@link BootstrapBuilder#apply(eu.jsentinel.jcustos.dx.rest.bootstrap.RestJCustosBootstrap)}),
 * but adds the {@code /api/setup} route + a bootstrap-required guard
 * that returns 503 on every other endpoint until the first admin is
 * provisioned.
 *
 * <p>Bootstrap-chain configuration is contributed by
 * {@code PersistenceBootstrapExtension} (Eclipse-Store storeBacked
 * for audit + sessions). Hardening, if applied, adds a separate
 * {@code HardeningBootstrapExtension} that stacks alongside this
 * one — both contribute to the same {@code .audit / .sessions /
 * .credentials} sub-builders, no conflict.
 *
 * <p>Binds to the loopback interface only (JS-SEC-137) — put a TLS
 * reverse proxy in front before exposing it, and name that proxy in
 * {@code -D}{@value #TRUSTED_PROXIES_PROPERTY} (SB37): the per-address
 * login limit and the audit trail then use the client address the proxy
 * forwards in {@code X-Forwarded-For}. Without the property the
 * connection peer is the client, so behind a proxy every client has the
 * proxy's address and shares one login bucket; the start logs a warning.
 * Deny-by-default is on: every handler carries a restriction or
 * {@code @PublicRoute}.
 *
 * <p>SB78 (CWE-400, CWE-770), since 00.85.00: one slow client no longer
 * stops the server. The JDK {@link HttpServer} runs every handler on its
 * single dispatcher thread unless an executor is set, and the JDK sets no
 * time limit for reading a request - so one connection that announced a
 * body and held it back blocked login, revocation, user management and the
 * audit query for every client.
 * <ul>
 *   <li>Every exchange runs on a virtual thread of its own
 *       ({@link HttpServer#setExecutor}).</li>
 *   <li>Every blocking step of a handler on its connection - reading the
 *       body, writing the answer, the drain of an unread body - has a total
 *       budget of {@link #REQUEST_DEADLINE} (10 seconds); the connection is
 *       closed when it runs out, however steadily bytes trickle in
 *       ({@link RequestDeadline}).</li>
 *   <li>{@link #main} also sets the JDK system property
 *       {@value #JDK_MAX_REQUEST_TIME_PROPERTY} to 10 (seconds) unless it is
 *       set already. It bounds the time from the first header byte until the
 *       body is read and so covers the request header, which the JDK reads
 *       before the handler runs. The property is read once per JVM, when the
 *       first {@link HttpServer} is created, and applies to every JDK HTTP
 *       server in that JVM; an embedding application decides it for
 *       itself.</li>
 *   <li>Bodies are read only by a handler, at most
 *       {@link Router#MAX_BODY_BYTES} (64 KiB); a declared
 *       {@code Content-Length} above that is answered with {@code 413}
 *       before the body is read ({@link Router}).</li>
 * </ul>
 * Handlers run in parallel; the user directory decides every
 * check-and-change under its own lock (SB38). The router keeps the state of
 * a request in exchange attributes, so {@link #start(int)} refuses
 * {@code -D}{@value #JDK_ATTRIBUTE_SCOPE_PROPERTY}{@code =context}, which
 * would share them between parallel requests. {@link #stop()} ends the
 * handler threads and the deadline timer with the server. The
 * bootstrap guard in front of the router answers its {@code 503} within
 * the same step budget.
 *
 * <p>Start with {@code mvn exec:java} or {@code java -cp ... RestServer}.
 * The user directory starts empty; for a local try-out start with
 * {@code -Djcustos.demo.insecure-seed-accounts=true} to get the
 * fixed-password accounts {@code admin/admin} and {@code user/user}
 * (refused outside {@code DEVELOPMENT} mode).
 */
public final class RestServer implements HasLogger {

  public static final int DEFAULT_PORT = 8083;

  /** Bootstrap mode of this server. */
  public static final JCustosBootstrapMode MODE = JCustosBootstrapMode.DEVELOPMENT;

  /**
   * System property naming the reverse proxies whose {@code X-Forwarded-For}
   * is honoured (SB37): {@value}. Comma-separated IP literals or CIDR ranges,
   * for a proxy on the same host {@code 127.0.0.1,::1}. An entry that is
   * neither refuses the start.
   *
   * @since 00.84.30
   */
  public static final String TRUSTED_PROXIES_PROPERTY = "jcustos.demo.trusted-proxies";

  /**
   * Start-up warning when {@link #TRUSTED_PROXIES_PROPERTY} is not set (SB37).
   *
   * @since 00.84.30
   */
  public static final String NO_TRUSTED_PROXY_WARNING = "No trusted proxy configured (-D"
      + TRUSTED_PROXIES_PROPERTY + "): the per-address login limit and the audit trail use the "
      + "connection peer; behind a reverse proxy all clients share one bucket.";

  /**
   * Budget of each blocking step a handler takes on its connection (SB78):
   * 10 seconds. A body that has not arrived within it, or an answer the
   * client does not take within it, ends the connection.
   *
   * @since 00.85.00
   */
  public static final Duration REQUEST_DEADLINE = Duration.ofSeconds(10);

  /**
   * JDK system property bounding, in seconds, the time from the first byte of
   * a request until its body is read (SB78): {@value}. Read once per JVM;
   * {@link #main} sets it when unset.
   *
   * @since 00.85.00
   */
  public static final String JDK_MAX_REQUEST_TIME_PROPERTY = "sun.net.httpserver.maxReqTime";

  /**
   * JDK system property choosing the scope of exchange attributes (SB78):
   * {@value}. Its value {@code context} shares them between all requests,
   * which parallel handlers cannot allow; {@link #start(int)} refuses it.
   *
   * @since 00.85.00
   */
  public static final String JDK_ATTRIBUTE_SCOPE_PROPERTY = "jdk.httpserver.attributes";

  private final HttpServer http;
  private final int port;
  private final ExecutorService requestThreads;
  private final ScheduledExecutorService deadlineTimer;

  private RestServer(HttpServer http, int port, ExecutorService requestThreads,
                     ScheduledExecutorService deadlineTimer) {
    this.http = http;
    this.port = port;
    this.requestThreads = requestThreads;
    this.deadlineTimer = deadlineTimer;
  }

  /**
   * Starts the server on the loopback interface.
   *
   * @param port the port, {@code 0} for any free one
   * @return the running server
   * @throws IllegalStateException when {@value #JDK_ATTRIBUTE_SCOPE_PROPERTY}
   *                               is {@code context} (SB78)
   */
  public static RestServer start(int port) throws IOException {
    return start(port, REQUEST_DEADLINE);
  }

  /**
   * Starts the server with the budget of each blocking step on a connection
   * (SB78) - tests pass a short one.
   *
   * @param requestDeadline budget of each blocking step a handler takes on
   *                        its connection; positive
   */
  static RestServer start(int port, Duration requestDeadline) throws IOException {
    requirePerExchangeAttributes(System.getProperties());
    // SB37: chosen before anything is installed or bound - an invalid proxy list refuses the start
    ClientAddressResolver clientAddress = clientAddressResolver();
    MyRestSubjectResolver resolver = new MyRestSubjectResolver();

    JCustosRuntime runtime = BootstrapBuilder.apply(
        RestSecurity.bootstrap()
            .mode(MODE)
            .denyByDefault(true)
            .authentication(new MyAuthenticationService())
            .authorization(new MyAuthorizationService())
            .subjectResolver(resolver)
            .clientAddress(clientAddress)
    ).install();
    HasLogger.staticLogger().info("{}", runtime.log());
    // After install(): the first administrator is hashed with the configured pipeline.
    BootstrapWiring.instance();

    // SB78 (CWE-400, CWE-770): a budget for every blocking step of a handler on its connection
    ScheduledExecutorService deadlineTimer = deadlineTimer();
    RequestDeadline deadline = RequestDeadline.of(deadlineTimer, requestDeadline);
    Router router = new Router(resolver, routes(), deadline);
    HttpHandler guarded = exchange -> {
      // SB78: the 503 below is written within the step budget as well
      deadline.attachTo(exchange);
      String path = exchange.getRequestURI().getPath();
      if (BootstrapWiring.instance().stateService().bootstrapRequired()
          && !path.equals("/api/setup")) {
        try {
          Router.respondJson(exchange, HttpStatus.SERVICE_UNAVAILABLE.code(), Json.encode(Map.of(
              "error", "bootstrap required",
              "setupEndpoint", "POST /api/setup")));
        } finally {
          deadline.runVoid(exchange::close);
        }
        return;
      }
      router.handle(exchange);
    };

    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
    // SB78: a virtual thread per exchange - the JDK default executor runs every handler on
    // the single dispatcher thread, where one held-back body blocks every other request
    ExecutorService requestThreads = Executors.newThreadPerTaskExecutor(
        Thread.ofVirtual().name("rest-request-", 0).factory());
    server.setExecutor(requestThreads);
    server.createContext("/api", guarded);
    server.start();
    return new RestServer(server, server.getAddress().getPort(), requestThreads, deadlineTimer);
  }

  /** SB78: one daemon thread that fires the step deadlines; a finished step's task is removed. */
  private static ScheduledExecutorService deadlineTimer() {
    ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, runnable -> {
      Thread thread = new Thread(runnable, "rest-request-deadline");
      thread.setDaemon(true);
      return thread;
    });
    timer.setRemoveOnCancelPolicy(true);
    return timer;
  }

  /**
   * SB78: sets {@value #JDK_MAX_REQUEST_TIME_PROPERTY} to the seconds of
   * {@link #REQUEST_DEADLINE} unless a value is set already - an operator's
   * choice stands. {@link #main} calls it with the system properties before
   * the first server is created.
   *
   * @param properties the properties to complete
   * @return {@code true} when the default was set
   */
  static boolean defaultJdkRequestTimeLimit(Properties properties) {
    if (properties.getProperty(JDK_MAX_REQUEST_TIME_PROPERTY) != null) {
      return false;
    }
    properties.setProperty(JDK_MAX_REQUEST_TIME_PROPERTY,
        Long.toString(REQUEST_DEADLINE.toSeconds()));
    return true;
  }

  /**
   * SB78: the router keeps the state of a request - its {@code RestRequest},
   * its path variables - in exchange attributes. With
   * {@value #JDK_ATTRIBUTE_SCOPE_PROPERTY}{@code =context} the JDK shares
   * them between all requests, and parallel handlers would read each other's
   * path variables.
   *
   * @throws IllegalStateException when the property is {@code context}
   */
  static void requirePerExchangeAttributes(Properties properties) {
    if ("context".equals(properties.getProperty(JDK_ATTRIBUTE_SCOPE_PROPERTY))) {
      throw new IllegalStateException("-D" + JDK_ATTRIBUTE_SCOPE_PROPERTY
          + "=context shares exchange attributes between parallel requests; remove it");
    }
  }

  /**
   * The client-address resolver, always chosen explicitly (SB37, CWE-348,
   * CWE-645). With {@link #TRUSTED_PROXIES_PROPERTY} set, {@code X-Forwarded-For}
   * is honoured from exactly the peers listed there; without it the connection
   * peer is the client and {@link #NO_TRUSTED_PROXY_WARNING} is logged.
   *
   * @return the resolver passed to {@code .clientAddress(...)}
   * @throws IllegalArgumentException when an entry is neither an IP literal nor
   *                                  a CIDR range; the server does not start
   */
  private static ClientAddressResolver clientAddressResolver() {
    List<String> peers = Arrays.stream(System.getProperty(TRUSTED_PROXIES_PROPERTY, "").split(","))
        .map(String::strip)
        .filter(peer -> !peer.isEmpty())
        .toList();
    if (peers.isEmpty()) {
      HasLogger.staticLogger().warn(NO_TRUSTED_PROXY_WARNING);
      return ClientAddressResolver.remoteAddress();
    }
    // fail closed: an invalid entry throws here, never a silent fallback to remoteAddress()
    ClientAddressResolver trusted = ClientAddressResolver.trustedProxies(peers);
    // SL060: the resolver lists the ranges it really trusts, in canonical form
    HasLogger.staticLogger().info("Trusting X-Forwarded-For from {} (-D{})", trusted,
        TRUSTED_PROXIES_PROPERTY);
    return trusted;
  }

  /** The route table. Restrictions are annotations on the handler methods. */
  public static List<Router.Route> routes() {
    return new Router.Builder()
        .add("POST", "/api/setup", BootstrapHandler.class, "setup")
        .add("POST", "/api/auth/login", AuthHandler.class, "login")
        .add("POST", "/api/auth/logout", AuthHandler.class, "logout")
        .add("GET", "/api/whoami", AuthHandler.class, "whoami")
        .add("GET", "/api/audit", AuditHandler.class, "list")
        .add("GET", "/api/sessions", SessionsHandler.class, "list")
        .add("DELETE", "/api/sessions/{ref}", SessionsHandler.class, "revoke")
        .add("GET", "/api/users", UsersHandler.class, "list")
        .add("POST", "/api/users", UsersHandler.class, "create")
        .add("DELETE", "/api/users/{id}", UsersHandler.class, "delete")
        .add("PUT", "/api/users/{id}/password", UsersHandler.class, "changePassword")
        .add("POST", "/api/users/{id}/roles/{role}", UsersHandler.class, "assignRole")
        .add("DELETE", "/api/users/{id}/roles/{role}", UsersHandler.class, "revokeRole")
        .build();
  }

  public int port() {
    return port;
  }

  public InetSocketAddress address() {
    return http.getAddress();
  }

  /** Stops the server, the handler threads and the deadline timer (SB78). */
  public void stop() {
    http.stop(0);
    requestThreads.shutdownNow();
    deadlineTimer.shutdownNow();
  }

  /**
   * @return {@code true} once the handler threads and the deadline timer
   *         have been shut down by {@link #stop()} (SB78)
   */
  boolean requestThreadsStopped() {
    return requestThreads.isShutdown() && deadlineTimer.isShutdown();
  }

  public static void main(String[] args) throws IOException {
    int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
    // SB78: bound the request header too - before the first HttpServer reads the property
    defaultJdkRequestTimeLimit(System.getProperties());
    RestServer server = start(port);
    System.out.println("REST server listening on http://" + server.address().getHostString()
        + ":" + server.port() + " (loopback only)");
    System.out.println("First start? Look on stdout for the bootstrap token,");
    System.out.println("then POST it to /api/setup with the admin's chosen username/password.");
    Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
  }
}
