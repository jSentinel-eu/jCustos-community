package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.dx.rest.handlers.RestHandlerDiscovery;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestAuditCorrelation;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHeaderLines;
import eu.jsentinel.jcustos.rest.RestJCustosVersionFilter;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Composite {@link HttpHandler} that dispatches requests to handler
 * methods and lets the jCustos REST filters decide who may call them.
 *
 * <p>Per request, in this order:
 * <ol>
 *   <li>A request that repeats {@code Authorization}, {@code X-Api-Key}
 *       or {@code Cookie} is refused with {@code 400} before anything
 *       else runs (JS-SEC-113). Every other header reaches the library
 *       with all of its lines ({@link RestHeaderLines}).</li>
 *   <li>The route is chosen by HTTP method and path pattern
 *       ({@code /api/users/{id}/roles/{role}}); the most specific
 *       pattern wins, a path with extra segments matches nothing.</li>
 *   <li>Everything below runs inside one audit correlation scope
 *       ({@link RestAuditCorrelation}, R5): the filters' events and the
 *       handlers' own ones (login, logout) carry the same request id.</li>
 *   <li>A {@link RestOriginGuard} installed with
 *       {@code .originGuard(...)} runs first and refuses a
 *       state-changing request from a foreign origin with 403 (CSRF).
 *       This demo authenticates with bearer tokens, which a browser
 *       never sends on its own, and installs none; an application whose
 *       session rides on a cookie does.</li>
 *   <li>For a route that is not public, the
 *       {@link RestJCustosVersionFilter} refuses a session whose
 *       security version drifted (only when a version store is
 *       registered). A route is public only when no restriction applies
 *       to its handler method and {@link PublicRoute @PublicRoute} marks
 *       the method, its declaring class or the handler class - the rule
 *       {@link RestAuthorizationFilter} decides with. A {@code @PublicRoute}
 *       on a handler class therefore does not open a method of that class
 *       that carries a restriction (SL105, CWE-613, since 00.87.00): the
 *       restriction wins, and the drift filter runs for it.</li>
 *   <li>{@link RestAuthorizationFilter} evaluates the restriction
 *       annotation of the handler method <em>as it runs on the handler
 *       class</em> (JS-SEC-114), refuses revoked sessions (JS-SEC-131)
 *       and expired ones, audits the decision and renders every refusal
 *       through the published decision mapper (JS-SEC-086, a
 *       {@code WWW-Authenticate: Bearer} challenge on every 401).</li>
 *   <li>Only once the filter has accepted the request on a restricted
 *       route - the one kind of route whose session it checks - the
 *       session's activity is recorded ({@link TokenStore#touch(String)}),
 *       then the handler runs. A request refused with {@code 401} or
 *       {@code 403} does not extend the session (SB39, CWE-613).</li>
 * </ol>
 *
 * <p>Handlers are {@code public static} methods with the signature
 * {@code (HttpExchange, JCustosSubject)}; their restriction is an
 * annotation on the method ({@code @RequiresPermission},
 * {@code @PublicRoute}, …). Route keys must be unique:
 * {@link Builder#build()} fails at start-up on a duplicate.
 *
 * <p>SB78 (CWE-400, CWE-770), since 00.85.00: one slow or oversized
 * request no longer holds up the others. The router relies on a handler
 * executor of its own - {@link RestServer} runs every exchange on a virtual
 * thread, because the JDK default executor runs every handler on the
 * server's single dispatcher thread. On top of that:
 * <ul>
 *   <li>No body is read before the route is known; an unknown route reads
 *       none at all.</li>
 *   <li>A declared {@code Content-Length} above {@link #MAX_BODY_BYTES} is
 *       answered with {@code 413} before a body byte is read, a malformed or
 *       contradictory one with {@code 400}; {@link #readBody} refuses a
 *       chunked body past the limit with {@code 413} as well. These answers
 *       close the connection, whose rest of the body stays unread.</li>
 *   <li>Every blocking step on the connection - reading the body, writing
 *       the answer, closing the exchange - runs within the time budget of a
 *       {@link RequestDeadline}, so a client that trickles its body is cut
 *       off after the budget even though bytes keep arriving.</li>
 * </ul>
 * Handlers run in parallel: the per-request state (the {@link RestRequest},
 * the path variables, the deadline) lives in exchange attributes, which the
 * JDK keeps per exchange unless {@code -Djdk.httpserver.attributes=context}
 * is set - {@link RestServer} refuses to start then.
 *
 * <p>Demo-level routing — production swaps for any
 * Jersey/Spring/Vert.x router and keeps the filters.
 */
public final class Router implements HttpHandler, HasLogger {

  /** Exchange attribute holding the {@link RestRequest} built for the exchange. */
  public static final String REST_REQUEST_ATTRIBUTE = "jcustos.restRequest";

  /** Exchange attribute holding the path variables of the matched route. */
  public static final String PATH_VARIABLES_ATTRIBUTE = "jcustos.pathVariables";

  /**
   * Largest request body the router reads (SB78, CWE-770): {@value} bytes.
   * A larger one is answered with {@code 413}.
   *
   * @since 00.85.00
   */
  public static final int MAX_BODY_BYTES = 64 * 1024;

  private static final BearerTokenExtractor BEARER = new BearerTokenExtractor();
  private static final String CONTENT_LENGTH = "Content-Length";
  private static final String CONNECTION = "Connection";
  private static final String CONNECTION_CLOSE = "close";

  private final RestSubjectResolver resolver;
  private final List<Route> routes;
  private final RestAuthorizationFilter authorization;
  private final RestJCustosVersionFilter versionFilter;
  private final RequestDeadline deadline;

  /**
   * A router without a time budget for the steps on the connection;
   * {@link RestServer} builds its router with one (SB78).
   */
  public Router(RestSubjectResolver resolver, List<Route> routes) {
    this(resolver, routes, RequestDeadline.UNBOUNDED);
  }

  /**
   * @param deadline the time budget of every blocking step on the connection
   *                 (SB78); only for a server whose handler executor is not
   *                 the JDK dispatcher thread
   */
  Router(RestSubjectResolver resolver, List<Route> routes, RequestDeadline deadline) {
    this.deadline = Objects.requireNonNull(deadline, "deadline");
    this.resolver = Objects.requireNonNull(resolver, "resolver");
    this.routes = List.copyOf(routes);
    this.authorization = new RestAuthorizationFilter(resolver);
    // Drift detection is active when a JCustosVersionStore is registered (hardening layer).
    this.versionFilter = JCustosServiceResolver.findJCustosVersionStore()
        .map(store -> new RestJCustosVersionFilter(resolver,
            new JCustosVersionEnforcer(store, JCustosServiceResolver.securityAuditService())))
        .orElse(null);
  }

  @Override
  public void handle(HttpExchange exchange) throws IOException {
    // SB78: the static helpers the handlers call find the step budget on the exchange
    deadline.attachTo(exchange);
    try {
      BufferedResponse response = new BufferedResponse();
      Map<String, List<String>> headerLines = exchange.getRequestHeaders();
      // JS-SEC-113: two lines of a credential header are never legitimate.
      if (RestHeaderLines.rejectDuplicates(headerLines, response)) {
        response.writeTo(exchange);
        return;
      }
      String path = exchange.getRequestURI().getPath();
      Optional<Match> match = match(exchange.getRequestMethod(), path);
      if (match.isEmpty()) {
        respond(exchange, HttpStatus.NOT_FOUND.code(), HttpStatus.NOT_FOUND.reason());
        return;
      }
      // SB78 (CWE-770): an announced body above the limit is refused before a byte is read
      Result<Long, HttpStatus> declared = declaredBodyLength(exchange);
      if (declared.isFailure()) {
        refuseBody(exchange, declared.fold(length -> HttpStatus.BAD_REQUEST, status -> status));
        return;
      }
      Route route = match.get().route();
      RestRequest request = restRequestFrom(exchange, headerLines);
      exchange.setAttribute(REST_REQUEST_ATTRIBUTE, request);
      exchange.setAttribute(PATH_VARIABLES_ATTRIBUTE, match.get().variables());

      // R5 (JS-SEC-066): one correlation scope for guard, filters and handler
      boolean refused = RestAuditCorrelation.call(request,
          () -> dispatch(exchange, request, route, response));
      if (refused) {
        response.writeTo(exchange);
      }
    } catch (UncheckedIOException failure) {
      if (failure.getCause() instanceof RequestBodyTooLargeException) {
        refuseBody(exchange, HttpStatus.CONTENT_TOO_LARGE);
      } else {
        // SB78: the connection failed or ran out of its budget - nobody is left to answer
        logger().debug("Connection failed: {}", failure.getCause().getClass().getName());
      }
    } catch (RuntimeException failure) {
      logger().warn("Request failed: {}", failure.getClass().getName());
      respond(exchange, HttpStatus.INTERNAL_SERVER_ERROR.code(),
          HttpStatus.INTERNAL_SERVER_ERROR.reason());
    } finally {
      try {
        // SB78: closing drains an unread body - a blocking read, so it is bounded as well
        deadline.runVoid(exchange::close);
      } catch (IOException connectionGone) {
        // the connection is closed already; nothing left to answer
      }
    }
  }

  /**
   * The {@code Content-Length} the request declares (SB78, CWE-770).
   *
   * @return the declared length, {@code -1} when none is declared; or
   *         {@code 413} when it is above {@link #MAX_BODY_BYTES}, {@code 400}
   *         when the lines are malformed or disagree
   */
  static Result<Long, HttpStatus> declaredBodyLength(HttpExchange exchange) {
    List<String> lines = exchange.getRequestHeaders().get(CONTENT_LENGTH);
    long length = -1;
    if (lines == null) {
      return Result.success(length);
    }
    for (String line : lines) {
      long value;
      try {
        value = Long.parseLong(line.trim());
      } catch (NumberFormatException malformed) {
        return Result.failure(HttpStatus.BAD_REQUEST);
      }
      if (value < 0 || (length >= 0 && value != length)) {
        return Result.failure(HttpStatus.BAD_REQUEST);
      }
      length = value;
    }
    return length > MAX_BODY_BYTES
        ? Result.failure(HttpStatus.CONTENT_TOO_LARGE)
        : Result.success(length);
  }

  /**
   * Refuses the body and ends the connection (SB78): the rest of the body is
   * never read, so the connection cannot carry a further request.
   */
  private static void refuseBody(HttpExchange exchange, HttpStatus status) throws IOException {
    exchange.getResponseHeaders().set(CONNECTION, CONNECTION_CLOSE);
    respond(exchange, status.code(), status.reason());
  }

  /**
   * Runs guard, filters and handler of a matched route.
   *
   * @return {@code true} when a filter refused the request and its buffered
   *         answer still has to be written; the handler has not run
   */
  private boolean dispatch(HttpExchange exchange, RestRequest request, Route route,
                           BufferedResponse response) {
    // CSRF (CWE-352): the outermost filter; a no-op unless .originGuard(...) installed one.
    if (RestOriginGuard.installed().map(guard -> !guard.allow(request, response)).orElse(false)) {
      return true;
    }
    if (versionFilter != null && !route.isPublic() && !versionFilter.allow(request, response)) {
      return true;
    }
    boolean[] invoked = {false};
    authorization.authorizeAndHandle(request, response, (req, resp) -> {
      invoked[0] = true;
      JCustosSubject subject = resolver.resolveSubject(req).orElse(null);
      // SB39 (CWE-613): the filter has accepted the request - record the activity now, not
      // while the session is resolved. Only a restricted route had its session checked.
      if (subject != null && route.checksSession()) {
        BEARER.extract(req).ifPresent(TokenStore.INSTANCE::touch);
      }
      route.invoke(exchange, subject);
    }, route.method(), route.handlerClass());
    return !invoked[0];
  }

  private Optional<Match> match(String method, String path) {
    Match best = null;
    for (Route route : routes) {
      if (!route.httpMethod().equalsIgnoreCase(method)) {
        continue;
      }
      Map<String, String> variables = route.pattern().match(path);
      if (variables != null && (best == null || route.pattern().moreSpecificThan(best.route().pattern()))) {
        best = new Match(route, variables);
      }
    }
    return Optional.ofNullable(best);
  }

  /** Path variables of the matched route, e.g. {@code id} for {@code /api/users/{id}}. */
  public static String pathVariable(HttpExchange exchange, String name) {
    Object variables = exchange.getAttribute(PATH_VARIABLES_ATTRIBUTE);
    return variables instanceof Map<?, ?> map ? (String) map.get(name) : null;
  }

  /** The {@link RestRequest} the router built for this exchange. */
  public static RestRequest restRequest(HttpExchange exchange) {
    return (RestRequest) exchange.getAttribute(REST_REQUEST_ATTRIBUTE);
  }

  /**
   * The deny-by-default start-up check over a route table (SL099, CWE-862): the
   * handler methods no restriction applies to and no {@link PublicRoute} opens,
   * as {@code Class#method}. Pass it to {@code .discoverHandlers(...)}: with
   * deny-by-default on, the bootstrap reports each of them as an ERROR, which
   * {@code STRICT} refuses to start with, and without a discovery it reports
   * {@code deny-by-default/discovery-disabled}. The library's
   * {@code ClassScanningRestHandlerDiscovery} looks at instance methods only, and
   * the handlers of this router are {@code static}.
   *
   * @param routes the route table the router serves
   * @return the discovery; its answer is computed when it is asked
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static RestHandlerDiscovery handlerDiscovery(List<Route> routes) {
    List<Route> table = List.copyOf(routes);
    return new RestHandlerDiscovery() {
      @Override
      public Stream<String> discoverUnannotatedHandlerNames() {
        return table.stream()
            .filter(route -> route.access() == Access.OPEN_BY_OMISSION)
            .map(route -> route.handlerClass().getName() + "#" + route.method().getName())
            .distinct()
            .toList()
            .stream();
      }

      @Override
      public boolean handlersAvailable() {
        return !table.isEmpty();
      }
    };
  }

  // ── Builder ────────────────────────────────────────────────────

  /** Accumulates {@link Route} entries; {@link #build()} refuses duplicate keys. */
  public static final class Builder {
    private final List<Route> routes = new ArrayList<>();

    /**
     * Adds a route served by the {@code public static} method
     * {@code methodName(HttpExchange, JCustosSubject)} of
     * {@code handlerClass}. The method's annotation is its restriction.
     */
    public Builder add(String httpMethod, String pathPattern, Class<?> handlerClass, String methodName) {
      routes.add(Route.of(httpMethod, pathPattern, handlerClass, methodName));
      return this;
    }

    /**
     * @throws IllegalStateException when two routes share HTTP method and
     *                               path pattern (variable names do not count)
     */
    public List<Route> build() {
      Set<String> keys = new HashSet<>();
      for (Route route : routes) {
        String key = route.httpMethod().toUpperCase(Locale.ROOT) + " " + route.pattern().key();
        if (!keys.add(key)) {
          throw new IllegalStateException("Duplicate route: " + key);
        }
      }
      return List.copyOf(routes);
    }
  }

  /**
   * How the authorisation filter treats a route (SL105), decided once when the
   * route is built.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public enum Access {

    /** A restriction applies to the handler method; it wins over {@link PublicRoute}. */
    RESTRICTED,

    /** No restriction applies, and {@link PublicRoute} opts the route out. */
    PUBLIC,

    /** Neither: deny-by-default refuses the route, allow-by-omission serves it to everybody. */
    OPEN_BY_OMISSION
  }

  /**
   * Route: HTTP method + path pattern + the handler method that carries the
   * restriction, and the {@link Access} the authorisation filter decides for
   * it (SL105, since 00.87.00).
   */
  public record Route(String httpMethod, PathPattern pattern, Class<?> handlerClass, Method method,
                      Access access) {

    static Route of(String httpMethod, String pathPattern, Class<?> handlerClass, String methodName) {
      Method method;
      try {
        method = handlerClass.getMethod(methodName, HttpExchange.class, JCustosSubject.class);
      } catch (NoSuchMethodException e) {
        throw new IllegalStateException("No handler method " + handlerClass.getName() + "#"
            + methodName + "(HttpExchange, JCustosSubject)", e);
      }
      if (!Modifier.isStatic(method.getModifiers())) {
        throw new IllegalStateException("Handler method must be static: " + method);
      }
      return new Route(httpMethod, PathPattern.parse(pathPattern), handlerClass, method,
          accessOf(method, handlerClass));
    }

    /**
     * SL105 (CWE-613, CWE-285): the verdict of {@link RestAuthorizationFilter}, from its own
     * lookups (JS-SEC-114). A restriction that applies to the method as it runs on
     * {@code handlerClass} wins; only without one does {@link PublicRoute} count, on the method,
     * its declaring class or the handler class. Until 00.87.00 the router counted
     * {@code @PublicRoute} first and skipped the drift filter for a restricted method of a
     * {@code @PublicRoute} class.
     */
    static Access accessOf(Method method, Class<?> handlerClass) {
      if (RestAuthorizationFilter.isRestricted(method, handlerClass)) {
        return Access.RESTRICTED;
      }
      return RestAuthorizationFilter.isDeclaredPublic(method, handlerClass)
          ? Access.PUBLIC
          : Access.OPEN_BY_OMISSION;
    }

    /** Whether the route opts out: no restriction applies, and {@link PublicRoute} marks it. */
    boolean isPublic() {
      return access == Access.PUBLIC;
    }

    /**
     * Whether the authorisation filter checks the session of a request
     * to this route: a restriction applies. Only such a request records
     * session activity (SB39), whatever {@link PublicRoute} says (SL105).
     */
    boolean checksSession() {
      return access == Access.RESTRICTED;
    }

    void invoke(HttpExchange exchange, JCustosSubject subject) {
      try {
        method.invoke(null, exchange, subject);
      } catch (IllegalAccessException e) {
        throw new IllegalStateException(e);
      } catch (InvocationTargetException e) {
        Throwable cause = e.getCause();
        if (cause instanceof IOException io) {
          throw new UncheckedIOException(io);
        }
        if (cause instanceof RuntimeException runtime) {
          throw runtime;
        }
        if (cause instanceof Error error) {
          throw error;
        }
        throw new IllegalStateException(cause);
      }
    }
  }

  /** Path pattern of literal segments and {@code {name}} variables. */
  public record PathPattern(List<String> segments) {

    static PathPattern parse(String pattern) {
      if (pattern == null || !pattern.startsWith("/")) {
        throw new IllegalArgumentException("Path pattern must start with '/': " + pattern);
      }
      return new PathPattern(List.of(pattern.substring(1).split("/", -1)));
    }

    /** Route key: variables are anonymous, so {@code {id}} and {@code {userId}} collide. */
    String key() {
      return "/" + String.join("/", segments.stream()
          .map(s -> isVariable(s) ? "{}" : s).toList());
    }

    /** @return the path variables, or {@code null} when the path does not match */
    Map<String, String> match(String path) {
      if (path == null || !path.startsWith("/")) {
        return null;
      }
      String[] parts = path.substring(1).split("/", -1);
      if (parts.length != segments.size()) {
        return null;
      }
      Map<String, String> variables = new LinkedHashMap<>();
      for (int i = 0; i < parts.length; i++) {
        String segment = segments.get(i);
        if (isVariable(segment)) {
          if (parts[i].isEmpty()) {
            return null;
          }
          variables.put(segment.substring(1, segment.length() - 1), parts[i]);
        } else if (!segment.equals(parts[i])) {
          return null;
        }
      }
      return variables;
    }

    /** Left to right, the first literal segment opposite a variable wins. */
    boolean moreSpecificThan(PathPattern other) {
      for (int i = 0; i < segments.size() && i < other.segments.size(); i++) {
        boolean mine = isVariable(segments.get(i));
        boolean theirs = isVariable(other.segments.get(i));
        if (mine != theirs) {
          return !mine;
        }
      }
      return false;
    }

    private static boolean isVariable(String segment) {
      return segment.length() > 2 && segment.startsWith("{") && segment.endsWith("}");
    }
  }

  private record Match(Route route, Map<String, String> variables) {
  }

  // ── HttpExchange ↔ RestRequest / RestResponse bridge ───────────

  private static RestRequest restRequestFrom(HttpExchange exchange, Map<String, List<String>> headerLines) {
    URI uri = exchange.getRequestURI();
    // JS-SEC-113: list headers are joined in wire order, never reduced to their first line.
    Map<String, String> headers = RestHeaderLines.joined(headerLines);
    // JS-SEC-098: every value of a repeated query parameter; the single-valued view keeps the last.
    Map<String, List<String>> queryValues = parseQuery(uri.getQuery());
    Map<String, String> query = lastValues(queryValues);
    String method = exchange.getRequestMethod();
    String path = uri.getPath();
    var remote = exchange.getRemoteAddress();
    Optional<String> remoteAddress = remote == null || remote.getAddress() == null
        ? Optional.empty() : Optional.of(remote.getAddress().getHostAddress());
    return new RestRequest() {
      /** JS-SEC-061: expose the connection peer; the ClientAddressResolver decides the client. */
      @Override
      public Optional<String> remoteAddress() {
        return remoteAddress;
      }

      @Override
      public String method() {
        return method;
      }

      @Override
      public String path() {
        return path;
      }

      @Override
      public Map<String, String> headers() {
        return headers;
      }

      /** JS-SEC-113: every line of the header, in wire order. */
      @Override
      public List<String> headerValues(String name) {
        return RestHeaderLines.values(headerLines, name);
      }

      @Override
      public Map<String, String> queryParameters() {
        return query;
      }

      /**
       * JS-SEC-098: every value of every query parameter, in wire order. The OAuth2 callback
       * handler reads the callback through this view and refuses a repeated {@code state},
       * {@code code} or {@code iss}; the default derived from {@link #queryParameters()} would
       * show only the last value.
       */
      @Override
      public Map<String, List<String>> queryParameterValues() {
        return queryValues;
      }
    };
  }

  /** The query parameters with all their values, in wire order; unmodifiable. */
  private static Map<String, List<String>> parseQuery(String raw) {
    Map<String, List<String>> out = new LinkedHashMap<>();
    if (raw == null || raw.isEmpty()) return Collections.unmodifiableMap(out);
    for (String pair : raw.split("&")) {
      int eq = pair.indexOf('=');
      String name = eq < 0 ? pair : pair.substring(0, eq);
      String value = eq < 0 ? "" : pair.substring(eq + 1);
      out.computeIfAbsent(name, key -> new ArrayList<>()).add(value);
    }
    out.replaceAll((name, values) -> List.copyOf(values));
    return Collections.unmodifiableMap(out);
  }

  /** The single-valued view: the last value of every parameter. */
  private static Map<String, String> lastValues(Map<String, List<String>> values) {
    Map<String, String> out = new LinkedHashMap<>();
    values.forEach((name, all) -> out.put(name, all.getLast()));
    return out;
  }

  /** Collects a refusal the filters render, then writes it to the exchange. */
  private static final class BufferedResponse implements RestResponse {
    private int status = HttpStatus.OK.code();
    private String body = "";
    private final Map<String, String> headers = new LinkedHashMap<>();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      this.body = body == null ? "" : body;
    }

    @Override
    public void header(String name, String value) {
      if (name != null && value != null) {
        headers.put(name, value);
      }
    }

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      if (body.startsWith("{")) {
        respondJson(exchange, status, body);
      } else {
        respond(exchange, status, body);
      }
    }
  }

  /**
   * Answers with a refusal rendered by the decision mapper the bootstrap
   * published (JS-SEC-086): status, {@code WWW-Authenticate} challenge and
   * the configured error body — the same rendering the filters use.
   */
  public static void refuse(HttpExchange exchange, AuthorizationDecision decision) throws IOException {
    BufferedResponse response = new BufferedResponse();
    RestDecisionContext.mapperOrDefault().apply(decision, response);
    response.writeTo(exchange);
  }

  /**
   * Writes a plain-text body with the given status, within the step budget
   * of the exchange (SB78).
   */
  public static void respond(HttpExchange exchange, int status, String body) throws IOException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", MediaType.TEXT_PLAIN.withCharsetUtf8());
    RequestDeadline.attachedTo(exchange).runVoid(() -> {
      exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
      if (bytes.length > 0) {
        try (OutputStream os = exchange.getResponseBody()) {
          os.write(bytes);
        }
      }
    });
  }

  /**
   * Writes a JSON body with the given status, within the step budget of the
   * exchange (SB78).
   */
  public static void respondJson(HttpExchange exchange, int status, String json) throws IOException {
    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", MediaType.APPLICATION_JSON.withCharsetUtf8());
    RequestDeadline.attachedTo(exchange).runVoid(() -> {
      exchange.sendResponseHeaders(status, bytes.length);
      try (OutputStream os = exchange.getResponseBody()) {
        os.write(bytes);
      }
    });
  }

  /**
   * Reads the request body as a UTF-8 string - at most
   * {@link #MAX_BODY_BYTES} bytes, within the step budget of the exchange
   * (SB78, CWE-400, CWE-770). Until 00.84.30 it read with
   * {@code readAllBytes()}, without a limit and without a deadline.
   *
   * @throws RequestBodyTooLargeException when the body is larger than
   *         {@link #MAX_BODY_BYTES}; the router answers {@code 413}
   * @throws java.io.InterruptedIOException when the body did not arrive
   *         within the budget; the connection has been closed
   */
  public static String readBody(HttpExchange exchange) throws IOException {
    // One byte past the limit is enough to know the body is too large. The stream is left
    // open - closing it would drain the rest of an oversized body before the 413 is written.
    byte[] body = RequestDeadline.attachedTo(exchange)
        .run(() -> exchange.getRequestBody().readNBytes(MAX_BODY_BYTES + 1));
    if (body.length > MAX_BODY_BYTES) {
      throw new RequestBodyTooLargeException();
    }
    return new String(body, StandardCharsets.UTF_8);
  }

  /**
   * The request body is larger than {@link #MAX_BODY_BYTES} (SB78); the
   * router answers {@code 413} and closes the connection.
   *
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static final class RequestBodyTooLargeException extends IOException {
    private static final long serialVersionUID = 1L;

    RequestBodyTooLargeException() {
      super("request body larger than " + MAX_BODY_BYTES + " bytes");
    }
  }
}
