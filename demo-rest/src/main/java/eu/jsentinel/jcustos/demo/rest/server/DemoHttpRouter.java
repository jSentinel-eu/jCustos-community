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
package eu.jsentinel.jcustos.demo.rest.server;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.rest.RestAuditCorrelation;
import eu.jsentinel.jcustos.rest.RestAuthenticationFilter;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestHeaderLines;
import eu.jsentinel.jcustos.rest.RestJCustosVersionFilter;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import com.svenruppert.functional.result.Result;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Routes incoming {@link HttpExchange} requests to demo handlers and applies
 * the generic {@link RestAuthorizationFilter} for permission-protected paths.
 * <p>
 * JS-SEC-113 (CWE-348, CWE-290): every header line reaches the library - the request is
 * built with {@link DemoHttpRequest#fromHeaderLines} - and a request that repeats
 * {@code Authorization}, {@code X-Api-Key} or {@code Cookie} is answered with {@code 400}
 * before any filter or handler runs, public routes included.
 * <p>
 * JS-SEC-114 (CWE-862): handler methods are authorised with the handler-class overload
 * {@link RestAuthorizationFilter#authorizeAndHandle(eu.jsentinel.jcustos.rest.RestRequest,
 * eu.jsentinel.jcustos.rest.RestResponse, eu.jsentinel.jcustos.rest.RestHandler, Method,
 * Class)}, so a restriction on the handler class also reaches a method the class inherits.
 * <p>
 * SB39 (CWE-613): every handler behind the REST filters is wrapped so that it records the
 * session's activity ({@link DemoSubjectResolver#recordActivity}) before it runs - that is,
 * only once the filter has accepted the request. A request refused with {@code 401} or
 * {@code 403} leaves the session's idle clock where it was.
 * <p>
 * SB73 (CWE-306, CWE-770), since 00.85.00: a request body larger than
 * {@link #MAX_REQUEST_BODY_BYTES} is answered with {@code 413}, and
 * {@code POST /api/auth/token/issue} sits behind the {@link RestAuthenticationFilter}. Public
 * are only the bootstrap, login and JWT routes, the password-reset routes and the rotation
 * and revocation of a refresh token, which presents the refresh token itself.
 * <p>
 * SB74 (CWE-400, CWE-770), since 00.85.00: the route is decided from method and path before
 * the body is read, and only a served route whose method carries a body ({@code POST},
 * {@code PUT}, {@code PATCH}) reads it - a request for an unknown route, a {@code 405} or a
 * {@code GET} buffers nothing. A declared {@code Content-Length} above the limit is answered
 * with {@code 413} before a body byte is read, a malformed or contradictory one with
 * {@code 400}; both answers close the connection. Every blocking step on the connection -
 * reading the body, writing the answer, closing the exchange - runs within the time budget of
 * a {@link DemoRequestDeadline}, so a client that trickles its body is cut off after the
 * budget even though bytes keep arriving. The budget relies on a handler executor of its own;
 * {@link DemoRestServer} runs every exchange on a virtual thread.
 * <p>
 * SL077 (CWE-346, CWE-350, CWE-352), since 00.87.00: binding to loopback keeps other machines
 * away, not the pages a browser on the same machine shows. Before a route is chosen, the router
 * therefore
 * <ol>
 *   <li>answers {@code 421} to a request whose {@code Host} is not {@code localhost},
 *       {@code 127.0.0.1} or {@code [::1]} with the port the request arrived on, nor one of the
 *       {@linkplain #DemoHttpRouter(DemoHandlers, DemoBootstrapHandlers, DemoSubjectResolver,
 *       RestJCustosVersionFilter, DemoRequestDeadline, List, Set) configured hosts} - a page
 *       that rebinds its own DNS name to {@code 127.0.0.1} sends its own name and is refused,
 *       so it never reads an answer;</li>
 *   <li>runs the {@link RestOriginGuard} - the one {@link DemoRestServer} installs through the
 *       bootstrap, or {@link RestOriginGuard#sameOrigin()} - for every route, the public ones
 *       included: a state-changing request a page of another origin sent is answered with
 *       {@code 403} and an {@code AccessDenied} event before a handler, a lockout counter or a
 *       login check sees it;</li>
 *   <li>answers {@code 415} to a request with a body for a route that reads one, unless it
 *       declares {@code Content-Type: application/json} - the content type a browser cannot
 *       send to another origin without a CORS preflight, which this server never
 *       answers.</li>
 * </ol>
 * Until 00.86.00 none of the three ran, and a page in the developer's browser could lock the
 * administrator out with {@code text/plain} sign-ins or, after DNS rebinding, read every
 * answer.
 * <p>
 * SL079 (CWE-755), since 00.87.00: a throwable that leaves a handler is answered with
 * {@code 500}, and its class - never its message - is logged. An {@link Error} is passed on
 * after the answer is written; until 00.86.00 only a {@link RuntimeException} got an answer,
 * and an {@code Error} dropped the connection without one.
 */
public final class DemoHttpRouter implements HttpHandler, HasLogger {

  /**
   * Largest request body the router reads (SB73, CWE-770): {@value} bytes (64 KiB). A larger
   * body is answered with {@code 413} before any filter or handler runs; until 00.84.30 the
   * body was read in full, whatever its size.
   */
  static final int MAX_REQUEST_BODY_BYTES = 64 * 1024;

  /**
   * The host names a request may carry in {@code Host}, with the port it arrived on (SL077):
   * the loopback names the demo is reached by.
   */
  static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");

  /** The guard the router runs when the bootstrap installed none (SL077). */
  private static final RestOriginGuard DEFAULT_ORIGIN_GUARD = RestOriginGuard.sameOrigin();

  private static final byte[] NO_BODY = new byte[0];
  private static final String HOST = "Host";
  private static final String CONTENT_TYPE = "Content-Type";
  private static final String TRANSFER_ENCODING = "Transfer-Encoding";
  private static final int DEFAULT_HTTP_PORT = 80;
  private static final String CONTENT_LENGTH = "Content-Length";
  private static final String CONNECTION = "Connection";
  private static final String CONNECTION_CLOSE = "close";

  /** The class whose instance serves every protected route (JS-SEC-114). */
  private static final Class<DemoHandlers> HANDLER_CLASS = DemoHandlers.class;

  private final DemoHandlers handlers;
  private final DemoBootstrapHandlers bootstrapHandlers;
  private final DemoSubjectResolver subjectResolver;
  private final RestAuthorizationFilter filter;
  private final RestAuthenticationFilter authenticationFilter;
  private final RestJCustosVersionFilter versionFilter;
  private final DemoRequestDeadline deadline;
  private final List<AdditionalRoute> additionalRoutes;
  /** {@code Host} values accepted beside the loopback names (SL077), lower case. */
  private final Set<String> additionalHosts;

  private final Method listDocumentsMethod;
  private final Method createDocumentMethod;
  private final Method deleteDocumentMethod;
  private final Method inspectDocumentsMethod;
  private final Method createApiKeyMethod;
  private final Method revokeApiKeyMethod;
  private final Method listApiKeysMethod;
  private final Method inspectOwnedDocumentMethod;
  private final Method adminStatusMethod;
  private final Method auditEventsMethod;
  private final Method listUsersMethod;
  private final Method setUserRoleMethod;
  private final Method createUserMethod;
  private final Method deleteUserMethod;

  public DemoHttpRouter(
      DemoHandlers handlers,
      DemoBootstrapHandlers bootstrapHandlers,
      DemoSubjectResolver subjectResolver) {
    this(handlers, bootstrapHandlers, subjectResolver, null);
  }

  /**
   * A router without a time budget for the steps on the connection; {@link DemoRestServer}
   * builds its router with one (SB74).
   */
  public DemoHttpRouter(
      DemoHandlers handlers,
      DemoBootstrapHandlers bootstrapHandlers,
      DemoSubjectResolver subjectResolver,
      RestJCustosVersionFilter versionFilter) {
    this(handlers, bootstrapHandlers, subjectResolver, versionFilter,
        DemoRequestDeadline.UNBOUNDED);
  }

  /**
   * @param deadline the time budget of every blocking step on the connection (SB74); only
   *                 for a server whose handler executor is not the JDK dispatcher thread
   */
  DemoHttpRouter(
      DemoHandlers handlers,
      DemoBootstrapHandlers bootstrapHandlers,
      DemoSubjectResolver subjectResolver,
      RestJCustosVersionFilter versionFilter,
      DemoRequestDeadline deadline) {
    this(handlers, bootstrapHandlers, subjectResolver, versionFilter, deadline, List.of());
  }

  /**
   * @param deadline         the time budget of every blocking step on the connection (SB74)
   * @param additionalRoutes permission-protected routes served next to the demo's own
   *                         (SL074) - tests wire a handler through them that the start-up
   *                         check did not enumerate, to show that deny-by-default refuses it
   *                         at request time as well
   */
  DemoHttpRouter(
      DemoHandlers handlers,
      DemoBootstrapHandlers bootstrapHandlers,
      DemoSubjectResolver subjectResolver,
      RestJCustosVersionFilter versionFilter,
      DemoRequestDeadline deadline,
      List<AdditionalRoute> additionalRoutes) {
    this(handlers, bootstrapHandlers, subjectResolver, versionFilter, deadline, additionalRoutes,
        Set.of());
  }

  /**
   * @param deadline         the time budget of every blocking step on the connection (SB74)
   * @param additionalRoutes permission-protected routes served next to the demo's own (SL074)
   * @param additionalHosts  {@code Host} values accepted beside {@link #LOOPBACK_HOSTS} on the
   *                         port the request arrived on (SL077) - for a proxy in front of the
   *                         demo; each compared case-insensitively with the whole header, so
   *                         name the port as the client sends it ({@code demo.example:8443})
   */
  DemoHttpRouter(
      DemoHandlers handlers,
      DemoBootstrapHandlers bootstrapHandlers,
      DemoSubjectResolver subjectResolver,
      RestJCustosVersionFilter versionFilter,
      DemoRequestDeadline deadline,
      List<AdditionalRoute> additionalRoutes,
      Set<String> additionalHosts) {
    this.deadline = Objects.requireNonNull(deadline, "deadline");
    this.additionalRoutes = List.copyOf(additionalRoutes);
    this.additionalHosts = additionalHosts.stream()
        .map(host -> host.strip().toLowerCase(Locale.ROOT))
        .collect(Collectors.toUnmodifiableSet());
    this.handlers = handlers;
    this.bootstrapHandlers = bootstrapHandlers;
    this.subjectResolver = subjectResolver;
    this.filter = new RestAuthorizationFilter(subjectResolver);
    this.authenticationFilter = new RestAuthenticationFilter(subjectResolver);
    this.versionFilter = versionFilter;
    try {
      Class<?>[] sig = {
          eu.jsentinel.jcustos.rest.RestRequest.class,
          eu.jsentinel.jcustos.rest.RestResponse.class
      };
      this.listDocumentsMethod = DemoHandlers.class.getDeclaredMethod("listDocuments", sig);
      this.createDocumentMethod = DemoHandlers.class.getDeclaredMethod("createDocument", sig);
      this.deleteDocumentMethod = DemoHandlers.class.getDeclaredMethod("deleteDocument", sig);
      this.inspectDocumentsMethod = DemoHandlers.class.getDeclaredMethod("inspectDocuments", sig);
      this.createApiKeyMethod = DemoHandlers.class.getDeclaredMethod("createApiKey", sig);
      this.revokeApiKeyMethod = DemoHandlers.class.getDeclaredMethod("revokeApiKey", sig);
      this.listApiKeysMethod = DemoHandlers.class.getDeclaredMethod("listApiKeys", sig);
      this.inspectOwnedDocumentMethod = DemoHandlers.class.getDeclaredMethod("inspectOwnedDocument", sig);
      this.adminStatusMethod = DemoHandlers.class.getDeclaredMethod("adminStatus", sig);
      this.auditEventsMethod = DemoHandlers.class.getDeclaredMethod("auditEvents", sig);
      this.listUsersMethod = DemoHandlers.class.getDeclaredMethod("listUsers", sig);
      this.setUserRoleMethod = DemoHandlers.class.getDeclaredMethod("setUserRole", sig);
      this.createUserMethod = DemoHandlers.class.getDeclaredMethod("createUser", sig);
      this.deleteUserMethod = DemoHandlers.class.getDeclaredMethod("deleteUser", sig);
    } catch (NoSuchMethodException e) {
      throw new IllegalStateException("Demo handler method missing", e);
    }
  }

  @Override
  public void handle(HttpExchange exchange) throws IOException {
    try {
      respond(exchange);
    } finally {
      try {
        // SB74: closing drains an unread body - a blocking read, so it is bounded as well
        deadline.runVoid(exchange::close);
      } catch (IOException connectionGone) {
        // the connection is closed already; nothing left to answer
      }
    }
  }

  /**
   * Checks {@code Host}, the origin and the content type (SL077), routes, reads the body only
   * for a served route that takes one (SB74), runs the route and writes the answer. Every
   * blocking step on the connection runs within the {@link #deadline}.
   */
  private void respond(HttpExchange exchange) throws IOException {
    DemoHttpResponse answer;
    Error passedOn = null;
    try {
      DemoHttpResponse response = new DemoHttpResponse();
      answer = response;
      dispatch(exchange, response);
    } catch (RuntimeException | Error failure) {
      // SL079 (CWE-755): every throwable gets an answer and a log line with its class only -
      // a message may carry request data
      logger().warn("Demo request {} {} failed: {}", exchange.getRequestMethod(),
          DemoEndpoints.API_PREFIX, failure.getClass().getName());
      DemoHttpResponse fallback = new DemoHttpResponse();
      fallback.status(HttpStatus.INTERNAL_SERVER_ERROR);
      fallback.body(HttpStatus.INTERNAL_SERVER_ERROR.reason());
      answer = fallback;
      if (failure instanceof Error error) {
        passedOn = error;
      }
    }
    DemoHttpResponse written = answer;
    deadline.runVoid(() -> writeResponse(exchange, written));
    if (passedOn != null) {
      throw passedOn;
    }
  }

  /** The steps before a route runs (JS-SEC-113, SL077, SB74), then the route. */
  private void dispatch(HttpExchange exchange, DemoHttpResponse response) throws IOException {
    // SL077 (CWE-350): a name this server is not reached by - DNS rebinding sends its own
    if (!hostAccepted(exchange)) {
      response.status(HttpStatus.MISDIRECTED_REQUEST);
      response.body(HttpStatus.MISDIRECTED_REQUEST.reason());
      return;
    }
    // JS-SEC-113: two lines of a credential header are never legitimate - refuse before
    // any filter or handler sees the request.
    if (RestHeaderLines.rejectDuplicates(exchange.getRequestHeaders(), response)) {
      return;
    }
    // SL077 (CWE-346, CWE-352): the origin guard is the outermost filter, for every route -
    // the public ones are dispatched without any jCustos filter, which would run it too
    DemoHttpRequest headersOnly = toRequest(exchange, NO_BODY);
    RestOriginGuard guard = RestOriginGuard.installed().orElse(DEFAULT_ORIGIN_GUARD);
    if (!guard.allow(headersOnly, response)) {
      return;
    }
    URI uri = exchange.getRequestURI();
    Route route = route(exchange.getRequestMethod(), uri.getPath());
    byte[] body = NO_BODY;
    if (route.readsBody()) {
      // SL077: JSON or nothing - text/plain is what a page sends cross-site without preflight
      if (!jsonOrNoBody(exchange.getRequestHeaders())) {
        refuseBody(response, HttpStatus.UNSUPPORTED_MEDIA_TYPE);
        return;
      }
      Result<byte[], HttpStatus> read = deadline.run(() -> readBody(exchange));
      if (read.isFailure()) {
        refuseBody(response, read.fold(ignored -> HttpStatus.BAD_REQUEST, status -> status));
        return;
      }
      body = read.getOrThrow();
    }
    DemoHttpRequest request = toRequest(exchange, body);
    // R5 (JS-SEC-066): one correlation scope per request, outermost - also for the
    // bootstrap handlers and the version filter, which audit outside the REST filters
    RestAuditCorrelation.run(request, () -> route.handler().handle(request, response));
  }

  /**
   * SL077 (CWE-350): whether the request names this server in {@code Host} - exactly one line,
   * a {@linkplain #LOOPBACK_HOSTS loopback name} with the port the request arrived on (no port
   * for port 80), or one of the {@link #additionalHosts}. Package-private for its test.
   *
   * @param headers   the request headers
   * @param localPort the port the request arrived on
   * @param extra     the further accepted values, lower case
   * @return {@code true} when the request may proceed
   */
  static boolean hostAccepted(Headers headers, int localPort, Set<String> extra) {
    List<String> hosts = headers.get(HOST);
    if (hosts == null || hosts.size() != 1) {
      return false;
    }
    String host = hosts.getFirst().strip().toLowerCase(Locale.ROOT);
    if (extra.contains(host)) {
      return true;
    }
    int colon = host.lastIndexOf(':');
    boolean bracketed = host.startsWith("[");
    String name = host;
    int port = DEFAULT_HTTP_PORT;
    if (colon >= 0 && (!bracketed || colon > host.indexOf(']'))) {
      name = host.substring(0, colon);
      String digits = host.substring(colon + 1);
      if (digits.isEmpty() || digits.length() > 5
          || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
        return false;
      }
      port = Integer.parseInt(digits);
    }
    return LOOPBACK_HOSTS.contains(name) && port == localPort;
  }

  private boolean hostAccepted(HttpExchange exchange) {
    var local = exchange.getLocalAddress();
    return local != null
        && hostAccepted(exchange.getRequestHeaders(), local.getPort(), additionalHosts);
  }

  /**
   * SL077: a body comes with {@code Content-Type: application/json} (parameters such as
   * {@code charset} allowed, one header line). A request without a body - no
   * {@code Transfer-Encoding} and no or a zero {@code Content-Length} - may leave the header
   * out, as the demo's clients do for a {@code POST} without payload (decision SL077-D1); a
   * declared content type of another kind is refused even then. Package-private for its test.
   */
  static boolean jsonOrNoBody(Headers headers) {
    List<String> types = headers.get(CONTENT_TYPE);
    if (types != null && !types.isEmpty()) {
      if (types.size() != 1) {
        return false;
      }
      String value = types.getFirst();
      int parameters = value.indexOf(';');
      String mime = (parameters < 0 ? value : value.substring(0, parameters))
          .strip().toLowerCase(Locale.ROOT);
      return MediaType.APPLICATION_JSON.mime().equals(mime);
    }
    List<String> encodings = headers.get(TRANSFER_ENCODING);
    if (encodings != null && !encodings.isEmpty()) {
      return false;
    }
    List<String> lengths = headers.get(CONTENT_LENGTH);
    if (lengths == null || lengths.isEmpty()) {
      return true;
    }
    return lengths.stream().allMatch(length -> "0".equals(length.strip()));
  }

  /**
   * Reads the request body within {@link #MAX_REQUEST_BODY_BYTES} (SB73, SB74, CWE-770).
   * A declared {@code Content-Length} above the limit is refused before a single body byte is
   * read; a chunked body is read up to one byte past the limit, which is enough to know it is
   * too large. Package-private for its test.
   *
   * @return the body, or {@code 413} when it is larger than the limit, or {@code 400} when
   *         the {@code Content-Length} lines are malformed or disagree
   */
  static Result<byte[], HttpStatus> readBody(HttpExchange exchange) throws IOException {
    List<String> declared = exchange.getRequestHeaders().get(CONTENT_LENGTH);
    if (declared != null && !declared.isEmpty()) {
      long length = -1;
      for (String line : declared) {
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
      if (length > MAX_REQUEST_BODY_BYTES) {
        return Result.failure(HttpStatus.CONTENT_TOO_LARGE);
      }
    }
    // SB73 (CWE-770): one byte past the limit is enough to know the body is too large.
    // SB74: the stream is left open - closing it would drain the rest of an oversized body
    // before the 413 is written; the exchange's close does that after the answer.
    InputStream in = exchange.getRequestBody();
    byte[] body = in.readNBytes(MAX_REQUEST_BODY_BYTES + 1);
    return body.length > MAX_REQUEST_BODY_BYTES
        ? Result.failure(HttpStatus.CONTENT_TOO_LARGE)
        : Result.success(body);
  }

  /**
   * A refused body ends the connection (SB74): the rest of the body is never read, so the
   * connection cannot carry a further request.
   */
  private static void refuseBody(DemoHttpResponse response, HttpStatus status) {
    response.status(status);
    response.body(status.reason());
    response.header(CONNECTION, CONNECTION_CLOSE);
  }

  /**
   * SB74: the route of a request, decided from method and path alone - before the body is
   * read. A route that is not served (404, 405) reads no body.
   */
  private Route route(String method, String path) {
    if (DemoEndpoints.BOOTSTRAP_STATUS.equals(path) && "GET".equals(method)) {
      return served(method, bootstrapHandlers::status);
    }
    if (DemoEndpoints.BOOTSTRAP_ADMIN.equals(path) && "POST".equals(method)) {
      return served(method, bootstrapHandlers::createInitialAdmin);
    }
    if (DemoEndpoints.LOGIN.equals(path) && "POST".equals(method)) {
      return served(method, handlers::login);
    }
    // V00.76: the JWT is self-authenticating, so this route is dispatched directly.
    if (DemoEndpoints.JWT_DEMO.equals(path) && "POST".equals(method)) {
      return served(method, handlers::jwtDemo);
    }
    if (DemoEndpoints.PASSWORD_RESET_REQUEST.equals(path) && "POST".equals(method)) {
      return served(method, handlers::requestPasswordReset);
    }
    if (DemoEndpoints.PASSWORD_RESET_CONSUME.equals(path) && "POST".equals(method)) {
      return served(method, handlers::consumePasswordReset);
    }
    if (DemoEndpoints.AUTH_TOKEN_REFRESH.equals(path) && "POST".equals(method)) {
      return served(method, handlers::rotateTokenPair);
    }
    if (DemoEndpoints.AUTH_TOKEN_REVOKE.equals(path) && "POST".equals(method)) {
      return served(method, handlers::revokeTokenPair);
    }

    // Phase 4c — every route below is behind the version filter, which refuses drifted
    // sessions ahead of authentication / authorization (see versionChecked).
    if (DemoEndpoints.ME.equals(path) && "GET".equals(method)) {
      return servedAfterVersionCheck(method, path, (request, response) ->
          authenticationFilter.requireAuthenticated(request, response, accepted(handlers::me)));
    }
    if (DemoEndpoints.OPERATIONS.equals(path) && "GET".equals(method)) {
      return servedAfterVersionCheck(method, path, (request, response) ->
          authenticationFilter.requireAuthenticated(request, response,
              accepted(handlers::operations)));
    }
    if (DemoEndpoints.LOGOUT.equals(path) && "POST".equals(method)) {
      return servedAfterVersionCheck(method, path, (request, response) ->
          authenticationFilter.requireAuthenticated(request, response,
              accepted(handlers::logout)));
    }
    // SB73 (CWE-306): a refresh-token pair only for the signed-in subject - until 00.84.30
    // this route sat with the public ones and issued a pair for any subject id.
    if (DemoEndpoints.AUTH_TOKEN_ISSUE.equals(path) && "POST".equals(method)) {
      return servedAfterVersionCheck(method, path, (request, response) ->
          authenticationFilter.requireAuthenticated(request, response,
              accepted(handlers::issueTokenPair)));
    }
    // The "/api/documents/inspect" endpoint must be matched ahead of the
    // generic "/api/documents/" prefix so the inspector handler is the one
    // that fires.
    if (DemoEndpoints.DOCUMENTS_INSPECT.equals(path) && "GET".equals(method)) {
      return authorized(method, path, handlers::inspectDocuments, inspectDocumentsMethod);
    }
    if (DemoEndpoints.DOCUMENTS.equals(path)) {
      return switch (method) {
        case "GET" -> authorized(method, path, handlers::listDocuments, listDocumentsMethod);
        case "POST" -> authorized(method, path, handlers::createDocument, createDocumentMethod);
        default -> refusedAfterVersionCheck(path, DemoHttpRouter::notAllowed);
      };
    }
    if (path.startsWith(DemoEndpoints.DOCUMENT_BY_ID) && "DELETE".equals(method)) {
      return authorized(method, path, handlers::deleteDocument, deleteDocumentMethod);
    }
    // V00.70 Policy-DSL — the /api/owned-documents/{id} path carries
    // the ResourceRef into AccessContext.attributes so the
    // @RequiresPolicy("document.owner-or-admin") evaluator can
    // resolve owner attributes via the registered ResourceResolver.
    if (path.startsWith(DemoEndpoints.OWNED_DOCUMENT_BY_ID) && "GET".equals(method)) {
      String id = path.substring(DemoEndpoints.OWNED_DOCUMENT_BY_ID.length());
      Map<String, Object> attributes = id.isBlank()
          ? Map.of()
          : Map.of(ResourceRef.ATTRIBUTE_KEY,
              new ResourceRef(DemoOwnedDocumentResolver.RESOURCE_TYPE,
                  id, TenantId.DEFAULT));
      return servedAfterVersionCheck(method, path, (request, response) ->
          filter.authorizeAndHandle(request, response,
              accepted(handlers::inspectOwnedDocument), inspectOwnedDocumentMethod,
              HANDLER_CLASS, "get", attributes));
    }
    if (DemoEndpoints.ADMIN_STATUS.equals(path) && "GET".equals(method)) {
      return authorized(method, path, handlers::adminStatus, adminStatusMethod);
    }
    if (DemoEndpoints.AUDIT.equals(path) && "GET".equals(method)) {
      return authorized(method, path, handlers::auditEvents, auditEventsMethod);
    }
    if (DemoEndpoints.ADMIN_USERS.equals(path)) {
      return switch (method) {
        case "GET" -> authorized(method, path, handlers::listUsers, listUsersMethod);
        case "POST" -> authorized(method, path, handlers::createUser, createUserMethod);
        default -> refusedAfterVersionCheck(path, DemoHttpRouter::notAllowed);
      };
    }
    if (path.startsWith(DemoEndpoints.ADMIN_USER_BY_NAME)) {
      return switch (method) {
        case "PUT" -> authorized(method, path, handlers::setUserRole, setUserRoleMethod);
        case "DELETE" -> authorized(method, path, handlers::deleteUser, deleteUserMethod);
        default -> refusedAfterVersionCheck(path, DemoHttpRouter::notAllowed);
      };
    }
    // Phase-7b API-key admin endpoints. Match the more-specific
    // /revoke path before the bare /api-keys collection.
    if (DemoEndpoints.ADMIN_API_KEYS_REVOKE.equals(path) && "POST".equals(method)) {
      return authorized(method, path, handlers::revokeApiKey, revokeApiKeyMethod);
    }
    // SL073: GET lists the keys (inventory), POST mints one
    if (DemoEndpoints.ADMIN_API_KEYS.equals(path)) {
      return switch (method) {
        case "GET" -> authorized(method, path, handlers::listApiKeys, listApiKeysMethod);
        case "POST" -> authorized(method, path, handlers::createApiKey, createApiKeyMethod);
        default -> refusedAfterVersionCheck(path, DemoHttpRouter::notAllowed);
      };
    }
    // SL074: after the demo's own routes, so none of them can be shadowed
    for (AdditionalRoute additional : additionalRoutes) {
      if (additional.method().equals(method) && additional.path().equals(path)) {
        return authorized(method, path, additional.handler(), additional.target(),
            additional.handlerClass());
      }
    }
    return refusedAfterVersionCheck(path, DemoHttpRouter::notFound);
  }

  /**
   * A route served through {@link #authorized} next to the demo's own (SL074): the
   * authorisation filter decides with the restriction of {@code target} as it runs on
   * {@code handlerClass} - for an unannotated method under deny-by-default, {@code 401}
   * without and {@code 403} with a signed-in subject.
   *
   * @param method       the HTTP method; non-null
   * @param path         the path below {@link DemoEndpoints#API_PREFIX}; non-null
   * @param handler      what answers an accepted request; non-null
   * @param target       the handler method the filter reads the restriction from; non-null
   * @param handlerClass the class whose instance serves the request; non-null
   */
  record AdditionalRoute(String method, String path, RestHandler handler, Method target,
                         Class<?> handlerClass) {
    AdditionalRoute {
      Objects.requireNonNull(method, "method");
      Objects.requireNonNull(path, "path");
      Objects.requireNonNull(handler, "handler");
      Objects.requireNonNull(target, "target");
      Objects.requireNonNull(handlerClass, "handlerClass");
    }
  }

  /** A public route: no version filter, the body is read when the method carries one. */
  private static Route served(String method, RestHandler handler) {
    return new Route(handler, takesBody(method));
  }

  /** A route behind the version filter. */
  private Route servedAfterVersionCheck(String method, String path, RestHandler handler) {
    return new Route(versionChecked(path, handler), takesBody(method));
  }

  /** A permission-protected route: version filter, then the authorisation filter. */
  private Route authorized(String method, String path, RestHandler handler, Method target) {
    return authorized(method, path, handler, target, HANDLER_CLASS);
  }

  /**
   * A permission-protected route of {@code handlerClass}: version filter, then the
   * authorisation filter (JS-SEC-114, SL074).
   */
  private Route authorized(String method, String path, RestHandler handler, Method target,
                           Class<?> handlerClass) {
    return servedAfterVersionCheck(method, path, (request, response) ->
        filter.authorizeAndHandle(request, response, accepted(handler), target, handlerClass));
  }

  /**
   * A refusal (404, 405) behind the version filter, as before SB74: a drifted session still
   * gets the filter's answer first. The body is never read.
   */
  private Route refusedAfterVersionCheck(String path, RestHandler refusal) {
    return new Route(versionChecked(path, refusal), false);
  }

  /** No filter (transient demo configurations) or unbound token → pass-through. */
  private RestHandler versionChecked(String path, RestHandler handler) {
    return (request, response) -> {
      if (versionFilter != null && !versionFilter.allow(request, response, path)) {
        return;
      }
      handler.handle(request, response);
    };
  }

  /** SB74: only these methods carry a body the demo routes read. */
  private static boolean takesBody(String method) {
    return "POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method);
  }

  /**
   * A route: what answers the request and whether its body is read (SB74).
   *
   * @param handler   runs the request; the body is in place when {@code readsBody}
   * @param readsBody {@code true} when the body is read before {@code handler} runs
   */
  private record Route(RestHandler handler, boolean readsBody) {
  }

  /**
   * The handler as the filters hand an accepted request to it: the session's activity is
   * recorded first (SB39), then {@code handler} runs.
   */
  private RestHandler accepted(RestHandler handler) {
    return (request, response) -> {
      subjectResolver.recordActivity(request);
      handler.handle(request, response);
    };
  }

  private static void notAllowed(RestRequest request, RestResponse response) {
    response.status(HttpStatus.METHOD_NOT_ALLOWED);
    response.body(HttpStatus.METHOD_NOT_ALLOWED.reason());
  }

  private static void notFound(RestRequest request, RestResponse response) {
    response.status(HttpStatus.NOT_FOUND);
    response.body(HttpStatus.NOT_FOUND.reason());
  }

  /** SB74: the bytes as read - no detour through a {@code String} and back. */
  private static DemoHttpRequest toRequest(HttpExchange exchange, byte[] body) {
    URI uri = exchange.getRequestURI();
    return DemoHttpRequest.fromHeaderLines(
        exchange.getRequestMethod(),
        uri.getPath(),
        headerLines(exchange.getRequestHeaders()),
        parseQuery(uri.getRawQuery()),
        body,
        remoteAddress(exchange));
  }

  /** JS-SEC-061: the peer travels as request metadata, not as a forgeable header. */
  private static String remoteAddress(HttpExchange exchange) {
    try {
      var remote = exchange.getRemoteAddress();
      return remote == null || remote.getAddress() == null
          ? null : remote.getAddress().getHostAddress();
    } catch (RuntimeException ignored) {
      // never block the request because we can't determine the remote address
      return null;
    }
  }

  /** JS-SEC-113: every line of every header, in wire order - nothing is dropped. */
  private static Map<String, List<String>> headerLines(Headers headers) {
    Map<String, List<String>> map = new LinkedHashMap<>();
    for (var entry : headers.entrySet()) {
      if (!entry.getValue().isEmpty()) {
        map.put(entry.getKey(), List.copyOf(entry.getValue()));
      }
    }
    return map;
  }

  /**
   * JS-SEC-098 (RF31): every value of a repeated query parameter, in wire order, decoded.
   * Package-private for its test.
   */
  static Map<String, List<String>> parseQuery(String rawQuery) {
    Map<String, List<String>> map = new LinkedHashMap<>();
    if (rawQuery == null || rawQuery.isEmpty()) return map;
    for (String pair : rawQuery.split("&")) {
      int eq = pair.indexOf('=');
      String k = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
      String v = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      map.computeIfAbsent(k, name -> new ArrayList<>()).add(v);
    }
    return map;
  }

  private static void writeResponse(HttpExchange exchange, DemoHttpResponse response) throws IOException {
    byte[] payload = response.getBody().getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Content-Type", MediaType.APPLICATION_JSON.withCharsetUtf8());
    response.getHeaders().forEach((name, value) -> exchange.getResponseHeaders().add(name, value));
    int contentLength = payload.length == 0 ? -1 : payload.length;
    exchange.sendResponseHeaders(response.status(), contentLength);
    if (payload.length > 0) {
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(payload);
      }
    }
  }
}
