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
import java.util.Map;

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
 */
public final class DemoHttpRouter implements HttpHandler {

  /**
   * Largest request body the router reads (SB73, CWE-770): {@value} bytes (64 KiB). A larger
   * body is answered with {@code 413} before any filter or handler runs; until 00.84.30 the
   * body was read in full, whatever its size.
   */
  static final int MAX_REQUEST_BODY_BYTES = 64 * 1024;

  /** The class whose instance serves every protected route (JS-SEC-114). */
  private static final Class<DemoHandlers> HANDLER_CLASS = DemoHandlers.class;

  private final DemoHandlers handlers;
  private final DemoBootstrapHandlers bootstrapHandlers;
  private final DemoSubjectResolver subjectResolver;
  private final RestAuthorizationFilter filter;
  private final RestAuthenticationFilter authenticationFilter;
  private final RestJCustosVersionFilter versionFilter;

  private final Method listDocumentsMethod;
  private final Method createDocumentMethod;
  private final Method deleteDocumentMethod;
  private final Method inspectDocumentsMethod;
  private final Method createApiKeyMethod;
  private final Method revokeApiKeyMethod;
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

  public DemoHttpRouter(
      DemoHandlers handlers,
      DemoBootstrapHandlers bootstrapHandlers,
      DemoSubjectResolver subjectResolver,
      RestJCustosVersionFilter versionFilter) {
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
      DemoHttpResponse response = new DemoHttpResponse();
      // JS-SEC-113: two lines of a credential header are never legitimate - refuse before
      // any filter or handler sees the request.
      if (RestHeaderLines.rejectDuplicates(exchange.getRequestHeaders(), response)) {
        writeResponse(exchange, response);
        return;
      }
      byte[] body;
      try (InputStream in = exchange.getRequestBody()) {
        // SB73 (CWE-770): one byte past the limit is enough to know the body is too large
        body = in.readNBytes(MAX_REQUEST_BODY_BYTES + 1);
      }
      if (body.length > MAX_REQUEST_BODY_BYTES) {
        response.status(HttpStatus.CONTENT_TOO_LARGE.code());
        response.body(HttpStatus.CONTENT_TOO_LARGE.reason());
        writeResponse(exchange, response);
        return;
      }
      DemoHttpRequest request = toRequest(exchange, body);
      // R5 (JS-SEC-066): one correlation scope per request, outermost - also for the bootstrap
      // handlers and the version filter, which audit outside the REST filters
      RestAuditCorrelation.run(request, () -> dispatch(request, response));
      writeResponse(exchange, response);
    } catch (RuntimeException e) {
      DemoHttpResponse fallback = new DemoHttpResponse();
      fallback.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      fallback.body(HttpStatus.INTERNAL_SERVER_ERROR.reason());
      writeResponse(exchange, fallback);
    } finally {
      exchange.close();
    }
  }

  private void dispatch(DemoHttpRequest request, DemoHttpResponse response) {
    String method = request.method();
    String path = request.path();

    if (DemoEndpoints.BOOTSTRAP_STATUS.equals(path) && "GET".equals(method)) {
      bootstrapHandlers.status(request, response);
      return;
    }
    if (DemoEndpoints.BOOTSTRAP_ADMIN.equals(path) && "POST".equals(method)) {
      bootstrapHandlers.createInitialAdmin(request, response);
      return;
    }
    if (DemoEndpoints.LOGIN.equals(path) && "POST".equals(method)) {
      handlers.login(request, response);
      return;
    }
    // V00.76: the JWT is self-authenticating, so this route is dispatched directly.
    if (DemoEndpoints.JWT_DEMO.equals(path) && "POST".equals(method)) {
      handlers.jwtDemo(request, response);
      return;
    }
    if (DemoEndpoints.PASSWORD_RESET_REQUEST.equals(path) && "POST".equals(method)) {
      handlers.requestPasswordReset(request, response);
      return;
    }
    if (DemoEndpoints.PASSWORD_RESET_CONSUME.equals(path) && "POST".equals(method)) {
      handlers.consumePasswordReset(request, response);
      return;
    }
    if (DemoEndpoints.AUTH_TOKEN_REFRESH.equals(path) && "POST".equals(method)) {
      handlers.rotateTokenPair(request, response);
      return;
    }
    if (DemoEndpoints.AUTH_TOKEN_REVOKE.equals(path) && "POST".equals(method)) {
      handlers.revokeTokenPair(request, response);
      return;
    }

    // Phase 4c — refuse drifted sessions ahead of authentication / authorization.
    // No filter (transient demo configurations) or unbound token → pass-through.
    if (versionFilter != null && !versionFilter.allow(request, response, path)) {
      return;
    }

    if (DemoEndpoints.ME.equals(path) && "GET".equals(method)) {
      authenticationFilter.requireAuthenticated(request, response, accepted(handlers::me));
      return;
    }
    if (DemoEndpoints.OPERATIONS.equals(path) && "GET".equals(method)) {
      authenticationFilter.requireAuthenticated(request, response, accepted(handlers::operations));
      return;
    }
    if (DemoEndpoints.LOGOUT.equals(path) && "POST".equals(method)) {
      authenticationFilter.requireAuthenticated(request, response, accepted(handlers::logout));
      return;
    }
    // SB73 (CWE-306): a refresh-token pair only for the signed-in subject - until 00.84.30
    // this route sat with the public ones and issued a pair for any subject id.
    if (DemoEndpoints.AUTH_TOKEN_ISSUE.equals(path) && "POST".equals(method)) {
      authenticationFilter.requireAuthenticated(request, response,
          accepted(handlers::issueTokenPair));
      return;
    }
    // The "/api/documents/inspect" endpoint must be matched ahead of the
    // generic "/api/documents/" prefix so the inspector handler is the one
    // that fires.
    if (DemoEndpoints.DOCUMENTS_INSPECT.equals(path) && "GET".equals(method)) {
      filter.authorizeAndHandle(request, response,
          accepted(handlers::inspectDocuments), inspectDocumentsMethod, HANDLER_CLASS);
      return;
    }
    if (DemoEndpoints.DOCUMENTS.equals(path)) {
      switch (method) {
        case "GET" -> filter.authorizeAndHandle(request, response, accepted(handlers::listDocuments), listDocumentsMethod, HANDLER_CLASS);
        case "POST" -> filter.authorizeAndHandle(request, response, accepted(handlers::createDocument), createDocumentMethod, HANDLER_CLASS);
        default -> notAllowed(response);
      }
      return;
    }
    if (path.startsWith(DemoEndpoints.DOCUMENT_BY_ID) && "DELETE".equals(method)) {
      filter.authorizeAndHandle(request, response, accepted(handlers::deleteDocument), deleteDocumentMethod, HANDLER_CLASS);
      return;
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
      filter.authorizeAndHandle(request, response,
          accepted(handlers::inspectOwnedDocument), inspectOwnedDocumentMethod, HANDLER_CLASS,
          "get", attributes);
      return;
    }
    if (DemoEndpoints.ADMIN_STATUS.equals(path) && "GET".equals(method)) {
      filter.authorizeAndHandle(request, response, accepted(handlers::adminStatus), adminStatusMethod, HANDLER_CLASS);
      return;
    }
    if (DemoEndpoints.AUDIT.equals(path) && "GET".equals(method)) {
      filter.authorizeAndHandle(request, response, accepted(handlers::auditEvents), auditEventsMethod, HANDLER_CLASS);
      return;
    }
    if (DemoEndpoints.ADMIN_USERS.equals(path)) {
      switch (method) {
        case "GET" -> filter.authorizeAndHandle(request, response, accepted(handlers::listUsers), listUsersMethod, HANDLER_CLASS);
        case "POST" -> filter.authorizeAndHandle(request, response, accepted(handlers::createUser), createUserMethod, HANDLER_CLASS);
        default -> notAllowed(response);
      }
      return;
    }
    if (path.startsWith(DemoEndpoints.ADMIN_USER_BY_NAME)) {
      switch (method) {
        case "PUT" -> filter.authorizeAndHandle(request, response, accepted(handlers::setUserRole), setUserRoleMethod, HANDLER_CLASS);
        case "DELETE" -> filter.authorizeAndHandle(request, response, accepted(handlers::deleteUser), deleteUserMethod, HANDLER_CLASS);
        default -> notAllowed(response);
      }
      return;
    }
    // Phase-7b API-key admin endpoints. Match the more-specific
    // /revoke path before the bare /api-keys collection.
    if (DemoEndpoints.ADMIN_API_KEYS_REVOKE.equals(path) && "POST".equals(method)) {
      filter.authorizeAndHandle(request, response,
          accepted(handlers::revokeApiKey), revokeApiKeyMethod, HANDLER_CLASS);
      return;
    }
    if (DemoEndpoints.ADMIN_API_KEYS.equals(path) && "POST".equals(method)) {
      filter.authorizeAndHandle(request, response,
          accepted(handlers::createApiKey), createApiKeyMethod, HANDLER_CLASS);
      return;
    }
    response.status(HttpStatus.NOT_FOUND.code());
    response.body(HttpStatus.NOT_FOUND.reason());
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

  private static void notAllowed(DemoHttpResponse response) {
    response.status(HttpStatus.METHOD_NOT_ALLOWED.code());
    response.body(HttpStatus.METHOD_NOT_ALLOWED.reason());
  }

  private static DemoHttpRequest toRequest(HttpExchange exchange, byte[] rawBody) {
    String body = new String(rawBody, StandardCharsets.UTF_8);
    URI uri = exchange.getRequestURI();
    return DemoHttpRequest.fromHeaderLines(
        exchange.getRequestMethod(),
        uri.getPath(),
        headerLines(exchange.getRequestHeaders()),
        parseQuery(uri.getRawQuery()),
        body.getBytes(StandardCharsets.UTF_8),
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
