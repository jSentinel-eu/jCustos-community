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
package eu.jsentinel.jcustos.demo.restclient.backend;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.BootstrapStatus;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The single class in this module that knows about HTTP, JSON and
 * endpoint paths. Maps domain calls onto {@code demo-rest} endpoints and
 * translates responses into {@link DemoBackendClient} domain types.
 * <p>
 * SL112 (CWE-116, CWE-74), since 00.87.00: a user name travels as one percent-encoded path
 * segment ({@link #userPath(String)}), so {@code ?}, {@code #}, {@code %}, {@code /} and white
 * space in a name are data and the request reaches exactly the account the view shows. Until
 * 00.86.00 the name was appended as it was: a delete of {@code bob?x} removed {@code bob}, and
 * a name with a space threw an {@link IllegalArgumentException} the views did not catch. A
 * request URI that still cannot be built is a {@link BackendException} of kind
 * {@link BackendException.Kind#BadRequest}.
 * <p>
 * SL079 (CWE-674), since 00.87.00: an answer the bounded {@link DemoJson} decoder refuses - too
 * deep, too long, trailing data, a repeated key - is a {@link BackendException} of kind
 * {@link BackendException.Kind#ServerError} with the message {@value #UNREADABLE_BODY_REASON};
 * a hostile backend could end a call with a {@link StackOverflowError} before.
 */
public final class HttpDemoBackendClient implements DemoBackendClient {

  private static final String AUTH_HEADER = "Authorization";
  private static final String CONTENT_TYPE = "Content-Type";
  private static final String JSON_CONTENT = "application/json";
  /**
   * The longest wait taken over from a backend's {@code Retry-After} (SB75); a larger value
   * is capped to it.
   *
   * @since 00.85.00
   */
  public static final Duration MAX_RETRY_AFTER = Duration.ofHours(1);
  private static final String RETRY_AFTER_HEADER = "Retry-After";
  private static final String BACKEND_STATUS = "backend_status_";
  private static final String UNEXPECTED_STATUS = "unexpected_status_";
  /** Reason of the {@code Unavailable} login result when a 200 answer carries no token. */
  static final String MISSING_TOKEN_REASON = "missing_token";
  /** Reason of the {@code Unavailable} login result when a 200 answer cannot be read. */
  static final String UNREADABLE_BODY_REASON = "unreadable_body";
  /** Message of the {@code BadRequest} for a request URI that cannot be built (SL112). */
  static final String INVALID_REQUEST_URI = "invalid_request_uri";
  /** Longest IP literal accepted for {@code X-Forwarded-For}: a full IPv6 address with an IPv4 tail. */
  private static final int MAX_ADDRESS_LENGTH = 45;

  private final BackendConfig config;
  private final HttpClient http;

  public HttpDemoBackendClient(BackendConfig config) {
    this(config, HttpClient.newBuilder()
        .connectTimeout(config.connectTimeout())
        .build());
  }

  HttpDemoBackendClient(BackendConfig config, HttpClient http) {
    this.config = config;
    this.http = http;
  }

  // ── Bootstrap ────────────────────────────────────────────────

  @Override
  public BootstrapStatus bootstrapStatus() {
    HttpResponse<String> response = sendOrTransport("GET",
        DemoEndpoints.BOOTSTRAP_STATUS, null, null);
    if (response.statusCode() != 200) throw fromStatus(response);
    Map<String, Object> body = decode(response.body());
    boolean required = Boolean.TRUE.equals(body.get("bootstrapRequired"));
    String modeRaw = body.get("mode") == null ? "DISABLED" : body.get("mode").toString();
    BootstrapMode mode;
    try {
      mode = BootstrapMode.valueOf(modeRaw);
    } catch (IllegalArgumentException e) {
      mode = BootstrapMode.DISABLED;
    }
    return new BootstrapStatus(required, mode);
  }

  @Override
  public BootstrapResult createInitialAdmin(BootstrapAdminRequest request) {
    return createInitialAdmin(request, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * An IP literal is sent as the only value of {@code X-Forwarded-For} (SB34).
   *
   * @since 00.84.30
   */
  @Override
  public BootstrapResult createInitialAdmin(BootstrapAdminRequest request, String clientAddress) {
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("bootstrapToken", request.bootstrapToken());
    payload.put("username", request.username());
    payload.put("password", new String(request.password()));
    if (request.displayName() != null && !request.displayName().isBlank()) {
      payload.put("displayName", request.displayName());
    }
    if (request.email() != null && !request.email().isBlank()) {
      payload.put("email", request.email());
    }
    String body = DemoJson.encode(payload);
    Arrays.fill(request.password(), '\0');

    HttpResponse<String> response;
    try {
      response = send("POST", DemoEndpoints.BOOTSTRAP_ADMIN, null, body, clientAddress);
    } catch (BackendException ex) {
      if (ex.kind() == BackendException.Kind.Transport) {
        return new BootstrapResult.TransportError(ex.getMessage());
      }
      // unexpected — surface as internal
      return new BootstrapResult.InternalError(ex.getMessage());
    }

    int status = response.statusCode();
    if (status == 201) {
      return new BootstrapResult.Created(request.username());
    }
    Map<String, Object> error = safeDecode(response.body());
    String code = stringOf(error.get("error"));
    String reason = stringOf(error.get("reason"));
    return switch (status) {
      case 409 -> new BootstrapResult.AlreadyInitialized();
      case 403 -> new BootstrapResult.InvalidToken();
      case 400 -> {
        if ("password_policy_violation".equals(code)) {
          yield new BootstrapResult.PolicyViolation(reason == null ? "" : reason);
        }
        if ("invalid_username".equals(code)) {
          yield new BootstrapResult.InvalidUsername(reason == null ? "" : reason);
        }
        yield new BootstrapResult.InternalError(code == null ? "bad_request" : code);
      }
      case 500 -> new BootstrapResult.InternalError(code == null ? "internal_error" : code);
      default -> new BootstrapResult.InternalError("unexpected_status_" + status);
    };
  }

  // ── Authentication ───────────────────────────────────────────

  @Override
  public LoginResult login(Credentials credentials) {
    return login(credentials, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * An IP literal is sent as the only value of {@code X-Forwarded-For}; anything else -
   * {@code null}, a host name, a list - sends no such header (SB34). A header the browser
   * sent is never passed on: this class does not see browser headers at all, it builds the
   * header from the address the Vaadin tier resolved.
   * <p>
   * SB75 (CWE-703, CWE-645): only HTTP 401 (wrong credentials) and HTTP 400 (username or
   * password missing) are reported as {@link LoginResult.InvalidCredentials}. Every answer
   * that is no verdict about the password is {@link LoginResult.Unavailable}: HTTP 429 (the
   * backend's rate limit, its abuse block, its lockout or its busy credential-check gate) and
   * HTTP 503 (a shed key derivation) with their {@code Retry-After} in seconds, capped at
   * {@link #MAX_RETRY_AFTER}; every other 5xx and every other unexpected status; a 200
   * without a token or with a body that cannot be read; a transport failure (connection
   * refused, connect or request timeout) and an interrupt, which leaves the thread's
   * interrupt flag set.
   *
   * @since 00.84.30
   */
  @Override
  public LoginResult login(Credentials credentials, String clientAddress) {
    String body = DemoJson.encode(Map.of(
        "username", credentials.username(),
        "password", credentials.password()));
    HttpResponse<String> response;
    try {
      response = send("POST", DemoEndpoints.LOGIN, null, body, clientAddress);
    } catch (BackendException transportFailure) {
      // connection refused, timeout or interrupt (send() keeps the interrupt flag set)
      return new LoginResult.Unavailable(null, transportFailure.getMessage());
    }
    int code = response.statusCode();
    HttpStatus status;
    try {
      status = HttpStatus.fromCode(code);
    } catch (IllegalArgumentException unknownStatus) {
      return new LoginResult.Unavailable(null, UNEXPECTED_STATUS + code);
    }
    return switch (status) {
      case OK -> authenticatedFrom(response.body(), credentials);
      // wrong credentials, or username/password missing: the only answers that count
      case UNAUTHORIZED, BAD_REQUEST -> new LoginResult.InvalidCredentials();
      case TOO_MANY_REQUESTS, SERVICE_UNAVAILABLE ->
          new LoginResult.Unavailable(retryAfterOf(response).orElse(null), BACKEND_STATUS + code);
      // every other 5xx and every other status says nothing about the password either
      default -> new LoginResult.Unavailable(null, UNEXPECTED_STATUS + code);
    };
  }

  /**
   * The result of a login answered with 200. A body without a token, or one that cannot be
   * read, is no verdict - and must not surface as an arbitrary {@link RuntimeException}
   * either, which {@code LoginView} would count as a failed attempt (XR09-6).
   */
  private static LoginResult authenticatedFrom(String body, Credentials credentials) {
    try {
      Map<String, Object> payload = DemoJson.decodeObject(body);
      String token = stringOf(payload.get("token"));
      if (token == null || token.isBlank()) {
        return new LoginResult.Unavailable(null, MISSING_TOKEN_REASON);
      }
      RemoteUser user = remoteUserFrom(stringOf(payload.get("displayName")),
          credentials.username(), payload);
      return new LoginResult.Authenticated(token, user);
    } catch (RuntimeException unreadable) {
      return new LoginResult.Unavailable(null, UNREADABLE_BODY_REASON);
    }
  }

  /**
   * The backend's {@code Retry-After} as a number of seconds, capped at
   * {@link #MAX_RETRY_AFTER}; {@code null} when it is missing, negative or not a plain
   * number of seconds (an HTTP date is not read).
   *
   * @param response the backend's answer
   * @return the wait the backend asked for, or empty when it named none that can be used
   */
  static Optional<Duration> retryAfterOf(HttpResponse<?> response) {
    Optional<String> header = response.headers().firstValue(RETRY_AFTER_HEADER);
    if (header.isEmpty()) return Optional.empty();
    String value = header.get().strip();
    if (value.isEmpty()) return Optional.empty();
    for (int i = 0; i < value.length(); i++) {
      if (value.charAt(i) < '0' || value.charAt(i) > '9') return Optional.empty();
    }
    try {
      Duration wait = Duration.ofSeconds(Long.parseLong(value));
      return Optional.of(wait.compareTo(MAX_RETRY_AFTER) > 0 ? MAX_RETRY_AFTER : wait);
    } catch (NumberFormatException beyondLong) {
      // only digits, so the number is merely too large for a long
      return Optional.of(MAX_RETRY_AFTER);
    }
  }

  @Override
  public RemoteUser currentUser(String token) {
    HttpResponse<String> response = send("GET", DemoEndpoints.ME, token, null);
    if (response.statusCode() != 200) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    String subjectId = stringOf(payload.get("subjectId"));
    String displayName = stringOf(payload.get("displayName"));
    return remoteUserFrom(displayName, subjectId == null ? "?" : subjectId, payload);
  }

  @Override
  public void logout(String token) {
    HttpResponse<String> response = sendOrTransport("POST",
        DemoEndpoints.LOGOUT, token, "");
    int status = response.statusCode();
    if (status == 200 || status == 401) return;
    throw fromStatus(response);
  }

  // ── Operations ───────────────────────────────────────────────

  @Override
  public List<RemoteOperation> visibleOperations(String token) {
    HttpResponse<String> response = send("GET", DemoEndpoints.OPERATIONS, token, null);
    if (response.statusCode() != 200) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    Object value = payload.get("operations");
    if (!(value instanceof List<?> list)) return List.of();
    return list.stream()
        .filter(Map.class::isInstance)
        .map(o -> {
          @SuppressWarnings("unchecked")
          Map<String, Object> entry = (Map<String, Object>) o;
          return new RemoteOperation(
              stringOf(entry.get("id")),
              stringOf(entry.get("label")),
              stringOf(entry.get("description")),
              stringOf(entry.get("method")),
              stringOf(entry.get("path")));
        })
        .toList();
  }

  // ── Documents ────────────────────────────────────────────────

  @Override
  public List<RemoteDocument> listDocuments(String token) {
    HttpResponse<String> response = send("GET", DemoEndpoints.DOCUMENTS, token, null);
    if (response.statusCode() != 200) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    Object value = payload.get("documents");
    if (!(value instanceof List<?> list)) return List.of();
    return list.stream()
        .filter(Map.class::isInstance)
        .map(o -> {
          @SuppressWarnings("unchecked")
          Map<String, Object> entry = (Map<String, Object>) o;
          return new RemoteDocument(longOf(entry.get("id")), stringOf(entry.get("title")));
        })
        .toList();
  }

  @Override
  public RemoteDocument createDocument(String token, String title) {
    String body = DemoJson.encode(Map.of("title", title));
    HttpResponse<String> response = send("POST", DemoEndpoints.DOCUMENTS, token, body);
    if (response.statusCode() != 201) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    return new RemoteDocument(longOf(payload.get("id")), stringOf(payload.get("title")));
  }

  @Override
  public void deleteDocument(String token, long id) {
    HttpResponse<String> response = send("DELETE",
        DemoEndpoints.DOCUMENT_BY_ID + id, token, null);
    if (response.statusCode() != 204) throw fromStatus(response);
  }

  // ── Admin ────────────────────────────────────────────────────

  @Override
  public RemoteAdminStatus adminStatus(String token) {
    HttpResponse<String> response = send("GET", DemoEndpoints.ADMIN_STATUS, token, null);
    if (response.statusCode() != 200) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    return new RemoteAdminStatus(
        stringOf(payload.get("status")),
        stringOf(payload.get("message")));
  }

  @Override
  public List<RemoteUserEntry> listUsers(String token) {
    HttpResponse<String> response = send("GET", DemoEndpoints.ADMIN_USERS, token, null);
    if (response.statusCode() != 200) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    Object value = payload.get("users");
    if (!(value instanceof List<?> list)) return List.of();
    return list.stream()
        .filter(Map.class::isInstance)
        .map(o -> {
          @SuppressWarnings("unchecked")
          Map<String, Object> entry = (Map<String, Object>) o;
          return new RemoteUserEntry(
              stringOf(entry.get("username")),
              stringOf(entry.get("displayName")),
              stringOf(entry.get("role")));
        })
        .toList();
  }

  @Override
  public RemoteUserEntry setUserRole(String token, String username, String role) {
    String body = DemoJson.encode(Map.of("role", role));
    HttpResponse<String> response = send("PUT", userPath(username), token, body);
    if (response.statusCode() != 200) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    return new RemoteUserEntry(
        stringOf(payload.get("username")),
        stringOf(payload.get("displayName")),
        stringOf(payload.get("role")));
  }

  @Override
  public RemoteUserEntry createUser(
      String token, String username, String password, String displayName, String role) {
    Map<String, Object> bodyPayload = new LinkedHashMap<>();
    bodyPayload.put("username", username);
    bodyPayload.put("password", password);
    if (displayName != null && !displayName.isBlank()) {
      bodyPayload.put("displayName", displayName);
    }
    bodyPayload.put("role", role);
    String body = DemoJson.encode(bodyPayload);
    HttpResponse<String> response = send("POST",
        DemoEndpoints.ADMIN_USERS, token, body);
    if (response.statusCode() != 201) throw fromStatus(response);
    Map<String, Object> payload = decode(response.body());
    return new RemoteUserEntry(
        stringOf(payload.get("username")),
        stringOf(payload.get("displayName")),
        stringOf(payload.get("role")));
  }

  @Override
  public void deleteUser(String token, String username) {
    HttpResponse<String> response = send("DELETE", userPath(username), token, null);
    if (response.statusCode() != 204) throw fromStatus(response);
  }

  // ── Helpers ──────────────────────────────────────────────────

  /**
   * SL112 (CWE-116): the path of {@code /api/admin/users/{username}} with the name as one
   * percent-encoded segment - UTF-8, a space as {@code %20}. The backend decodes the path and
   * sees the name as it was. Package-private for its test.
   *
   * @param username the account; non-null
   * @return the path below the base URL
   */
  static String userPath(String username) {
    return DemoEndpoints.ADMIN_USER_BY_NAME
        + URLEncoder.encode(username, StandardCharsets.UTF_8).replace("+", "%20");
  }

  /**
   * SL079: the JSON object of an answer; an answer the decoder refuses is a
   * {@link BackendException.Kind#ServerError}, never an unchecked exception of the decoder.
   */
  private static Map<String, Object> decode(String body) {
    try {
      return DemoJson.decodeObject(body);
    } catch (IllegalArgumentException unreadable) {
      throw new BackendException(BackendException.Kind.ServerError, UNREADABLE_BODY_REASON);
    }
  }

  private HttpResponse<String> send(String method, String path, String token, String body) {
    return send(method, path, token, body, null);
  }

  /**
   * @param forwardedFor the browser's address the request is made for, or {@code null};
   *                     sent as {@code X-Forwarded-For} only when it is an IP literal (SB34)
   */
  private HttpResponse<String> send(String method, String path, String token, String body,
                                    String forwardedFor) {
    URI uri;
    try {
      uri = URI.create(config.baseUrl() + path);
    } catch (IllegalArgumentException invalid) {
      // SL112: a BackendException the views handle, not an exception they do not catch
      throw new BackendException(BackendException.Kind.BadRequest, INVALID_REQUEST_URI);
    }
    HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
        .timeout(config.requestTimeout());
    if (token != null) builder.header(AUTH_HEADER, "Bearer " + token);
    // SB34: exactly one value, built here - never a header taken over from the browser.
    forwardableAddress(forwardedFor).ifPresent(address ->
        builder.setHeader(TrustedProxyClientAddressResolver.X_FORWARDED_FOR, address));
    HttpRequest.BodyPublisher publisher = body == null
        ? HttpRequest.BodyPublishers.noBody()
        : HttpRequest.BodyPublishers.ofString(body);
    if (body != null) builder.header(CONTENT_TYPE, JSON_CONTENT);
    builder.method(method, publisher);
    try {
      return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new BackendException(BackendException.Kind.Transport, "I/O failure", e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new BackendException(BackendException.Kind.Transport, "interrupted", e);
    }
  }

  /**
   * The address to send as {@code X-Forwarded-For}: the canonical text of an IPv4 or IPv6
   * literal, parsed without any name lookup. {@code null}, blank text, host names, lists
   * ({@code "evil, 1.2.3.4"}) and scoped IPv6 addresses yield empty - the header is left out
   * and the backend counts the attempt against the Vaadin server's own address, as before.
   *
   * @param clientAddress the resolved browser address, or {@code null}
   * @return the literal to forward, or empty
   */
  static Optional<String> forwardableAddress(String clientAddress) {
    if (clientAddress == null) return Optional.empty();
    String candidate = clientAddress.strip();
    if (candidate.isEmpty() || candidate.length() > MAX_ADDRESS_LENGTH
        || candidate.indexOf('%') >= 0) {
      return Optional.empty();
    }
    for (int i = 0; i < candidate.length(); i++) {
      char c = candidate.charAt(i);
      boolean literalChar = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
          || (c >= 'A' && c <= 'F') || c == '.' || c == ':';
      if (!literalChar) return Optional.empty();
    }
    try {
      // InetAddress.ofLiteral never resolves a name: it parses or throws.
      return Optional.of(InetAddress.ofLiteral(candidate).getHostAddress());
    } catch (IllegalArgumentException notALiteral) {
      return Optional.empty();
    }
  }

  private HttpResponse<String> sendOrTransport(String method, String path, String token, String body) {
    return send(method, path, token, body);
  }

  private static BackendException fromStatus(HttpResponse<String> response) {
    int status = response.statusCode();
    BackendException.Kind kind = kindOf(status);
    return new BackendException(kind, "backend_status_" + status);
  }

  static BackendException.Kind kindOf(int status) {
    HttpStatus known;
    try {
      known = HttpStatus.fromCode(status);
    } catch (IllegalArgumentException unknownStatus) {
      // a code the enum does not list: only its class says anything
      return status >= HttpStatus.INTERNAL_SERVER_ERROR.code()
          ? BackendException.Kind.ServerError
          : BackendException.Kind.Transport;
    }
    return switch (known) {
      case UNAUTHORIZED -> BackendException.Kind.Unauthenticated;
      case FORBIDDEN -> BackendException.Kind.Forbidden;
      case NOT_FOUND -> BackendException.Kind.NotFound;
      case BAD_REQUEST, METHOD_NOT_ALLOWED, UNSUPPORTED_MEDIA_TYPE ->
          BackendException.Kind.BadRequest;
      case CONFLICT -> BackendException.Kind.Conflict;
      default -> known.isServerError()
          ? BackendException.Kind.ServerError
          : BackendException.Kind.Transport;
    };
  }

  private static RemoteUser remoteUserFrom(String displayName, String subjectId, Map<String, Object> payload) {
    Set<RoleName> roles = stringList(payload.get("roles")).stream()
        .map(RoleName::new)
        .collect(Collectors.toUnmodifiableSet());
    Set<PermissionName> perms = stringList(payload.get("permissions")).stream()
        .map(PermissionName::new)
        .collect(Collectors.toUnmodifiableSet());
    return new RemoteUser(
        subjectId == null || subjectId.isBlank() ? "user" : subjectId,
        displayName == null ? subjectId : displayName,
        roles, perms);
  }

  private static List<String> stringList(Object value) {
    if (!(value instanceof List<?> list)) return List.of();
    return list.stream()
        .filter(String.class::isInstance)
        .map(String.class::cast)
        .toList();
  }

  private static String stringOf(Object value) {
    return value == null ? null : value.toString();
  }

  private static long longOf(Object value) {
    if (value instanceof Number n) return n.longValue();
    if (value instanceof String s) return Long.parseLong(s);
    throw new IllegalArgumentException("not a number: " + value);
  }

  private static Map<String, Object> safeDecode(String body) {
    if (body == null || body.isBlank()) return Map.of();
    try {
      return DemoJson.decodeObject(body);
    } catch (RuntimeException e) {
      return Map.of();
    }
  }
}
