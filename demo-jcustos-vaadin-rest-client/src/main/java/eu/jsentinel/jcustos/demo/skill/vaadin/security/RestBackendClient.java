package eu.jsentinel.jcustos.demo.skill.vaadin.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.vaadin.flow.server.VaadinSession;

import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.propagation.proxy.PropagatingProxy;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Thin HTTP client wrapping the {@code jcustos-rest} backend. Used
 * by {@code AuthenticationService} (login → token) and
 * {@code AuthorizationService} (whoami → roles + permissions).
 *
 * <p>{@code login} talks to the backend directly — it has no token to
 * carry yet. Every call that <em>does</em> carry the caller's token
 * goes through {@link BackendGateway}, a {@code @PropagateToken}
 * interface wrapped in a {@code PropagatingProxy}. The token therefore
 * never appears as a method parameter and no call site spells out an
 * {@code Authorization} header.
 *
 * <p>The backend address is read on every call: the system property
 * {@value #BACKEND_URL_PROPERTY}, then the environment variable
 * {@value #BACKEND_URL_ENV}, then {@link #BASE_URL}. The request timeout of
 * the login call can be set through {@value #REQUEST_TIMEOUT_PROPERTY}
 * (an ISO-8601 duration such as {@code PT10S}).
 *
 * <p><strong>Transport (SL067, CWE-319, CWE-522).</strong> The login sends the password and
 * every later call a bearer token, so a backend on another host must be reached over
 * {@code https}. {@link #backendBaseUri()} checks the address on every call with the loopback
 * rule of the library's own clients ({@link EndpointSecurity#isLoopbackHost(String)}):
 * {@code https} with a host, or {@code http} to {@code localhost}, {@code 127.0.0.0/8} or
 * {@code [::1]}. Plain {@code http} to another host is refused unless
 * {@value #ALLOW_INSECURE_HTTP_PROPERTY}{@code =true} admits it, which is logged as a warning
 * once per JVM. User information, a query or a fragment are always refused.
 *
 * <p><strong>Shared backend counter.</strong> Every user of this frontend
 * reaches the backend from the address of the Vaadin server, so the
 * backend's per-address login limit ({@code AuthHandler.LOGIN_RATE_LIMIT})
 * counts all of them together. Size that limit for the frontend as one
 * client. Since SB30 a refusal of that limit (HTTP 429) is reported as
 * "could not verify" and is no longer counted against the user who
 * happened to sign in at that moment.
 */
public final class RestBackendClient {

  /** Backend address used when neither the property nor the variable is set. */
  public static final String BASE_URL = "http://localhost:8081";
  public static final String TOKEN_SESSION_KEY = "jcustos.token";

  /**
   * System property naming the backend address, e.g. {@code http://127.0.0.1:8081}.
   *
   * @since 00.84.30
   */
  public static final String BACKEND_URL_PROPERTY = "jcustos.demo.backend.url";

  /**
   * Environment variable naming the backend address; the system property wins.
   *
   * @since 00.84.30
   */
  public static final String BACKEND_URL_ENV = "JCUSTOS_DEMO_BACKEND_URL";

  /**
   * System property that admits plain {@code http} to a backend on another host (SL067).
   * Never set it where the network between this server and the backend is not trusted.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ALLOW_INSECURE_HTTP_PROPERTY =
      "jcustos.demo.backend.allow-insecure-http";

  /** SL067: the plain-http exception is announced once per JVM. */
  private static final AtomicBoolean INSECURE_HTTP_WARNED = new AtomicBoolean();

  /**
   * System property with the request timeout of the login call, as an ISO-8601
   * duration ({@code PT10S}); {@link #DEFAULT_REQUEST_TIMEOUT} when unset or invalid.
   *
   * @since 00.84.30
   */
  public static final String REQUEST_TIMEOUT_PROPERTY = "jcustos.demo.backend.request-timeout";

  /**
   * Request timeout of the login call unless {@value #REQUEST_TIMEOUT_PROPERTY} says otherwise.
   *
   * @since 00.84.30
   */
  public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(10);

  private static final String LOGIN_PATH = "/api/auth/login";

  private static final String AUTHORIZATION_HEADER = "Authorization";
  private static final String BEARER_PREFIX = "Bearer ";

  private static final BackendGateway GATEWAY =
      PropagatingProxy.wrap(BackendGateway.class, new HttpBackendGateway());

  private static final HttpClient CLIENT = HttpClient.newBuilder()
      .connectTimeout(Duration.ofSeconds(5))
      .build();

  private RestBackendClient() {
  }

  /**
   * Logs in at the backend configured for this JVM (see the class comment) and returns the
   * token, or empty when the backend rejected the credentials.
   *
   * <p>SB30 (CWE-703, CWE-645): only a verdict about the credentials is reported as empty -
   * HTTP 401 (wrong credentials) and HTTP 400 (username or password missing). Every answer
   * that is no verdict throws {@link CredentialVerificationUnavailableException}, the one
   * exception {@code LoginView} treats as "could not verify": the attempt is given back,
   * nothing is counted against the user and no {@code LoginFailed} is written. That covers
   * HTTP 429 (the backend's rate limit, its lockout or its busy credential-check gate),
   * every 5xx and every other unexpected status, a 200 without a token, a transport failure
   * (connection refused, connect or request timeout) and an interrupt, which leaves the
   * thread's interrupt flag set.
   *
   * @param username the entered username
   * @param password the entered password
   * @return the token on success; empty when the backend rejected the credentials
   * @throws CredentialVerificationUnavailableException when the backend gave no verdict
   */
  public static Optional<String> login(String username, String password) {
    return login(backendBaseUri(), requestTimeout(), username, password);
  }

  /**
   * {@link #login(String, String)} against {@code baseUri} with {@code requestTimeout}.
   *
   * @since 00.84.30
   */
  static Optional<String> login(URI baseUri, Duration requestTimeout,
                                String username, String password) {
    String body = String.format(
        "{\"username\":\"%s\",\"password\":\"%s\"}",
        escape(username), escape(password));
    HttpResponse<String> response;
    try {
      response = CLIENT.send(HttpRequest.newBuilder()
          .uri(URI.create(baseUri + LOGIN_PATH))
          .header("Content-Type", MediaType.APPLICATION_JSON.mime())
          .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
          .timeout(requestTimeout)
          .build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException transportFailure) {
      // connection refused, connect timeout, request timeout: no verdict. The class only.
      HasLogger.staticLogger().warn("Backend login could not be carried out ({}); "
          + "not counted as a failed attempt", transportFailure.getClass().getName());
      throw new CredentialVerificationUnavailableException();
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      HasLogger.staticLogger().warn("Backend login was interrupted; "
          + "not counted as a failed attempt");
      throw new CredentialVerificationUnavailableException();
    }
    Verdict verdict = verdictOf(response.statusCode());
    if (verdict == Verdict.REJECTED) {
      return Optional.empty();
    }
    if (verdict == Verdict.NO_VERDICT) {
      HasLogger.staticLogger().warn("Backend login answered {}; "
          + "not counted as a failed attempt", response.statusCode());
      throw new CredentialVerificationUnavailableException();
    }
    String token = parseFlat(response.body()).get("token");
    if (token == null || token.isBlank()) {
      // a 200 without a token says nothing about the password
      HasLogger.staticLogger().warn("Backend login answered without a token; "
          + "not counted as a failed attempt");
      throw new CredentialVerificationUnavailableException();
    }
    VaadinSession.getCurrent().setAttribute(TOKEN_SESSION_KEY, token);
    credentialStore().bind(new BearerToken(token));
    return Optional.of(token);
  }

  /**
   * The backend address in effect: {@value #BACKEND_URL_PROPERTY}, then
   * {@value #BACKEND_URL_ENV}, then {@link #BASE_URL}. Read and checked on every call (SL067,
   * see the class comment).
   *
   * @return the backend's base URI, without a trailing slash; paths are appended to it
   * @throws IllegalStateException when the address would send credentials in plain text to
   *                               another host, or is no plain {@code scheme://host} URL; the
   *                               message never repeats the whole address
   * @since 00.84.30
   */
  public static URI backendBaseUri() {
    String configured = System.getProperty(BACKEND_URL_PROPERTY);
    if (configured == null || configured.isBlank()) {
      configured = System.getenv(BACKEND_URL_ENV);
    }
    if (configured == null || configured.isBlank()) {
      configured = BASE_URL;
    }
    String trimmed = configured.strip();
    while (trimmed.endsWith("/")) {
      trimmed = trimmed.substring(0, trimmed.length() - 1);
    }
    return requireSecureTransport(trimmed, Boolean.getBoolean(ALLOW_INSECURE_HTTP_PROPERTY));
  }

  /**
   * SL067: the parsed backend address, or a refusal when it would send credentials in plain
   * text to another host or is no plain {@code scheme://host[:port][/path]} URL.
   */
  private static URI requireSecureTransport(String address, boolean allowInsecureHttp) {
    URI uri;
    try {
      uri = new URI(address);
    } catch (URISyntaxException invalid) {
      throw new IllegalStateException(BACKEND_URL_PROPERTY + " is not a valid URI");
    }
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    String host = uri.getHost();
    if (!"http".equals(scheme) && !"https".equals(scheme)) {
      throw new IllegalStateException(BACKEND_URL_PROPERTY + " must use https:// (got scheme '"
          + scheme + "')");
    }
    if (host == null || host.isEmpty() || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null || uri.getRawFragment() != null) {
      throw new IllegalStateException(BACKEND_URL_PROPERTY
          + " must be scheme://host[:port][/path], without user information, query or fragment");
    }
    if ("https".equals(scheme) || EndpointSecurity.isLoopbackHost(host)) {
      return uri;
    }
    if (!allowInsecureHttp) {
      throw new IllegalStateException(BACKEND_URL_PROPERTY + " must use https:// for the remote "
          + "host " + host + "; plain http is accepted for a loopback host only, or with -D"
          + ALLOW_INSECURE_HTTP_PROPERTY + "=true");
    }
    if (INSECURE_HTTP_WARNED.compareAndSet(false, true)) {
      HasLogger.staticLogger().warn("INSECURE BACKEND TRANSPORT: {}=true sends passwords and "
          + "bearer tokens in plain text to http://{}. Use https:// for a backend on another "
          + "host.", ALLOW_INSECURE_HTTP_PROPERTY, host);
    }
    return uri;
  }

  /** Whether the plain-http exception has been announced; for the tests of this package. */
  static boolean insecureHttpWarned() {
    return INSECURE_HTTP_WARNED.get();
  }

  private static Duration requestTimeout() {
    String configured = System.getProperty(REQUEST_TIMEOUT_PROPERTY);
    if (configured == null || configured.isBlank()) {
      return DEFAULT_REQUEST_TIMEOUT;
    }
    try {
      Duration parsed = Duration.parse(configured.strip());
      if (parsed.isNegative() || parsed.isZero()) {
        HasLogger.staticLogger().warn("{} must be positive; using {}",
            REQUEST_TIMEOUT_PROPERTY, DEFAULT_REQUEST_TIMEOUT);
        return DEFAULT_REQUEST_TIMEOUT;
      }
      return parsed;
    } catch (DateTimeParseException invalid) {
      HasLogger.staticLogger().warn("{} is no ISO-8601 duration; using {}",
          REQUEST_TIMEOUT_PROPERTY, DEFAULT_REQUEST_TIMEOUT);
      return DEFAULT_REQUEST_TIMEOUT;
    }
  }

  /** What a status of the login endpoint says about the credentials. */
  private enum Verdict { ACCEPTED, REJECTED, NO_VERDICT }

  private static Verdict verdictOf(int statusCode) {
    try {
      return switch (HttpStatus.fromCode(statusCode)) {
        case OK -> Verdict.ACCEPTED;
        // wrong credentials, or username/password missing: the only answers that count
        case UNAUTHORIZED, BAD_REQUEST -> Verdict.REJECTED;
        // 429 (rate limit, lockout, busy gate), every 5xx and everything else
        default -> Verdict.NO_VERDICT;
      };
    } catch (IllegalArgumentException unknownStatus) {
      return Verdict.NO_VERDICT;
    }
  }

  /** Returns the whoami JSON body, or empty when the token is absent / expired. */
  public static Optional<String> whoami() {
    return GATEWAY.whoami();
  }

  /**
   * Revokes the token of the current session at the backend and forgets it locally: the
   * bound token credential and the session attribute are cleared whatever the backend
   * answered. Best-effort - a failure is logged as a warning by {@link HttpBackendGateway}
   * and never thrown. {@code BackendRevokingLogoutService} calls it on every sign-out, before
   * the local logout closes the session (SB79, CWE-613).
   */
  public static void logout() {
    try {
      GATEWAY.logout();
    } finally {
      credentialStore().clear();
      VaadinSession session = VaadinSession.getCurrent();
      if (session != null) {
        session.setAttribute(TOKEN_SESSION_KEY, null);
      }
    }
  }

  /**
   * Revokes {@code token} at the backend ({@code POST /api/auth/logout}). For a session that
   * ends without a sign-out: its token credential may already be cleared and no propagation
   * context exists, so the token is passed explicitly (SB79). Best-effort, never thrown; a
   * failure is logged as a warning without the token.
   *
   * @param token the bearer token; {@code null} or blank is ignored
   * @since 00.85.00
   */
  public static void revoke(String token) {
    if (token == null || token.isBlank()) return;
    HttpBackendGateway.revoke(new HeaderValue(AUTHORIZATION_HEADER, BEARER_PREFIX + token));
  }

  private static TokenCredentialStore credentialStore() {
    return JCustosServiceResolver.tokenCredentialStore();
  }

  /** The token of the current session, or {@code null}. */
  public static String currentToken() {
    return tokenOf(VaadinSession.getCurrent());
  }

  /**
   * The token held by {@code session}, or {@code null}. For a session that is being
   * destroyed, where {@link VaadinSession#getCurrent()} may be {@code null} or another
   * session. The caller holds the session's lock.
   *
   * @param session the session; {@code null} gives {@code null}
   * @since 00.85.00
   */
  public static String tokenOf(VaadinSession session) {
    if (session == null) return null;
    Object value = session.getAttribute(TOKEN_SESSION_KEY);
    return value instanceof String s ? s : null;
  }

  // ── Minimal JSON helpers (avoid Jackson dep for the demo) ──────

  /**
   * The string members of a flat JSON object such as the backend's
   * {@code {"token":"…"}} or the {@code whoami} answer; members with a number,
   * {@code true}, {@code false}, {@code null}, an object or an array as value
   * are skipped. An empty map when the body is not one JSON object.
   *
   * <p>NB05 (CWE-674, CWE-400), since 00.85.00: a plain reader that walks the
   * body once, character by character, without recursion. Until 00.84.30 a
   * regular expression with a recursive alternation read the strings, and a
   * value of some 4 000 characters overflowed the stack of the UI thread.
   *
   * <p>RF11, since 00.85.00: a <code>&#92;uXXXX</code> escape takes ASCII hex digits only
   * ({@code 0-9}, {@code a-f}, {@code A-F}, RFC 8259); fullwidth or other
   * Unicode digits make the body malformed instead of decoding to a letter.
   */
  public static Map<String, String> parseFlat(String body) {
    if (body == null) return new LinkedHashMap<>();
    try {
      return new FlatObjectReader(body).read();
    } catch (MalformedJsonException malformed) {
      return new LinkedHashMap<>();
    }
  }

  /**
   * Escapes {@code s} for a JSON string: quote, backslash and every control character
   * below U+0020, which the backend's strict reader refuses raw (NB05).
   */
  private static String escape(String s) {
    StringBuilder sb = new StringBuilder(s.length() + 8);
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> sb.append("\\\"");
        case '\\' -> sb.append("\\\\");
        default -> {
          if (c < 0x20) {
            sb.append("\\u00").append(HEX[c >> 4]).append(HEX[c & 0xF]);
          } else {
            sb.append(c);
          }
        }
      }
    }
    return sb.toString();
  }

  private static final char[] HEX = "0123456789abcdef".toCharArray();

  /** Reads one flat JSON object in a single pass; nested values are skipped iteratively (NB05). */
  private static final class FlatObjectReader {
    private final String text;
    private int pos;

    FlatObjectReader(String text) {
      this.text = text;
    }

    Map<String, String> read() {
      Map<String, String> members = new LinkedHashMap<>();
      Set<String> keys = new HashSet<>();
      skipWhitespace();
      expect('{');
      skipWhitespace();
      if (peek() == '}') {
        pos++;
      } else {
        while (true) {
          skipWhitespace();
          String key = readString();
          if (!keys.add(key)) throw new MalformedJsonException();
          skipWhitespace();
          expect(':');
          skipWhitespace();
          if (peek() == '"') {
            members.put(key, readString());
          } else {
            skipValue();
          }
          skipWhitespace();
          char next = next();
          if (next == '}') break;
          if (next != ',') throw new MalformedJsonException();
        }
      }
      skipWhitespace();
      if (pos != text.length()) throw new MalformedJsonException();
      return members;
    }

    private String readString() {
      expect('"');
      StringBuilder value = new StringBuilder();
      while (true) {
        char c = next();
        if (c == '"') return value.toString();
        if (c == '\\') {
          value.append(readEscape());
        } else if (c < 0x20) {
          throw new MalformedJsonException();
        } else {
          value.append(c);
        }
      }
    }

    private char readEscape() {
      char c = next();
      return switch (c) {
        case '"', '\\', '/' -> c;
        case 'b' -> '\b';
        case 'f' -> '\f';
        case 'n' -> '\n';
        case 'r' -> '\r';
        case 't' -> '\t';
        case 'u' -> {
          int code = 0;
          for (int i = 0; i < 4; i++) {
            int digit = hexDigit(next());
            if (digit < 0) throw new MalformedJsonException();
            code = code * 16 + digit;
          }
          yield (char) code;
        }
        default -> throw new MalformedJsonException();
      };
    }

    /**
     * The value of an RFC 8259 {@code HEXDIG}: ASCII {@code 0-9}, {@code a-f},
     * {@code A-F}. RF11, since 00.85.00: the first NB05 reader used
     * {@code Character.digit(c, 16)}, which also accepts the fullwidth and the
     * other Unicode decimal digits that parsers following the RFC refuse, so a
     * gateway or proxy on the same path read a different string (CWE-436).
     *
     * @return the value, or {@code -1} for any other character
     */
    private static int hexDigit(char c) {
      if (c >= '0' && c <= '9') {
        return c - '0';
      }
      if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
      }
      if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
      }
      return -1;
    }

    /** Skips a scalar or a nested object or array, with an explicit stack of closing brackets. */
    private void skipValue() {
      char first = peek();
      if (first != '{' && first != '[') {
        int start = pos;
        while (pos < text.length() && ",}] \t\r\n".indexOf(text.charAt(pos)) < 0) pos++;
        if (pos == start) throw new MalformedJsonException();
        return;
      }
      StringBuilder closers = new StringBuilder();
      do {
        char c = peek();
        switch (c) {
          case '"' -> readString();
          case '{', '[' -> {
            pos++;
            closers.append(c == '{' ? '}' : ']');
          }
          case '}', ']' -> {
            pos++;
            if (closers.charAt(closers.length() - 1) != c) throw new MalformedJsonException();
            closers.setLength(closers.length() - 1);
          }
          default -> pos++;
        }
      } while (!closers.isEmpty());
    }

    private void skipWhitespace() {
      while (pos < text.length() && " \t\r\n".indexOf(text.charAt(pos)) >= 0) pos++;
    }

    private void expect(char expected) {
      if (next() != expected) throw new MalformedJsonException();
    }

    private char peek() {
      if (pos >= text.length()) throw new MalformedJsonException();
      return text.charAt(pos);
    }

    private char next() {
      char c = peek();
      pos++;
      return c;
    }
  }

  /** A body {@link FlatObjectReader} cannot read; no stack trace, it never leaves this class. */
  private static final class MalformedJsonException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    MalformedJsonException() {
      super(null, null, false, false);
    }
  }
}
