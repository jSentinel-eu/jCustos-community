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
import eu.jsentinel.jcustos.propagation.proxy.PropagatingProxy;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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

  private static final Pattern KV = Pattern.compile(
      "\"([^\"]+)\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");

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
   * {@value #BACKEND_URL_ENV}, then {@link #BASE_URL}. Read on every call.
   *
   * @return the backend's base URI, without a trailing slash; paths are appended to it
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
    return URI.create(trimmed);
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

  public static Map<String, String> parseFlat(String body) {
    Map<String, String> out = new LinkedHashMap<>();
    if (body == null) return out;
    Matcher m = KV.matcher(body);
    while (m.find()) {
      out.put(m.group(1), unescape(m.group(2)));
    }
    return out;
  }

  private static String escape(String s) {
    return s.replace("\\", "\\\\").replace("\"", "\\\"");
  }

  private static String unescape(String s) {
    return s.replace("\\\"", "\"").replace("\\\\", "\\");
  }
}
