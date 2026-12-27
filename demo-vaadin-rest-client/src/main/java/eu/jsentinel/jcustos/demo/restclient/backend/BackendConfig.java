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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.net.EndpointSecurity;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Backend connection configuration. Reads system properties (preferred)
 * with environment-variable fallback and demo defaults.
 *
 * <table>
 *   <caption>Configuration keys</caption>
 *   <tr><th>System property</th><th>Environment variable</th><th>Default</th></tr>
 *   <tr><td>{@code demo.backend.url}</td>
 *       <td>{@code DEMO_BACKEND_URL}</td>
 *       <td>{@code http://localhost:8080}</td></tr>
 *   <tr><td>{@code demo.backend.allow-insecure-http}</td>
 *       <td>{@code DEMO_BACKEND_ALLOW_INSECURE_HTTP}</td>
 *       <td>{@code false}</td></tr>
 *   <tr><td>{@code demo.backend.connect-timeout}</td>
 *       <td>{@code DEMO_BACKEND_CONNECT_TIMEOUT}</td>
 *       <td>{@code PT5S}</td></tr>
 *   <tr><td>{@code demo.backend.request-timeout}</td>
 *       <td>{@code DEMO_BACKEND_REQUEST_TIMEOUT}</td>
 *       <td>{@code PT10S}</td></tr>
 * </table>
 * <p>
 * <strong>Transport (SL067, CWE-319, CWE-522).</strong> Every request carries a password, the
 * bootstrap token or a bearer token, so a backend on another host must be reached over
 * {@code https}. The base URL is checked when the configuration is built, with the loopback rule
 * of the library's own clients ({@link EndpointSecurity#isLoopbackHost(String)}):
 * <ul>
 *   <li>{@code https} with a host is accepted;</li>
 *   <li>{@code http} is accepted for a loopback host only ({@code localhost},
 *       {@code 127.0.0.0/8}, {@code [::1]}) - the defaults and a backend on the same machine;</li>
 *   <li>{@code http} to any other host is refused, unless
 *       {@code demo.backend.allow-insecure-http=true} admits it explicitly; the configuration
 *       then logs a warning when it is built;</li>
 *   <li>another scheme, a URL without host, and a URL with user information, a query or a
 *       fragment are always refused. The error message never repeats the URL, which may carry
 *       a credential.</li>
 * </ul>
 * Until 00.87.00 the URL was taken over unchecked, and credentials went to a remote
 * {@code http://} backend in plain text without a warning.
 *
 * @param baseUrl           the backend's base URL, without a trailing slash
 * @param connectTimeout    connect timeout, positive
 * @param requestTimeout    request timeout, positive
 * @param allowInsecureHttp whether plain {@code http} to a host other than loopback is admitted
 *                          (SL067); {@code false} unless set explicitly
 */
public record BackendConfig(String baseUrl, Duration connectTimeout, Duration requestTimeout,
                            boolean allowInsecureHttp) {

  public static final String URL_PROPERTY = "demo.backend.url";
  public static final String URL_ENV = "DEMO_BACKEND_URL";
  public static final String CONNECT_TIMEOUT_PROPERTY = "demo.backend.connect-timeout";
  public static final String CONNECT_TIMEOUT_ENV = "DEMO_BACKEND_CONNECT_TIMEOUT";
  public static final String REQUEST_TIMEOUT_PROPERTY = "demo.backend.request-timeout";
  public static final String REQUEST_TIMEOUT_ENV = "DEMO_BACKEND_REQUEST_TIMEOUT";

  /**
   * System property that admits plain {@code http} to a backend on another host (SL067). Never
   * set it where the network between the Vaadin tier and the backend is not trusted.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ALLOW_INSECURE_HTTP_PROPERTY = "demo.backend.allow-insecure-http";

  /**
   * Environment variable counterpart of {@link #ALLOW_INSECURE_HTTP_PROPERTY}; the system
   * property wins.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ALLOW_INSECURE_HTTP_ENV = "DEMO_BACKEND_ALLOW_INSECURE_HTTP";

  public static final String DEFAULT_BASE_URL = "http://localhost:8080";
  public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5);
  public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(10);

  private static final String HTTP = "http";
  private static final String HTTPS = "https";

  /** How often a configuration admitted plain {@code http} to a remote host; for the tests. */
  private static final AtomicInteger INSECURE_HTTP_WARNINGS = new AtomicInteger();

  public BackendConfig {
    Objects.requireNonNull(baseUrl, "baseUrl");
    if (baseUrl.isBlank()) {
      throw new IllegalArgumentException("baseUrl must not be blank");
    }
    if (baseUrl.endsWith("/")) {
      baseUrl = baseUrl.substring(0, baseUrl.length() - 1);
    }
    requireSecureTransport(baseUrl, allowInsecureHttp);
    Objects.requireNonNull(connectTimeout, "connectTimeout");
    Objects.requireNonNull(requestTimeout, "requestTimeout");
    if (connectTimeout.isNegative() || connectTimeout.isZero()) {
      throw new IllegalArgumentException("connectTimeout must be positive");
    }
    if (requestTimeout.isNegative() || requestTimeout.isZero()) {
      throw new IllegalArgumentException("requestTimeout must be positive");
    }
  }

  /**
   * A configuration that refuses plain {@code http} to a host other than loopback (SL067).
   *
   * @param baseUrl        the backend's base URL
   * @param connectTimeout connect timeout, positive
   * @param requestTimeout request timeout, positive
   */
  public BackendConfig(String baseUrl, Duration connectTimeout, Duration requestTimeout) {
    this(baseUrl, connectTimeout, requestTimeout, false);
  }

  public static BackendConfig fromEnvironment() {
    String url = firstNonBlank(System.getProperty(URL_PROPERTY), System.getenv(URL_ENV));
    if (url == null) url = DEFAULT_BASE_URL;
    Duration connect = readDuration(CONNECT_TIMEOUT_PROPERTY, CONNECT_TIMEOUT_ENV, DEFAULT_CONNECT_TIMEOUT);
    Duration request = readDuration(REQUEST_TIMEOUT_PROPERTY, REQUEST_TIMEOUT_ENV, DEFAULT_REQUEST_TIMEOUT);
    String insecure = firstNonBlank(System.getProperty(ALLOW_INSECURE_HTTP_PROPERTY),
        System.getenv(ALLOW_INSECURE_HTTP_ENV));
    return new BackendConfig(url, connect, request,
        insecure != null && Boolean.parseBoolean(insecure.strip()));
  }

  /**
   * SL067: refuses a base URL that would send credentials in plain text to another host, or
   * that is not a plain {@code scheme://host[:port][/path]} URL. Messages name the scheme and
   * the host at most, never the whole URL.
   */
  private static void requireSecureTransport(String baseUrl, boolean allowInsecureHttp) {
    URI uri;
    try {
      uri = new URI(baseUrl);
    } catch (URISyntaxException invalid) {
      throw new IllegalArgumentException("baseUrl is not a valid URI");
    }
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    if (!HTTP.equals(scheme) && !HTTPS.equals(scheme)) {
      throw new IllegalArgumentException("baseUrl must use https:// (got scheme '" + scheme + "')");
    }
    String host = uri.getHost();
    if (host == null || host.isEmpty()) {
      throw new IllegalArgumentException("baseUrl must name a host");
    }
    if (uri.getRawUserInfo() != null) {
      throw new IllegalArgumentException("baseUrl must not carry user information");
    }
    if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
      throw new IllegalArgumentException("baseUrl must not carry a query or a fragment");
    }
    if (HTTPS.equals(scheme) || EndpointSecurity.isLoopbackHost(host)) {
      return;
    }
    if (!allowInsecureHttp) {
      throw new IllegalArgumentException("baseUrl must use https:// for the remote host " + host
          + "; plain http is accepted for a loopback host only, or with -D"
          + ALLOW_INSECURE_HTTP_PROPERTY + "=true");
    }
    INSECURE_HTTP_WARNINGS.incrementAndGet();
    HasLogger.staticLogger().warn("INSECURE BACKEND TRANSPORT: {}=true sends passwords, the "
        + "bootstrap token and bearer tokens in plain text to http://{}. Use https:// for a "
        + "backend on another host.", ALLOW_INSECURE_HTTP_PROPERTY, host);
  }

  /** How many configurations admitted plain {@code http} to a remote host; for the tests. */
  static int insecureHttpWarnings() {
    return INSECURE_HTTP_WARNINGS.get();
  }

  private static Duration readDuration(String property, String env, Duration fallback) {
    String raw = firstNonBlank(System.getProperty(property), System.getenv(env));
    if (raw == null) return fallback;
    try {
      return Duration.parse(raw.trim());
    } catch (DateTimeParseException e) {
      throw new IllegalArgumentException(
          "Invalid duration '" + raw + "' for " + property
              + ". Expected ISO-8601 (e.g. PT5S, PT10S).", e);
    }
  }

  private static String firstNonBlank(String a, String b) {
    if (a != null && !a.isBlank()) return a;
    if (b != null && !b.isBlank()) return b;
    return null;
  }
}
