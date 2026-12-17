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
package eu.jsentinel.jcustos.webauthn;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.net.EndpointSecurity;

import java.net.URI;
import java.net.URISyntaxException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Relying-party configuration of {@link DefaultWebAuthnCeremonyService} (Architecture 2.3, 6.1,
 * 6.5).
 *
 * <p>The RP ID and the origins are configured, never derived from request headers. The
 * constructor refuses a configuration that a browser would reject or that would weaken the
 * origin binding; the message of the {@link IllegalArgumentException} starts with the stable
 * code of the problem ({@code webauthn/rp-id-origin-mismatch}, {@code webauthn/insecure-origin},
 * {@code webauthn/invalid-rp-id}, {@code webauthn/invalid-origin}), the same codes the
 * bootstrap diagnostics will report.</p>
 *
 * @param rpId                    the RP ID, a domain such as {@code publication.jsentinel.eu};
 *                                {@code localhost} for development
 * @param rpName                  name of the relying party shown by some authenticators
 * @param origins                 the exact origins ({@code scheme://host[:port]}) the client data
 *                                may name; each host is the RP ID or a subdomain of it, HTTPS
 *                                (plain HTTP to {@code localhost} only with
 *                                {@code -Djcustos.dev=true}, the rule of
 *                                {@code EndpointSecurity}); stored in canonical form
 * @param challengeTtl            lifetime of a pending ceremony; also the WebAuthn {@code timeout}
 * @param maxPendingCeremonies    upper bound of pending ceremonies in total
 * @param maxPendingPerBinding    upper bound of pending ceremonies per session or transaction
 * @param attestationTrustAnchors root or intermediate certificates of the authenticator vendors
 *                                whose attestation is accepted for
 *                                {@link AcceptedKeyClass.AttestedHardware}
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record WebAuthnConfiguration(String rpId,
                                    String rpName,
                                    Set<String> origins,
                                    Duration challengeTtl,
                                    int maxPendingCeremonies,
                                    int maxPendingPerBinding,
                                    List<X509Certificate> attestationTrustAnchors) {

  /** Decided default (open point 6): two minutes. */
  public static final Duration DEFAULT_CHALLENGE_TTL = Duration.ofMinutes(2);

  /** Default upper bound of pending ceremonies in total. */
  public static final int DEFAULT_MAX_PENDING_CEREMONIES = 10_000;

  /** Default upper bound of pending ceremonies per session or transaction. */
  public static final int DEFAULT_MAX_PENDING_PER_BINDING = 8;

  private static final Duration MAX_CHALLENGE_TTL = Duration.ofMinutes(10);
  private static final Pattern DOMAIN = Pattern.compile(
      "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$");
  private static final Pattern NUMERIC_HOST = Pattern.compile("^[0-9.]+$");
  private static final String HTTPS_PREFIX = "https://";
  private static final String HTTP_PREFIX = "http://";
  private static final int HTTPS_DEFAULT_PORT = 443;
  private static final int HTTP_DEFAULT_PORT = 80;

  public WebAuthnConfiguration {
    Objects.requireNonNull(rpId, "rpId must not be null");
    Objects.requireNonNull(rpName, "rpName must not be null");
    Objects.requireNonNull(origins, "origins must not be null");
    Objects.requireNonNull(challengeTtl, "challengeTtl must not be null");
    Objects.requireNonNull(attestationTrustAnchors, "attestationTrustAnchors must not be null");
    if (rpId.length() > 253 || !DOMAIN.matcher(rpId).matches() || NUMERIC_HOST.matcher(rpId).matches()) {
      throw new IllegalArgumentException("webauthn/invalid-rp-id: the RP ID must be a lower-case "
          + "domain name without scheme, port or path: '" + rpId + "'");
    }
    if (rpName.isBlank()) {
      throw new IllegalArgumentException("webauthn/invalid-rp-name: the RP name must not be blank");
    }
    if (origins.isEmpty()) {
      throw new IllegalArgumentException("webauthn/invalid-origin: at least one origin is required");
    }
    Set<String> canonical = new LinkedHashSet<>();
    for (String origin : origins) {
      canonical.add(canonicalOrigin(rpId, origin));
    }
    origins = Set.copyOf(canonical);
    if (challengeTtl.isNegative() || challengeTtl.isZero() || challengeTtl.compareTo(MAX_CHALLENGE_TTL) > 0) {
      throw new IllegalArgumentException("webauthn/invalid-challenge-ttl: between 1 ms and "
          + MAX_CHALLENGE_TTL + ", was " + challengeTtl);
    }
    if (maxPendingCeremonies < 1 || maxPendingPerBinding < 1 || maxPendingPerBinding > maxPendingCeremonies) {
      throw new IllegalArgumentException("webauthn/invalid-capacity: 1 <= per binding <= total");
    }
    attestationTrustAnchors = List.copyOf(attestationTrustAnchors);
  }

  /**
   * Starts a configuration with the defaults of Architecture 6.5.
   *
   * @param rpId   the RP ID
   * @param rpName the RP name
   * @return the builder
   */
  public static Builder builder(String rpId, String rpName) {
    return new Builder(rpId, rpName);
  }

  /**
   * Whether {@code origin} names one of the configured {@linkplain #origins() origins} - the
   * comparison the ceremony service applies to the origin an adapter reports in its
   * {@code CeremonyBinding} (Architecture 6.1).
   *
   * <p>Scheme, host and port are compared exactly, after the same canonicalisation the
   * configured origins went through: the scheme and the host in lower case, the default port of
   * the scheme left out and a single trailing {@code /} ignored. {@code https://Example.org:443/}
   * therefore names the configured {@code https://example.org}, while
   * {@code https://example.org:8443}, {@code http://example.org} and
   * {@code https://login.example.org} do not. Anything that is not of the form
   * {@code scheme://host[:port]} - a path, a query, a fragment, user information, a scheme other
   * than {@code https} or {@code http} - names no configured origin.</p>
   *
   * @param origin the origin to look up; {@code null} names no configured origin
   * @return {@code true} if it names a configured origin
   * @since 00.86.00
   */
  public boolean allowsOrigin(String origin) {
    if (origin == null) {
      return false;
    }
    if (origins.contains(origin)) {
      return true;
    }
    Result<URI, String> parsed = parseOrigin(origin);
    if (!parsed.isSuccess()) {
      return false;
    }
    Result<String, String> canonical = canonicalForm(parsed.getOrThrow());
    return canonical.isSuccess() && origins.contains(canonical.getOrThrow());
  }

  /**
   * Validates one configured origin and returns it as {@code scheme://host[:port]} with the
   * default port left out, which is how a browser reports it in the client data.
   */
  private static String canonicalOrigin(String rpId, String origin) {
    Objects.requireNonNull(origin, "origin must not be null");
    Result<URI, String> parsed = parseOrigin(origin);
    if (parsed instanceof Result.Failure<URI, String> failure) {
      throw new IllegalArgumentException(failure.error());
    }
    URI uri = parsed.getOrThrow();
    String host = uri.getHost().toLowerCase(Locale.ROOT);
    // The one transport rule of jCustos (ER31): https, or http to a loopback host with
    // -Djcustos.dev=true. Browsers treat http://localhost as a secure context as well; jCustos
    // admits it for development only.
    EndpointSecurity.requireHttps(uri, "webauthn/insecure-origin");
    if (!host.equals(rpId) && !host.endsWith("." + rpId)) {
      throw new IllegalArgumentException("webauthn/rp-id-origin-mismatch: the host of '" + origin
          + "' is neither the RP ID '" + rpId + "' nor a subdomain of it");
    }
    return canonicalForm(uri).getOrThrow();
  }

  /**
   * Parses an origin and checks its shape - {@code scheme://host[:port]}, optionally with a
   * single trailing {@code /}, and nothing else. Transport and RP ID are not checked here.
   */
  private static Result<URI, String> parseOrigin(String origin) {
    URI uri;
    try {
      uri = new URI(origin.trim());
    } catch (URISyntaxException e) {
      return Result.failure("webauthn/invalid-origin: not a URI: '" + origin + "'");
    }
    String host = uri.getHost() == null ? "" : uri.getHost();
    String path = uri.getRawPath() == null ? "" : uri.getRawPath();
    if (host.isEmpty() || uri.getRawUserInfo() != null || uri.getRawQuery() != null
        || uri.getRawFragment() != null || !(path.isEmpty() || "/".equals(path))) {
      return Result.failure("webauthn/invalid-origin: an origin is scheme://host[:port] "
          + "and nothing else: '" + origin + "'");
    }
    return Result.success(uri);
  }

  /**
   * The canonical form of a parsed origin: scheme and host in lower case, the default port of
   * the scheme left out. Only {@code https} and {@code http} have one.
   */
  private static Result<String, String> canonicalForm(URI uri) {
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    int defaultPort;
    if (HTTPS_PREFIX.equals(scheme + "://")) {
      defaultPort = HTTPS_DEFAULT_PORT;
    } else if (HTTP_PREFIX.equals(scheme + "://")) {
      defaultPort = HTTP_DEFAULT_PORT;
    } else {
      return Result.failure("webauthn/invalid-origin: the scheme of an origin is https or http");
    }
    String host = uri.getHost().toLowerCase(Locale.ROOT);
    int port = uri.getPort();
    boolean omitPort = port == -1 || port == defaultPort;
    return Result.success(scheme + "://" + host + (omitPort ? "" : ":" + port));
  }

  @Override
  public String toString() {
    return "WebAuthnConfiguration[rpId=" + rpId + ", origins=" + origins + ", challengeTtl=" + challengeTtl
        + ", trustAnchors=" + attestationTrustAnchors.size() + "]";
  }

  /**
   * Builder for {@link WebAuthnConfiguration}.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final String rpId;
    private final String rpName;
    private final Set<String> origins = new LinkedHashSet<>();
    private final List<X509Certificate> trustAnchors = new ArrayList<>();
    private Duration challengeTtl = DEFAULT_CHALLENGE_TTL;
    private int maxPendingCeremonies = DEFAULT_MAX_PENDING_CEREMONIES;
    private int maxPendingPerBinding = DEFAULT_MAX_PENDING_PER_BINDING;

    private Builder(String rpId, String rpName) {
      this.rpId = rpId;
      this.rpName = rpName;
    }

    /**
     * Adds an allowed origin.
     *
     * @param origin for example {@code https://publication.jsentinel.eu}
     * @return this builder
     */
    public Builder origin(String origin) {
      origins.add(Objects.requireNonNull(origin, "origin must not be null"));
      return this;
    }

    /**
     * Sets the lifetime of a pending ceremony.
     *
     * @param ttl at most ten minutes
     * @return this builder
     */
    public Builder challengeTtl(Duration ttl) {
      this.challengeTtl = Objects.requireNonNull(ttl, "ttl must not be null");
      return this;
    }

    /**
     * Sets the capacity limits for pending ceremonies.
     *
     * @param total      in total
     * @param perBinding per session or transaction
     * @return this builder
     */
    public Builder capacity(int total, int perBinding) {
      this.maxPendingCeremonies = total;
      this.maxPendingPerBinding = perBinding;
      return this;
    }

    /**
     * Adds a trust anchor for attested hardware keys.
     *
     * @param anchor a vendor root or intermediate certificate
     * @return this builder
     */
    public Builder attestationTrustAnchor(X509Certificate anchor) {
      trustAnchors.add(Objects.requireNonNull(anchor, "anchor must not be null"));
      return this;
    }

    /**
     * Builds and validates the configuration.
     *
     * @return the configuration
     * @throws IllegalArgumentException with a {@code webauthn/...} code when it is invalid
     */
    public WebAuthnConfiguration build() {
      return new WebAuthnConfiguration(rpId, rpName, origins, challengeTtl, maxPendingCeremonies,
          maxPendingPerBinding, trustAnchors);
    }
  }
}
