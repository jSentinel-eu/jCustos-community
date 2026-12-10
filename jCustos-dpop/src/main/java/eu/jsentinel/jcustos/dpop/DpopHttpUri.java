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
package eu.jsentinel.jcustos.dpop;

import com.svenruppert.functional.result.Result;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Normalises an HTTP URI to its DPoP {@code htu} form (RFC 9449 §4.3 step 9): the
 * scheme + authority + raw path, with the query and fragment removed. Scheme and host
 * are lower-cased; the default port for the scheme is dropped so {@code https://h:443/p}
 * and {@code https://h/p} compare equal. The <em>raw</em> (percent-encoded) path is used
 * so a reserved octet such as {@code %2F} is not collapsed to a literal separator
 * (JS-SEC-022).
 *
 * <p><strong>SB83 (CWE-294, CWE-345):</strong> the normalised form always carries the host. Up
 * to 00.84.x a host that {@link URI} does not parse as a server name — a name with an
 * underscore, typical of Docker Compose service names such as {@code billing_service} —
 * came back from {@link URI#getHost()} as {@code null} and was silently replaced by the empty
 * string, port included. {@code https://billing_service:9443/api} and
 * {@code https://orders_service:8443/api} both became {@code https:///api}, so a proof for one
 * server was accepted at the other. Such a <em>registry-based</em> authority is now split by
 * {@code REGISTRY_AUTHORITY} into host and port, which keeps both in the {@code htu}.
 *
 * <p>The following forms cannot be compared and yield a failure, never a value without a
 * host: a relative URI, an opaque URI ({@code mailto:a@b}), a scheme other than {@code http} or
 * {@code https}, a URI without an authority ({@code https:///api}), an authority with user
 * information ({@code https://user@host/}), a registry-based authority with characters outside
 * {@code [a-z0-9._~-]} (percent-encoding, spaces, others) and a port above 65535. The failure
 * value is a fixed reason that never contains the URI.
 */
final class DpopHttpUri {

  /**
   * SB83: a registry-based authority (lower-cased) that is still a usable host name with an
   * optional port — group 1 is the host, group 2 the port.
   */
  private static final Pattern REGISTRY_AUTHORITY = Pattern.compile("^([a-z0-9._~-]+)(?::(\\d{1,5}))?$");

  private static final int MAX_PORT = 65_535;

  private DpopHttpUri() {
  }

  /**
   * Normalises {@code uri} to its {@code htu} form.
   *
   * @param uri the URI to normalise
   * @return the {@code htu} form, or a fixed reason (without the URI) when the URI is not an
   *     absolute {@code http}/{@code https} URI with a host and without user information
   */
  static Result<String, String> normalize(URI uri) {
    if (uri.getScheme() == null || uri.isOpaque()) {
      return Result.failure("not an absolute hierarchical uri");
    }
    String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
    if (!"https".equals(scheme) && !"http".equals(scheme)) {
      return Result.failure("scheme is neither http nor https");
    }
    String rawAuthority = uri.getRawAuthority();
    if (rawAuthority == null || rawAuthority.isEmpty()) {
      return Result.failure("no authority");
    }
    if (uri.getRawUserInfo() != null || rawAuthority.indexOf('@') >= 0) {
      return Result.failure("authority carries user information");
    }
    String host;
    int port;
    if (uri.getHost() != null) {
      host = uri.getHost().toLowerCase(Locale.ROOT);
      port = uri.getPort();
    } else {
      // SB83: registry-based authority (URI could not parse a server name) — keep host and
      // port instead of collapsing them to the empty string.
      Matcher m = REGISTRY_AUTHORITY.matcher(rawAuthority.toLowerCase(Locale.ROOT));
      if (!m.matches()) {
        return Result.failure("authority is not a host name with an optional port");
      }
      host = m.group(1);
      if (m.group(2) == null) {
        port = -1;
      } else {
        port = Integer.parseInt(m.group(2));
        if (port > MAX_PORT) {
          return Result.failure("port out of range");
        }
      }
    }
    if (isDefaultPort(scheme, port)) {
      port = -1;
    }
    // JS-SEC-022 (CWE-172): use the raw (percent-encoded) path, not the decoded
    // one, so a reserved octet like %2F is never collapsed to a literal '/' —
    // over-decoding would widen the htu equivalence class a captured proof binds to.
    String path = uri.getRawPath() == null ? "" : uri.getRawPath();
    StringBuilder sb = new StringBuilder();
    sb.append(scheme).append("://").append(host);
    if (port != -1) {
      sb.append(':').append(port);
    }
    sb.append(path);
    return Result.success(sb.toString());
  }

  private static boolean isDefaultPort(String scheme, int port) {
    return ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
  }
}
