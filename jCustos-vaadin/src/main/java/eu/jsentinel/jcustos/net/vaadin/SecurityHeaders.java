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
package eu.jsentinel.jcustos.net.vaadin;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

/**
 * The security response headers of a Vaadin application (SL080, CWE-1021, CWE-693): the
 * values {@link SecurityHeadersFilter} sets on every response.
 * <p>
 * Defaults - on unless switched off:
 * <table>
 *   <caption>Defaults</caption>
 *   <tr><th>Header</th><th>Default</th><th>Property</th></tr>
 *   <tr><td>{@value #CONTENT_SECURITY_POLICY}</td><td>{@code frame-ancestors 'none'}</td>
 *       <td>{@code jcustos.security-headers.content-security-policy}</td></tr>
 *   <tr><td>{@value #X_FRAME_OPTIONS}</td><td>{@code DENY}</td>
 *       <td>{@code jcustos.security-headers.x-frame-options}</td></tr>
 *   <tr><td>{@value #X_CONTENT_TYPE_OPTIONS}</td><td>{@code nosniff}</td>
 *       <td>{@code jcustos.security-headers.x-content-type-options}</td></tr>
 *   <tr><td>{@value #REFERRER_POLICY}</td><td>{@code no-referrer}</td>
 *       <td>{@code jcustos.security-headers.referrer-policy}</td></tr>
 * </table>
 * The frame protection pairs the policy directive with the older {@code X-Frame-Options}: an
 * administrative view must not be framed by another page of the same site - another port of
 * the same host or a neighbouring subdomain - where the {@code SameSite=Lax} session cookie is
 * sent and a click-jacking overlay acts with the administrator's rights.
 * <p>
 * <strong>Configuration.</strong> {@value #FRAME_ANCESTORS_PROPERTY} sets the source list of
 * {@code frame-ancestors} - for an application that is meant to be framed, for instance
 * {@code 'self'} - and derives {@code X-Frame-Options} from it ({@code 'none'} is
 * {@code DENY}, {@code 'self'} is {@code SAMEORIGIN}, any other list sends no
 * {@code X-Frame-Options}, which cannot express it). A property of a single header replaces
 * that header's value and wins over the derived one. The value {@value #OFF} switches a header
 * off; for {@value #FRAME_ANCESTORS_PROPERTY} it switches off both frame headers. A value with
 * a control character is refused, so no configuration can inject a further header.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SecurityHeaders {

  /** {@code Content-Security-Policy}. */
  public static final String CONTENT_SECURITY_POLICY = "Content-Security-Policy";
  /** {@code X-Frame-Options}. */
  public static final String X_FRAME_OPTIONS = "X-Frame-Options";
  /** {@code X-Content-Type-Options}. */
  public static final String X_CONTENT_TYPE_OPTIONS = "X-Content-Type-Options";
  /** {@code Referrer-Policy}. */
  public static final String REFERRER_POLICY = "Referrer-Policy";

  /** Prefix of every configuration key: the header name in lower case follows. */
  public static final String PROPERTY_PREFIX = "jcustos.security-headers.";
  /** The source list of {@code frame-ancestors}; also derives {@code X-Frame-Options}. */
  public static final String FRAME_ANCESTORS_PROPERTY = PROPERTY_PREFIX + "frame-ancestors";
  /** The value that switches a header off. */
  public static final String OFF = "off";

  /** The default {@code frame-ancestors} source list: no page may frame the application. */
  public static final String DEFAULT_FRAME_ANCESTORS = "'none'";

  private static final String FRAME_ANCESTORS_DIRECTIVE = "frame-ancestors ";
  private static final String SELF = "'self'";
  private static final String DENY = "DENY";
  private static final String SAMEORIGIN = "SAMEORIGIN";

  private static final List<String> HEADER_NAMES = List.of(
      CONTENT_SECURITY_POLICY, X_FRAME_OPTIONS, X_CONTENT_TYPE_OPTIONS, REFERRER_POLICY);

  /** SL080: the configuration applied last by the initialiser or a configuring filter. */
  private static final AtomicReference<SecurityHeaders> APPLIED = new AtomicReference<>();

  private final Map<String, String> headers;
  private final List<String> disabled;

  private SecurityHeaders(Map<String, String> headers, List<String> disabled) {
    this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
    this.disabled = List.copyOf(disabled);
  }

  /** The defaults of the table above. */
  public static SecurityHeaders defaults() {
    return fromConfiguration(key -> null);
  }

  /**
   * The headers after {@code lookup} has been consulted for {@value #FRAME_ANCESTORS_PROPERTY}
   * and for the property of every header.
   *
   * @param lookup answers a configuration key with its value, or {@code null} when it is not
   *               set; a blank value counts as not set
   * @return the headers to send
   * @throws IllegalArgumentException when a value contains a control character
   */
  public static SecurityHeaders fromConfiguration(UnaryOperator<String> lookup) {
    Objects.requireNonNull(lookup, "lookup");
    Map<String, String> headers = new LinkedHashMap<>();
    headers.put(CONTENT_SECURITY_POLICY, FRAME_ANCESTORS_DIRECTIVE + DEFAULT_FRAME_ANCESTORS);
    headers.put(X_FRAME_OPTIONS, DENY);
    headers.put(X_CONTENT_TYPE_OPTIONS, "nosniff");
    headers.put(REFERRER_POLICY, "no-referrer");
    List<String> disabled = new ArrayList<>();

    String frameAncestors = value(lookup, FRAME_ANCESTORS_PROPERTY);
    if (frameAncestors != null) {
      if (OFF.equalsIgnoreCase(frameAncestors)) {
        headers.remove(CONTENT_SECURITY_POLICY);
        headers.remove(X_FRAME_OPTIONS);
        disabled.add(CONTENT_SECURITY_POLICY);
        disabled.add(X_FRAME_OPTIONS);
      } else {
        headers.put(CONTENT_SECURITY_POLICY, FRAME_ANCESTORS_DIRECTIVE + frameAncestors);
        String frameOptions = frameOptionsFor(frameAncestors);
        if (frameOptions == null) {
          headers.remove(X_FRAME_OPTIONS);
        } else {
          headers.put(X_FRAME_OPTIONS, frameOptions);
        }
      }
    }
    for (String name : HEADER_NAMES) {
      String configured = value(lookup, propertyOf(name));
      if (configured == null) {
        continue;
      }
      if (OFF.equalsIgnoreCase(configured)) {
        headers.remove(name);
        if (!disabled.contains(name)) {
          disabled.add(name);
        }
      } else {
        headers.put(name, configured);
        disabled.remove(name);
      }
    }
    return new SecurityHeaders(headers, disabled);
  }

  /**
   * The configuration key of {@code headerName}.
   *
   * @param headerName a header name, e.g. {@value #REFERRER_POLICY}
   * @return {@value #PROPERTY_PREFIX} and the name in lower case
   */
  public static String propertyOf(String headerName) {
    return PROPERTY_PREFIX + Objects.requireNonNull(headerName, "headerName")
        .toLowerCase(Locale.ROOT);
  }

  /**
   * The configuration applied last in this class loader (SL080): by
   * {@link SecurityHeadersInitializer}, or by a {@link SecurityHeadersFilter} created without
   * fixed headers when the container initialised it (a filter of {@code web.xml} or a Spring
   * Boot filter bean). The Vaadin bootstrap of jCustos-dx-vaadin reads it to report a header
   * switched off as {@code vaadin/security-headers-disabled}. Empty when neither has run - for
   * instance an embedded server that does not run the initialiser and registers no such filter,
   * or a filter built with fixed headers. With several web applications sharing one copy of
   * jCustos-vaadin in a common class loader, the last one started is answered.
   *
   * @return the configuration in effect, or empty when none was applied
   * @since 00.87.00
   */
  public static Optional<SecurityHeaders> applied() {
    return Optional.ofNullable(APPLIED.get());
  }

  /** Records {@code headers} as the configuration in effect; for the initialiser and filter. */
  static void recordApplied(SecurityHeaders headers) {
    APPLIED.set(Objects.requireNonNull(headers, "headers"));
  }

  /** Forgets the applied configuration; for the tests of this package. */
  static void forgetApplied() {
    APPLIED.set(null);
  }

  /** The headers to send, name to value, in a fixed order. */
  public Map<String, String> headers() {
    return headers;
  }

  /** The headers the configuration switched off, by name. */
  public List<String> disabled() {
    return disabled;
  }

  @Override
  public String toString() {
    return "SecurityHeaders" + headers + (disabled.isEmpty() ? "" : " disabled=" + disabled);
  }

  private static String frameOptionsFor(String frameAncestors) {
    return switch (frameAncestors.toLowerCase(Locale.ROOT)) {
      case DEFAULT_FRAME_ANCESTORS -> DENY;
      case SELF -> SAMEORIGIN;
      default -> null;
    };
  }

  private static String value(UnaryOperator<String> lookup, String key) {
    String raw = lookup.apply(key);
    if (raw == null || raw.isBlank()) {
      return null;
    }
    String value = raw.strip();
    for (int i = 0; i < value.length(); i++) {
      if (Character.isISOControl(value.charAt(i))) {
        // the key only: the value is configuration and may be anything
        throw new IllegalArgumentException(key + " contains a control character");
      }
    }
    return value;
  }
}
