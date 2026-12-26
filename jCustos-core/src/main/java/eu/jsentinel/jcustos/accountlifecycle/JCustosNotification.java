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
package eu.jsentinel.jcustos.accountlifecycle;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Map;
import java.util.TreeMap;

import static java.util.Objects.requireNonNull;

/**
 * Adapter-neutral notification payload handed to a
 * {@link JCustosNotificationSender}.
 * <p>
 * Sealed by {@link Kind} — each lifecycle service emits exactly one
 * kind so a recipient (mail-provider adapter, SMS gateway, audit
 * mirror) can dispatch with a single {@code switch}. The
 * {@link #attributes()} map carries kind-specific metadata that
 * doesn't fit on the record — the framework places the stable keys
 * listed below there and the sender is free to consume them by string.
 *
 * <p>Stable attribute keys (placed by the framework):
 * <ul>
 *   <li>{@value #ATTRIBUTE_TOKEN_PLAIN} — the plain token value (never the
 *       hash) for {@link Kind#PASSWORD_RESET_REQUESTED} and
 *       {@link Kind#EMAIL_VERIFICATION_REQUESTED}. This is the only key
 *       under which the framework places a secret; the sender builds the
 *       reset or verification link from it.</li>
 *   <li>{@value #ATTRIBUTE_EMAIL} — the email address being verified for
 *       {@link Kind#EMAIL_VERIFICATION_REQUESTED} and
 *       {@link Kind#EMAIL_VERIFIED}.</li>
 *   <li>{@value #ATTRIBUTE_EXPIRES_AT} — ISO-8601 string for
 *       {@code REQUESTED} kinds.</li>
 * </ul>
 *
 * <p><strong>Diagnostic output is an allow-list</strong> (SL040, CWE-532):
 * {@link #toString()} and {@link LoggingNotificationSender} print the value
 * of {@value #ATTRIBUTE_EMAIL} and {@value #ATTRIBUTE_EXPIRES_AT} only and
 * mask every other attribute value with {@code ***} — including keys an
 * application adds itself, such as a ready-made reset link or a short
 * one-time code. An application that wants a non-secret attribute of its
 * own in a log line writes it there itself.
 *
 * @param kind       notification category; non-null
 * @param subjectId  recipient subject; non-null
 * @param tenant     tenant scope; {@code null} becomes
 *                   {@link TenantId#DEFAULT}
 * @param timestamp  emit instant; non-null
 * @param attributes immutable kind-specific metadata; null becomes
 *                   {@link Map#of()}
 */
@ExperimentalJCustosApi
public record JCustosNotification(
    Kind kind,
    SubjectId subjectId,
    TenantId tenant,
    Instant timestamp,
    Map<String, String> attributes
) {

  /** Notification category — one per lifecycle hook. */
  public enum Kind {
    /** A password-reset token was issued; deliver the plain token. */
    PASSWORD_RESET_REQUESTED,
    /** A password-reset token was consumed; confirm the change. */
    PASSWORD_RESET_COMPLETED,
    /** An email-verification token was issued; deliver the plain token. */
    EMAIL_VERIFICATION_REQUESTED,
    /** An email-verification token was consumed; confirm the verification. */
    EMAIL_VERIFIED
  }

  /** Validates the record components and freezes the attribute map. */
  public JCustosNotification {
    requireNonNull(kind, "kind must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
    requireNonNull(timestamp, "timestamp must not be null");
    attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
  }

  /**
   * Attribute key of the plain reset or verification token.
   *
   * @since 00.87.00
   */
  public static final String ATTRIBUTE_TOKEN_PLAIN = "tokenPlain";

  /**
   * Attribute key of the email address being verified.
   *
   * @since 00.87.00
   */
  public static final String ATTRIBUTE_EMAIL = "email";

  /**
   * Attribute key of the ISO-8601 expiry instant of an issued token.
   *
   * @since 00.87.00
   */
  public static final String ATTRIBUTE_EXPIRES_AT = "expiresAt";

  /**
   * The single rule for which attribute values may appear in a log line or a
   * diagnostic string: only the values of the framework keys
   * {@value #ATTRIBUTE_EMAIL} and {@value #ATTRIBUTE_EXPIRES_AT}, compared
   * exactly. Every other key — the plain token under
   * {@value #ATTRIBUTE_TOKEN_PLAIN} as well as any key an application adds,
   * such as {@code resetUrl}, {@code otp} or {@code code} — is masked.
   * {@link #toString()} and {@link LoggingNotificationSender} both use it, so
   * that one rule governs every place at once (JS-SEC-127, SL040, CWE-532).
   *
   * @param key an attribute key; {@code null} is not displayable
   * @return {@code true} when the value under {@code key} may be written to a
   *     log or a diagnostic string
   * @since 00.87.00
   */
  public static boolean isDisplayableAttribute(String key) {
    // SL040: the only keys whose values appear in diagnostic output
    return ATTRIBUTE_EMAIL.equals(key) || ATTRIBUTE_EXPIRES_AT.equals(key);
  }

  /**
   * Whether the value under {@code key} must be kept out of logs and
   * diagnostic strings; the complement of
   * {@link #isDisplayableAttribute(String)}.
   *
   * <p>Since 00.87.00 (SL040) this is an allow-list rule: every key other
   * than {@value #ATTRIBUTE_EMAIL} and {@value #ATTRIBUTE_EXPIRES_AT} counts
   * as sensitive, not only keys containing {@code token}, {@code secret} or
   * {@code password}; a {@code null} key counts as sensitive too.</p>
   *
   * @param key an attribute key
   * @return {@code true} when the value under {@code key} must not be written
   *     to a log or a diagnostic string
   * @since 00.84.00
   */
  public static boolean isSensitiveAttribute(String key) {
    return !isDisplayableAttribute(key);
  }

  /**
   * Masks the value of every attribute that is not displayable
   * ({@link #isDisplayableAttribute(String)}), above all the plain reset or
   * verification token under {@value #ATTRIBUTE_TOKEN_PLAIN}. The compiler-generated
   * {@code toString()} would print the attribute map verbatim, so that any
   * {@link JCustosNotificationSender} which logs the notification it was
   * handed would write a usable reset link into the log (JS-SEC-127,
   * CWE-532). Keys are listed in sorted order; their names are shown, their
   * values only when displayable (SL040).
   *
   * @return a description without secret attribute values
   */
  @Override
  public String toString() {
    Map<String, String> shown = new TreeMap<>();
    attributes.forEach((key, value) ->
        shown.put(key, isDisplayableAttribute(key) ? value : "***"));
    return "JCustosNotification[kind=" + kind
        + ", subjectId=" + subjectId
        + ", tenant=" + tenant
        + ", timestamp=" + timestamp
        + ", attributes=" + shown + "]";
  }
}
