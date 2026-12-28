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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Objects;
import java.util.SequencedMap;
import java.util.regex.Pattern;

/**
 * Shared checks of the {@link MultiFactorAuditEvent} records (00.86.00). The records validate
 * their components in the compact constructor; this class keeps the rules in one place so that
 * every record refuses the same shapes - in particular raw credential ids where a
 * {@link SecurityKeyRef} belongs, and free text where a stable failure code belongs.
 *
 * @since 00.86.00
 */
final class AuditValues {

  /** Longest label of a security key that an audit record accepts (Architecture 3.1). */
  static final int MAX_LABEL_LENGTH = 64;

  /** Longest failure code an audit record accepts. */
  static final int MAX_CODE_LENGTH = 64;

  /**
   * A stable failure code: {@code area/name}, lower case, words joined with hyphens, for
   * example {@code webauthn/signature-invalid}.
   */
  private static final Pattern FAILURE_CODE =
      Pattern.compile("[a-z][a-z0-9]*(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*");

  /**
   * An AAGUID in canonical UUID text: five groups of 8, 4, 4, 4 and 12 hexadecimal digits.
   * Stricter than {@link java.util.UUID#fromString(String)}, which also accepts shortened groups.
   */
  private static final Pattern AAGUID = Pattern.compile(
      "\\p{XDigit}{8}-\\p{XDigit}{4}-\\p{XDigit}{4}-\\p{XDigit}{4}-\\p{XDigit}{12}");

  /** An attestation statement format such as {@code packed} or {@code android-key}. */
  private static final Pattern FORMAT_TOKEN = Pattern.compile("[A-Za-z0-9._-]{1,32}");

  private AuditValues() {
    throw new AssertionError("no instances");
  }

  static String requireNonBlank(String value, String name) {
    Objects.requireNonNull(value, () -> name + " must not be null");
    if (value.isBlank()) {
      throw new IllegalArgumentException(name + " must not be blank");
    }
    return value;
  }

  static String blankToNull(String value) {
    return value == null || value.isBlank() ? null : value;
  }

  /**
   * Text an operator typed that names nothing the system has confirmed - the account name given
   * to the host command, for instance (SC066): blank becomes {@code null}, everything else is
   * {@linkplain LogFieldScrubber#scrubAndBound scrubbed and bounded}.
   */
  static String optionalOperatorText(String value) {
    return LogFieldScrubber.scrubAndBound(blankToNull(value));
  }

  static String requireKeyRef(String value, String name) {
    requireNonBlank(value, name);
    if (!SecurityKeyRef.isReference(value)) {
      throw new IllegalArgumentException(name + " must be a SecurityKeyRef, never a raw "
          + "credential id");
    }
    return value;
  }

  static String optionalKeyRef(String value, String name) {
    String present = blankToNull(value);
    return present == null ? null : requireKeyRef(present, name);
  }

  static String sessionRef(String value) {
    return SessionRef.ofNullable(blankToNull(value));
  }

  static String requireFailureCode(String value, String name) {
    requireNonBlank(value, name);
    if (value.length() > MAX_CODE_LENGTH || !FAILURE_CODE.matcher(value).matches()) {
      throw new IllegalArgumentException(name + " must be a stable code such as "
          + "'webauthn/signature-invalid'");
    }
    return value;
  }

  static String optionalFormat(String value, String name) {
    String present = blankToNull(value);
    if (present != null && !FORMAT_TOKEN.matcher(present).matches()) {
      throw new IllegalArgumentException(name + " must be a format token of at most 32 "
          + "characters");
    }
    return present;
  }

  static String optionalAaguid(String value, String name) {
    String present = blankToNull(value);
    if (present == null) {
      return null;
    }
    if (!AAGUID.matcher(present).matches()) {
      throw new IllegalArgumentException(name + " must be a UUID in canonical text form such as "
          + "'2cd2f727-f6ca-44da-8f48-5c2e5da000a2'");
    }
    return present.toLowerCase(Locale.ROOT);
  }

  static String optionalLabel(String value, String name) {
    String present = blankToNull(value);
    if (present == null) {
      return null;
    }
    String stripped = present.strip();
    if (stripped.length() > MAX_LABEL_LENGTH) {
      throw new IllegalArgumentException(name + " must not be longer than "
          + MAX_LABEL_LENGTH + " characters");
    }
    return stripped;
  }

  static int requireAtLeast(int value, int minimum, String name) {
    if (value < minimum) {
      throw new IllegalArgumentException(name + " must be >= " + minimum + ", was " + value);
    }
    return value;
  }

  static long requireAtLeast(long value, long minimum, String name) {
    if (value < minimum) {
      throw new IllegalArgumentException(name + " must be >= " + minimum + ", was " + value);
    }
    return value;
  }

  static ProofMethod requireSecondFactor(ProofMethod value, String name) {
    Objects.requireNonNull(value, () -> name + " must not be null");
    return switch (value) {
      case SECURITY_KEY, TOTP, RECOVERY_CODE -> value;
      case PASSWORD, ENROLMENT_LINK, FEDERATED -> throw new IllegalArgumentException(
          name + " must be a second factor (SECURITY_KEY, TOTP or RECOVERY_CODE), was " + value);
    };
  }

  static ProofUse requireNotPasswordless(ProofUse value, String name) {
    Objects.requireNonNull(value, () -> name + " must not be null");
    if (value == ProofUse.PASSWORDLESS) {
      throw new IllegalArgumentException(name + " must not be PASSWORDLESS for this factor");
    }
    return value;
  }

  /**
   * Collects the fields of an audit line in order and leaves out absent values.
   */
  static final class Fields {

    private final LinkedHashMap<String, String> values = new LinkedHashMap<>();

    Fields put(String key, Object value) {
      if (value != null) {
        values.put(key, value instanceof Enum<?> e ? e.name() : String.valueOf(value));
      }
      return this;
    }

    /** Takes over fields already collected, in their order (ER34). */
    Fields putAll(SequencedMap<String, String> fields) {
      fields.forEach(this::put);
      return this;
    }

    SequencedMap<String, String> build() {
      return Collections.unmodifiableSequencedMap(values);
    }
  }
}
