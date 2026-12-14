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
package eu.jsentinel.jcustos.credential.webauthn;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;

import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.SequencedSet;
import java.util.Set;
import java.util.function.Function;

/**
 * The configuration keys of the security-key services (Architecture-WebAuthn 6.1 and open point 6
 * of 00.86.00, work package S9). Each key is read as a system property and, when that is blank,
 * as an environment variable:
 *
 * <table>
 *   <caption>Configuration keys</caption>
 *   <tr><th>System property</th><th>Environment variable</th><th>Value</th></tr>
 *   <tr><td>{@value #RP_ID_PROPERTY}</td><td>{@value #RP_ID_ENV}</td>
 *       <td>the RP ID, for example {@code publication.jsentinel.eu}</td></tr>
 *   <tr><td>{@value #ORIGINS_PROPERTY}</td><td>{@value #ORIGINS_ENV}</td>
 *       <td>the allowed origins, separated by commas</td></tr>
 *   <tr><td>{@value #ENROLMENT_GRACE_PERIOD_PROPERTY}</td><td>{@value #ENROLMENT_GRACE_PERIOD_ENV}</td>
 *       <td>ISO-8601 duration, not negative (default seven days)</td></tr>
 *   <tr><td>{@value #STEP_UP_MAX_AGE_PROPERTY}</td><td>{@value #STEP_UP_MAX_AGE_ENV}</td>
 *       <td>ISO-8601 duration, positive (default five minutes)</td></tr>
 *   <tr><td>{@value #RECOVERY_CODE_COUNT_PROPERTY}</td><td>{@value #RECOVERY_CODE_COUNT_ENV}</td>
 *       <td>1 to {@value SecurityKeyPolicy#MAX_RECOVERY_CODE_COUNT} (default
 *       {@value SecurityKeyPolicy#DEFAULT_RECOVERY_CODE_COUNT})</td></tr>
 * </table>
 *
 * <p>The application builds its relying-party configuration from {@link #rpId()} and
 * {@link #origins()} and its policy through {@link #applyTo(SecurityKeyPolicy)}. The DX bootstrap
 * compares the keys that are set with the bundle it is given and reports
 * {@code webauthn/config-keys-ignored} when the bundle runs with other values, and
 * {@code webauthn/config-key-invalid} when a key cannot be read. Findings name keys, never
 * values.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class WebAuthnConfigurationKeys {

  /** System property of the RP ID. */
  public static final String RP_ID_PROPERTY = "jcustos.webauthn.rp-id";
  /** Environment variable of the RP ID. */
  public static final String RP_ID_ENV = "JCUSTOS_WEBAUTHN_RP_ID";
  /** System property of the allowed origins, separated by commas. */
  public static final String ORIGINS_PROPERTY = "jcustos.webauthn.origins";
  /** Environment variable of the allowed origins. */
  public static final String ORIGINS_ENV = "JCUSTOS_WEBAUTHN_ORIGINS";
  /** System property of the enrolment period. */
  public static final String ENROLMENT_GRACE_PERIOD_PROPERTY =
      "jcustos.webauthn.enrolment-grace-period";
  /** Environment variable of the enrolment period. */
  public static final String ENROLMENT_GRACE_PERIOD_ENV = "JCUSTOS_WEBAUTHN_ENROLMENT_GRACE_PERIOD";
  /** System property of the maximum age of a step-up proof. */
  public static final String STEP_UP_MAX_AGE_PROPERTY = "jcustos.webauthn.step-up-max-age";
  /** Environment variable of the maximum age of a step-up proof. */
  public static final String STEP_UP_MAX_AGE_ENV = "JCUSTOS_WEBAUTHN_STEP_UP_MAX_AGE";
  /** System property of the number of recovery codes per generation. */
  public static final String RECOVERY_CODE_COUNT_PROPERTY = "jcustos.webauthn.recovery-code-count";
  /** Environment variable of the number of recovery codes per generation. */
  public static final String RECOVERY_CODE_COUNT_ENV = "JCUSTOS_WEBAUTHN_RECOVERY_CODE_COUNT";

  /** A key as system property and environment variable. */
  private record Key(String property, String env) {
  }

  private static final Key RP_ID = new Key(RP_ID_PROPERTY, RP_ID_ENV);
  private static final Key ORIGINS = new Key(ORIGINS_PROPERTY, ORIGINS_ENV);
  private static final Key GRACE = new Key(ENROLMENT_GRACE_PERIOD_PROPERTY,
      ENROLMENT_GRACE_PERIOD_ENV);
  private static final Key STEP_UP = new Key(STEP_UP_MAX_AGE_PROPERTY, STEP_UP_MAX_AGE_ENV);
  private static final Key RECOVERY = new Key(RECOVERY_CODE_COUNT_PROPERTY, RECOVERY_CODE_COUNT_ENV);

  private static final List<Key> KEYS = List.of(RP_ID, ORIGINS, GRACE, STEP_UP, RECOVERY);
  private static final List<Key> POLICY_KEYS = List.of(GRACE, STEP_UP, RECOVERY);

  private final Function<String, String> sysprop;
  private final Function<String, String> env;

  /** Keys read from {@link System#getProperty} and {@link System#getenv}. */
  public WebAuthnConfigurationKeys() {
    this(System::getProperty, System::getenv);
  }

  /**
   * Keys read from other sources, for example a configuration file or a test.
   *
   * @param sysprop the source of the system-property names; non-null
   * @param env     the source of the environment-variable names; non-null
   */
  public WebAuthnConfigurationKeys(Function<String, String> sysprop, Function<String, String> env) {
    this.sysprop = Objects.requireNonNull(sysprop, "sysprop must not be null");
    this.env = Objects.requireNonNull(env, "env must not be null");
  }

  /**
   * The keys that carry a non-blank value, each named once: as its system property when that is
   * set, otherwise as its environment variable. Only names, never values.
   *
   * @return the names in declaration order; empty when none is set
   */
  public SequencedSet<String> keysSet() {
    return namesOf(KEYS);
  }

  /**
   * The policy keys among {@link #keysSet()}: enrolment period, step-up age, recovery codes.
   *
   * @return the names in declaration order; empty when none is set
   */
  public SequencedSet<String> policyKeysSet() {
    return namesOf(POLICY_KEYS);
  }

  /** @return the configured RP ID, trimmed; empty when the key is not set */
  public Optional<String> rpId() {
    return Optional.ofNullable(value(RP_ID)).map(String::trim);
  }

  /**
   * @return the configured origins, trimmed, empty elements dropped; empty when the key is not
   *     set or lists no origin
   */
  public Optional<Set<String>> origins() {
    String raw = value(ORIGINS);
    if (raw == null) {
      return Optional.empty();
    }
    Set<String> origins = new LinkedHashSet<>();
    for (String part : raw.split(",")) {
      if (!part.isBlank()) {
        origins.add(part.trim());
      }
    }
    return origins.isEmpty() ? Optional.empty() : Optional.of(Collections.unmodifiableSet(origins));
  }

  /**
   * The policy with the periods and the recovery-code count of the keys that are set; the rules
   * and the fallback stay as they are.
   *
   * @param policy the policy built in code; non-null
   * @return the policy with the configured values, or the name of the first key whose value
   *     cannot be read or is out of range (never the value)
   */
  public Result<SecurityKeyPolicy, String> applyTo(SecurityKeyPolicy policy) {
    Objects.requireNonNull(policy, "policy must not be null");
    Duration grace = policy.enrolmentGracePeriod();
    Duration stepUp = policy.stepUpMaxAge();
    int recovery = policy.recoveryCodeCount();
    String graceValue = value(GRACE);
    if (graceValue != null) {
      Optional<Duration> parsed = duration(graceValue).filter(d -> !d.isNegative());
      if (parsed.isEmpty()) {
        return Result.failure(nameOf(GRACE));
      }
      grace = parsed.get();
    }
    String stepUpValue = value(STEP_UP);
    if (stepUpValue != null) {
      Optional<Duration> parsed = duration(stepUpValue).filter(d -> !d.isNegative() && !d.isZero());
      if (parsed.isEmpty()) {
        return Result.failure(nameOf(STEP_UP));
      }
      stepUp = parsed.get();
    }
    String recoveryValue = value(RECOVERY);
    if (recoveryValue != null) {
      Optional<Integer> parsed = integer(recoveryValue)
          .filter(n -> n >= 1 && n <= SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT);
      if (parsed.isEmpty()) {
        return Result.failure(nameOf(RECOVERY));
      }
      recovery = parsed.get();
    }
    return Result.success(new SecurityKeyPolicy(policy.rules(), policy.fallback(), grace, stepUp,
        recovery));
  }

  private SequencedSet<String> namesOf(List<Key> keys) {
    SequencedSet<String> names = new LinkedHashSet<>();
    for (Key key : keys) {
      if (!isBlank(sysprop.apply(key.property()))) {
        names.add(key.property());
      } else if (!isBlank(env.apply(key.env()))) {
        names.add(key.env());
      }
    }
    return Collections.unmodifiableSequencedSet(names);
  }

  private String nameOf(Key key) {
    return isBlank(sysprop.apply(key.property())) ? key.env() : key.property();
  }

  private String value(Key key) {
    String property = sysprop.apply(key.property());
    if (!isBlank(property)) {
      return property;
    }
    String variable = env.apply(key.env());
    return isBlank(variable) ? null : variable;
  }

  private static Optional<Duration> duration(String value) {
    try {
      return Optional.of(Duration.parse(value.trim()));
    } catch (DateTimeParseException unreadable) {
      return Optional.empty();
    }
  }

  private static Optional<Integer> integer(String value) {
    try {
      return Optional.of(Integer.parseInt(value.trim()));
    } catch (NumberFormatException unreadable) {
      return Optional.empty();
    }
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
