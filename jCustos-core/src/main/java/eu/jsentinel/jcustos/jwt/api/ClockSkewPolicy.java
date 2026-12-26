package eu.jsentinel.jcustos.jwt.api;

import java.time.Duration;
import java.util.Objects;

/**
 * The allowed clock skew when checking {@code exp} / {@code nbf}. {@code iat} is
 * deliberately not checked against future skew — issuer clocks drift left far
 * more often than right, and a strict {@code iat} check produces false positives
 * with no security gain.
 *
 * <p>Since 00.87.00 (SL184, CWE-613, CWE-1284) the leeway is bounded by
 * {@link JoseLimits#MAX_CLOCK_SKEW} (5 minutes): a larger value - typically a unit mistake such as
 * {@code Duration.ofMinutes(30)} for 30 seconds - kept every expired token valid for that long,
 * and nothing reported it.
 *
 * @param leeway the leeway applied to {@code exp} and {@code nbf}; not negative and at most
 *               {@link JoseLimits#MAX_CLOCK_SKEW}
 * @since 00.76.00
 */
public record ClockSkewPolicy(Duration leeway) {

  /** 30 seconds — the V00.76 default. */
  public static final ClockSkewPolicy DEFAULT = new ClockSkewPolicy(Duration.ofSeconds(30));

  /** 5 seconds — for tightly synchronised estates (and the FIPS profile). */
  public static final ClockSkewPolicy STRICT = new ClockSkewPolicy(Duration.ofSeconds(5));

  /** 2 minutes — for estates with looser clock synchronisation. */
  public static final ClockSkewPolicy LENIENT = new ClockSkewPolicy(Duration.ofMinutes(2));

  /**
   * Validates the leeway.
   *
   * @throws IllegalArgumentException when the leeway is negative or longer than
   *                                  {@link JoseLimits#MAX_CLOCK_SKEW}
   */
  public ClockSkewPolicy {
    Objects.requireNonNull(leeway, "leeway");
    if (leeway.isNegative()) {
      throw new IllegalArgumentException("clock-skew leeway must not be negative");
    }
    if (leeway.compareTo(JoseLimits.MAX_CLOCK_SKEW) > 0) {
      throw new IllegalArgumentException("clock-skew leeway must be at most "
          + JoseLimits.MAX_CLOCK_SKEW + ", was " + leeway);
    }
  }
}
