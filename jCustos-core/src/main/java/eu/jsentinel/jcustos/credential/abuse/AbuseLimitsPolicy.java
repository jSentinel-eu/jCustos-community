/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.abuse;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

/**
 * Per-dimension and per-attempt-type limits consumed by
 * {@link InMemoryAbuseDetectionService}.
 *
 * <p>The model is intentionally simple: each
 * {@code (AbuseAttemptType, AbuseDimension)} key carries a sliding
 * window of length {@code window} and three escalating thresholds —
 * {@code delayAt}, {@code stepUpAt}, {@code blockAt} — that map onto
 * {@link AbuseDecision.Delay}, {@link AbuseDecision.RequireAdditionalCheck}
 * and {@link AbuseDecision.Block} respectively.</p>
 *
 * <p>What a threshold counts depends on the key (JS-SEC-121, CWE-799):</p>
 * <ul>
 *   <li><em>Failure counters</em> — {@code USERNAME} for {@code LOGIN},
 *       {@code PASSWORD_CHANGE}, {@code RESET_CONSUME} and, since 00.86.00,
 *       {@code WEBAUTHN_ASSERTION}, {@code RECOVERY_CODE} and
 *       {@code TOTP_VERIFICATION}: the thresholds
 *       count failed attempts in the window, and a successful attempt
 *       clears the counter.</li>
 *   <li><em>Volume counters</em> — {@code CLIENT_ADDRESS}, {@code TENANT}
 *       and {@code GLOBAL} for every attempt type, and {@code USERNAME} for
 *       {@code RESET_REQUEST}, {@code VERIFICATION_REQUEST} and, since 00.86.00,
 *       {@code WEBAUTHN_CEREMONY_START} and {@code WEBAUTHN_REGISTRATION}, and since 00.87.00
 *       {@code WEBAUTHN_PASSWORDLESS_START} and {@code RECOVERY_CODE_GENERATION}: the thresholds
 *       count every attempt in the
 *       window regardless of its outcome, and a success resets nothing. A
 *       reset request that was accepted is a success, so only a volume
 *       counter can limit how many links are sent to one account.</li>
 * </ul>
 */
public final class AbuseLimitsPolicy {

  /**
   * Single sliding-window limit definition.
   *
   * <p>The three thresholds are <em>event counts within the window</em>.
   * For a failure counter an event is a failed attempt; for a volume
   * counter it is any attempt, whatever its outcome — see the class
   * comment for which {@code (AbuseAttemptType, AbuseDimension)} key is
   * which. In particular the limit of {@code RESET_REQUEST / USERNAME}
   * bounds the number of reset requests for one account, accepted ones
   * included (JS-SEC-121, CWE-799).</p>
   *
   * <p>How long a block lasts (since 00.87.00, SL026, CWE-684): once the counted events reach
   * {@code blockAt}, {@link InMemoryAbuseDetectionService} blocks the key until its count has
   * fallen below {@code blockAt} again <em>and</em> at least {@code blockLen} has passed since
   * the threshold was reached - whichever comes later. {@link AbuseDecision.Block#retryAfter()}
   * is the time until then. A {@code blockLen} shorter than the window therefore never shortens a
   * block. Until 00.87.00 {@code blockLen} was only reported as the wait and every block ended
   * with the count, so a {@code blockLen} longer than the window was never enforced.</p>
   *
   * <p>Validation (since 00.87.00, SL026, CWE-1284): an active delay threshold needs a positive
   * {@code delayLen} and an active block threshold a positive {@code blockLen}; a limit that
   * violates this is refused when it is built, not when the threshold is first reached under
   * load. A duration of a disabled step may be zero.</p>
   *
   * @param window    sliding-window length; positive
   * @param delayAt   event count at which {@link AbuseDecision.Delay}
   *                  kicks in, or 0 to disable the delay step
   * @param stepUpAt  event count at which
   *                  {@link AbuseDecision.RequireAdditionalCheck}
   *                  kicks in, or 0 to disable
   * @param blockAt   event count at which {@link AbuseDecision.Block}
   *                  kicks in, or 0 to disable
   * @param delayLen  pause returned with {@link AbuseDecision.Delay}; positive when
   *                  {@code delayAt > 0}
   * @param blockLen  minimum length of a block, from the instant the counted events reach
   *                  {@code blockAt}; positive when {@code blockAt > 0}
   * @throws IllegalArgumentException when the window is not positive, a threshold is negative, or
   *                                  the duration of an active step is not positive
   */
  public record Limit(
      Duration window,
      int delayAt,
      int stepUpAt,
      int blockAt,
      Duration delayLen,
      Duration blockLen
  ) {

    public Limit {
      Objects.requireNonNull(window, "window");
      if (window.isNegative() || window.isZero()) {
        throw new IllegalArgumentException("window must be positive");
      }
      if (delayAt < 0 || stepUpAt < 0 || blockAt < 0) {
        throw new IllegalArgumentException("thresholds must be >= 0");
      }
      Objects.requireNonNull(delayLen, "delayLen");
      Objects.requireNonNull(blockLen, "blockLen");
      // SL026 (CWE-1284): AbuseDecision refuses a zero or negative duration - refuse it here,
      // where the policy is built, not at the threshold under attack
      if (delayAt > 0 && !delayLen.isPositive()) {
        throw new IllegalArgumentException("delayLen must be positive when delayAt > 0");
      }
      if (blockAt > 0 && !blockLen.isPositive()) {
        throw new IllegalArgumentException("blockLen must be positive when blockAt > 0");
      }
    }
  }

  private final Map<AbuseAttemptType, Map<AbuseDimension, Limit>> limits;

  private AbuseLimitsPolicy(
      Map<AbuseAttemptType, Map<AbuseDimension, Limit>> limits) {
    this.limits = limits;
  }

  public java.util.Optional<Limit> limit(
      AbuseAttemptType attemptType, AbuseDimension dimension) {
    Map<AbuseDimension, Limit> byDim = limits.get(attemptType);
    if (byDim == null) {
      return java.util.Optional.empty();
    }
    return java.util.Optional.ofNullable(byDim.get(dimension));
  }

  public static Builder builder() {
    return new Builder();
  }

  /**
   * Default global block of {@link AbuseAttemptType#WEBAUTHN_CEREMONY_START} per
   * {@link #CEREMONY_START_GLOBAL_WINDOW}: sized to the budget of the ceremonies of a known
   * account (WA-CAP-D1).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int CEREMONY_START_GLOBAL_BLOCK = 3_000;
  /**
   * Default global block of {@link AbuseAttemptType#WEBAUTHN_PASSWORDLESS_START} per
   * {@link #CEREMONY_START_GLOBAL_WINDOW}: sized to the budget of the passwordless ceremonies
   * (WA-CAP).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int PASSWORDLESS_START_GLOBAL_BLOCK = 2_000;
  /**
   * The window of the default global limits of both WebAuthn start types.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Duration CEREMONY_START_GLOBAL_WINDOW = Duration.ofMinutes(1);

  /**
   * Sensible default policy: 5/10/15 failures per username per
   * 15 minutes for LOGIN; 30 / 60 / 120 per client address per hour
   * (volume counter); for RESET_REQUEST thresholds of 3 (delay) and 6
   * (block) earlier requests per username per hour - the fourth request is
   * delayed, the seventh blocked; the reset services refuse the delayed ones
   * (SC183, see below) - and 10 / 30 per client address per hour,
   * both volume counters that count accepted requests too (JS-SEC-121); the
   * same limits, counted apart, for VERIFICATION_REQUEST (since 00.84.30,
   * SB17); no step-up for the reset, verification and change flows.
   *
   * <p>Since 00.86.00 (Architecture 6.6, TOTP concept A.5), each counted apart from LOGIN and
   * from the others: WEBAUTHN_CEREMONY_START 30 (delay) / 120 (block) starts per client
   * address per hour and, since 00.87.00, 750 / 3 000 starts globally per minute (until then
   * 3 000 / 12 000), both volume counters; WEBAUTHN_ASSERTION, RECOVERY_CODE and
   * TOTP_VERIFICATION 5 / 10 / 15 failures per username per 15 minutes, like LOGIN, and 30 /
   * 120 attempts per client address per hour; WEBAUTHN_REGISTRATION 10 / 20 registrations per
   * username per hour and 30 / 120 per client address per hour, volume counters. The defaults
   * of the older attempt types are unchanged.</p>
   *
   * <p>Since 00.87.00 (WA-CAP, decisions S4b-D3, WA-CAP-D1 and WA-CAP-D2):
   * WEBAUTHN_PASSWORDLESS_START 30 / 120 starts per client address per hour and 500 / 2 000
   * starts globally per minute, volume counters. The global blocks are sized to the capacity
   * budgets of the default WebAuthn configuration (10 000 pending ceremonies, of which 4 000
   * passwordless, two minutes each): the block per window times the windows a ceremony lives
   * stays within its budget ({@value #PASSWORDLESS_START_GLOBAL_BLOCK} &times; 2 = 4 000,
   * {@value #CEREMONY_START_GLOBAL_BLOCK} &times; 2 = 6 000), so the throttle refuses before a
   * budget is full.</p>
   *
   * <p>Since 00.87.00 (SC109, decision SC109-D1): RECOVERY_CODE_GENERATION 3 (delay) / 6
   * (block) generations per username per hour, a volume counter like RESET_REQUEST; the block
   * lasts an hour. {@code DefaultRecoveryCodeService} refuses a delay like a block (SC183), so an
   * account gets three generations per hour.</p>
   *
   * <p>What a delay does depends on the caller (since 00.87.00, SC183, decisions SC183-D1 and
   * SC183-D2). The services that throttle through {@code withAbuseDetection(...)} cannot pause,
   * and their results cannot hand a pause to the adapter, so they refuse a delayed attempt like a
   * blocked one and count it as a failure: {@code credential.reset.PasswordResetService} (issue
   * and consume), {@code accountlifecycle.PasswordResetService},
   * {@code accountlifecycle.EmailVerificationService}, {@code SingleUseTokenService},
   * {@code DefaultRecoveryCodeService}, {@code EnrolmentLinkRedemption} and
   * {@code PasswordChangeService}. With these defaults an account gets three reset links,
   * three verification links, three recovery-code generations per hour and three verified
   * guesses of its current password per 15 minutes; a client address ten reset or verification
   * requests per hour and ten link consumes per 15 minutes. Until 00.86.00 a delayed attempt
   * passed and only the block threshold limited these flows. Setting {@code delayAt} to
   * {@code 0} restores the block threshold as the only limit. SC183 does not change the other
   * callers of a throttle: the WebAuthn ceremony starts of {@code DefaultWebAuthnCeremonyService}
   * and the login adapters that ask the throttle themselves.</p>
   *
   * <p>"Per client address" means per address bucket (since 00.87.00, SL033):
   * {@link InMemoryAbuseDetectionService} counts an IPv6 address for its /64 prefix by default,
   * an IPv4 address exactly - see {@link eu.jsentinel.jcustos.net.AddressBucket}.</p>
   *
   * <p>Block lengths (since 00.87.00, SL026): each block lasts until its count falls below the
   * block threshold and at least its {@code blockLen} - see {@link Limit}. Where {@code blockLen}
   * equals the window ({@code LOGIN}, {@code PASSWORD_CHANGE}, the second factors per username,
   * the reset, verification and registration limits) a block lasts at least one window from the
   * instant the threshold is reached; where it is shorter ({@code LOGIN} and the WebAuthn and
   * second-factor attempts per client address: 30 minutes against a window of one hour) the count
   * decides, up to one window, as before. {@code RESET_CONSUME} per client address blocks for
   * 30 minutes against a window of 15 - until 00.87.00 it announced 30 minutes but ended after
   * 15 at the latest. The global WebAuthn start limits block for at least one minute.</p>
   */
  public static AbuseLimitsPolicy defaults() {
    Duration loginWindow = Duration.ofMinutes(15);
    Duration clientWindow = Duration.ofHours(1);
    return builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new Limit(
            loginWindow, 5, 10, 15,
            Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .with(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS, new Limit(
            clientWindow, 30, 60, 120,
            Duration.ofSeconds(1), Duration.ofMinutes(30)))
        .with(AbuseAttemptType.RESET_REQUEST, AbuseDimension.USERNAME, new Limit(
            Duration.ofHours(1), 3, 0, 6,
            Duration.ofSeconds(1), Duration.ofHours(1)))
        .with(AbuseAttemptType.RESET_REQUEST, AbuseDimension.CLIENT_ADDRESS, new Limit(
            Duration.ofHours(1), 10, 0, 30,
            Duration.ofSeconds(1), Duration.ofHours(1)))
        .with(AbuseAttemptType.VERIFICATION_REQUEST, AbuseDimension.USERNAME, new Limit(
            Duration.ofHours(1), 3, 0, 6,
            Duration.ofSeconds(1), Duration.ofHours(1)))
        .with(AbuseAttemptType.VERIFICATION_REQUEST, AbuseDimension.CLIENT_ADDRESS, new Limit(
            Duration.ofHours(1), 10, 0, 30,
            Duration.ofSeconds(1), Duration.ofHours(1)))
        .with(AbuseAttemptType.RESET_CONSUME, AbuseDimension.CLIENT_ADDRESS, new Limit(
            Duration.ofMinutes(15), 10, 0, 30,
            Duration.ofSeconds(1), Duration.ofMinutes(30)))
        .with(AbuseAttemptType.PASSWORD_CHANGE, AbuseDimension.USERNAME, new Limit(
            Duration.ofMinutes(15), 3, 0, 6,
            Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .with(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.CLIENT_ADDRESS,
            secondFactorAddress(clientWindow))
        .with(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.GLOBAL,
            startGlobal(CEREMONY_START_GLOBAL_BLOCK))
        .with(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.CLIENT_ADDRESS,
            secondFactorAddress(clientWindow))
        .with(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.GLOBAL,
            startGlobal(PASSWORDLESS_START_GLOBAL_BLOCK))
        .with(AbuseAttemptType.WEBAUTHN_ASSERTION, AbuseDimension.USERNAME,
            secondFactor(loginWindow))
        .with(AbuseAttemptType.WEBAUTHN_ASSERTION, AbuseDimension.CLIENT_ADDRESS,
            secondFactorAddress(clientWindow))
        .with(AbuseAttemptType.RECOVERY_CODE, AbuseDimension.USERNAME, secondFactor(loginWindow))
        .with(AbuseAttemptType.RECOVERY_CODE, AbuseDimension.CLIENT_ADDRESS,
            secondFactorAddress(clientWindow))
        .with(AbuseAttemptType.TOTP_VERIFICATION, AbuseDimension.USERNAME,
            secondFactor(loginWindow))
        .with(AbuseAttemptType.TOTP_VERIFICATION, AbuseDimension.CLIENT_ADDRESS,
            secondFactorAddress(clientWindow))
        .with(AbuseAttemptType.WEBAUTHN_REGISTRATION, AbuseDimension.USERNAME, new Limit(
            Duration.ofHours(1), 10, 0, 20,
            Duration.ofSeconds(1), Duration.ofHours(1)))
        .with(AbuseAttemptType.WEBAUTHN_REGISTRATION, AbuseDimension.CLIENT_ADDRESS,
            secondFactorAddress(clientWindow))
        .with(AbuseAttemptType.RECOVERY_CODE_GENERATION, AbuseDimension.USERNAME, new Limit(
            Duration.ofHours(1), 3, 0, 6,
            Duration.ofSeconds(1), Duration.ofHours(1)))
        .build();
  }

  /**
   * Global volume counter of a WebAuthn start type: delayed from a quarter of the block, blocked
   * for one window (00.87.00).
   */
  private static Limit startGlobal(int blockAt) {
    return new Limit(CEREMONY_START_GLOBAL_WINDOW, blockAt / 4, 0, blockAt,
        Duration.ofSeconds(1), CEREMONY_START_GLOBAL_WINDOW);
  }

  /** Failure counter of a second factor per username: the LOGIN thresholds (00.86.00). */
  private static Limit secondFactor(Duration window) {
    return new Limit(window, 5, 10, 15, Duration.ofSeconds(1), Duration.ofMinutes(15));
  }

  /** Volume counter of a WebAuthn or second-factor attempt per client address (00.86.00). */
  private static Limit secondFactorAddress(Duration window) {
    return new Limit(window, 30, 0, 120, Duration.ofSeconds(1), Duration.ofMinutes(30));
  }

  public static final class Builder {

    private final Map<AbuseAttemptType, Map<AbuseDimension, Limit>> map =
        new EnumMap<>(AbuseAttemptType.class);

    private Builder() { }

    public Builder with(
        AbuseAttemptType attemptType,
        AbuseDimension dimension,
        Limit limit) {
      Objects.requireNonNull(attemptType, "attemptType");
      Objects.requireNonNull(dimension, "dimension");
      Objects.requireNonNull(limit, "limit");
      map.computeIfAbsent(attemptType, k -> new EnumMap<>(AbuseDimension.class))
          .put(dimension, limit);
      return this;
    }

    public AbuseLimitsPolicy build() {
      Map<AbuseAttemptType, Map<AbuseDimension, Limit>> copy =
          new EnumMap<>(AbuseAttemptType.class);
      for (var entry : map.entrySet()) {
        copy.put(entry.getKey(), Collections.unmodifiableMap(
            new EnumMap<>(entry.getValue())));
      }
      return new AbuseLimitsPolicy(Collections.unmodifiableMap(copy));
    }
  }
}
