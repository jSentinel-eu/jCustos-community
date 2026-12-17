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
package eu.jsentinel.jcustos.oidc.api;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.UpstreamAuthentication;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The process-wide {@link UpstreamAssuranceMapper} and the one place where a mapper is applied
 * to the facts of a federated login (TOTP/bridge concept B.1, items 2 and 3).
 *
 * <p>The adapters read {@link #current()}: the Vaadin callback view
 * ({@code AbstractOAuth2CallbackView}) when it records the {@code FEDERATED} proof of a login in
 * the session's assurance, the REST adapter ({@code RestAuthenticationAssurance}) when the
 * application records it, and the evaluator of {@code @OidcAuthenticated} when an annotation asks
 * for a minimum level. While no mapper is registered, {@link #current()} is
 * {@link UpstreamAssuranceMapper#none()} and every federated login counts as
 * {@link AssuranceLevel#SINGLE_FACTOR}: an application decides explicitly which issuer it
 * trusts with which claim.
 *
 * <pre>{@code
 *   UpstreamAssuranceMappers.use(
 *       EntraProfile.INSTANCE.assuranceMapper(issuer).orElseThrow());
 * }</pre>
 *
 * <p><strong>Applying a mapper ({@link #assess}).</strong> Never throws. Unknown values give
 * {@link AssuranceLevel#SINGLE_FACTOR} and are logged once per issuer and value (decision BR-2,
 * option a; at most {@value #MAX_LOGGED_VALUES} distinct values per process, so a provider that
 * sends ever new values cannot grow the memory); a mapper that fails or answers {@code null} is
 * logged with its exception class and gives {@link AssuranceLevel#SINGLE_FACTOR} as well. Logged
 * values are cut to {@value #MAX_LOGGED_LENGTH} characters, and every character outside printable
 * ASCII is replaced (CWE-117).
 *
 * <p><strong>One rating per process.</strong> The callback view, the REST adapter and the evaluator
 * of {@code @OidcAuthenticated} all rate with {@link #current()}, so a login is rated the same for
 * the step-up policies (which read the recorded {@code FEDERATED} proof) and for
 * {@code minimumLevel} (which re-rates the session's facts). An application with several
 * providers combines their mappers with {@link UpstreamAssuranceMapper#byIssuer(java.util.Map)}.
 *
 * <p><strong>The step-up request ({@link #acrOf(String, AssuranceLevel)}, since 00.86.00,
 * RF17).</strong> The same registration names the {@code acr} a step-up asks the session's
 * issuer for: the REST step-up challenge of {@code @OidcAuthenticated} carries those values, so
 * with a vendor preset registered a client requests what the provider knows. An issuer the
 * registered mapper names no value for is asked for {@code prompt=login} only - never for the
 * jCustos vocabulary it may not know.
 *
 * <p><strong>A login without {@code auth_time}.</strong> {@link #federatedProof} dates its proof
 * with {@link #UNKNOWN_AUTH_TIME}: a provider that does not say when the user authenticated may
 * have answered from an SSO session of any age, so such a proof is never fresh for a step-up
 * requirement, and its level never lifts a fresh local proof.
 *
 * <p>{@code JCustosServiceResolver.resetAll()} removes the registered mapper and forgets which
 * values were logged.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class UpstreamAssuranceMappers {

  /** At most this many distinct unknown values are remembered as logged. */
  public static final int MAX_LOGGED_VALUES = 256;

  /** A logged value is cut to this many characters. */
  public static final int MAX_LOGGED_LENGTH = 64;

  /**
   * The date of a {@code FEDERATED} proof whose login carried no {@code auth_time}: the start of
   * the epoch, so that no freshness check ({@code StepUpRequirement.isFresh}) ever counts the
   * proof as fresh. The login is treated like one of unknown age, which it is.
   */
  public static final Instant UNKNOWN_AUTH_TIME = Instant.EPOCH;

  private static final AtomicReference<UpstreamAssuranceMapper> MAPPER = new AtomicReference<>();

  /** Issuer, claim and value of every unknown value logged so far. */
  private static final Set<String> LOGGED = ConcurrentHashMap.newKeySet();

  private UpstreamAssuranceMappers() {
    throw new AssertionError("no instances");
  }

  /**
   * Registers the process-wide mapper, replacing the previous one.
   *
   * @param mapper the mapper; non-null
   */
  public static void use(UpstreamAssuranceMapper mapper) {
    MAPPER.set(Objects.requireNonNull(mapper, "mapper must not be null"));
  }

  /**
   * The registered mapper.
   *
   * @return the mapper, or {@link UpstreamAssuranceMapper#none()} when none is registered
   */
  public static UpstreamAssuranceMapper current() {
    UpstreamAssuranceMapper mapper = MAPPER.get();
    return mapper == null ? UpstreamAssuranceMapper.none() : mapper;
  }

  /**
   * Whether a mapper is registered.
   *
   * @return {@code true} after {@link #use(UpstreamAssuranceMapper)}
   */
  public static boolean isConfigured() {
    return MAPPER.get() != null;
  }

  /** Removes the registered mapper and forgets which unknown values were logged. */
  public static void reset() {
    MAPPER.set(null);
    LOGGED.clear();
  }

  /**
   * {@link #assess(UpstreamAssuranceMapper, FederatedLoginFacts)} with {@link #current()}.
   *
   * @param facts the facts of a validated federated login; non-null
   * @return what the provider asserted and the level assigned to it
   */
  public static UpstreamAuthentication assess(FederatedLoginFacts facts) {
    return assess(current(), facts);
  }

  /**
   * Applies a mapper to the facts of a federated login. Blank {@code acr} or {@code amr} values
   * are dropped (they can be neither rated nor kept). Never throws for a misbehaving mapper.
   *
   * @param mapper the mapper; non-null
   * @param facts  the facts of a validated federated login; non-null
   * @return what the provider asserted and the level assigned to it; the level is
   *     {@link AssuranceLevel#SINGLE_FACTOR} when the mapper knows none of the values or fails
   */
  public static UpstreamAuthentication assess(UpstreamAssuranceMapper mapper,
                                              FederatedLoginFacts facts) {
    Objects.requireNonNull(mapper, "mapper");
    Objects.requireNonNull(facts, "facts");
    String issuer = facts.issuer();
    Optional<String> acr = facts.acr().filter(value -> !value.isBlank());
    Set<String> amr = new LinkedHashSet<>();
    for (String value : facts.amr()) {
      if (value != null && !value.isBlank()) {
        amr.add(value);
      }
    }
    Set<String> claims = Set.copyOf(amr);
    AssuranceLevel level;
    try {
      Optional<AssuranceLevel> mapped = mapper.levelOf(issuer, acr, claims);
      level = mapped == null ? null : mapped.orElse(AssuranceLevel.SINGLE_FACTOR);
      if (level == null) {
        HasLogger.staticLogger().warn("The upstream assurance mapper answered null for issuer "
            + "{}; the login counts as SINGLE_FACTOR", printable(issuer));
        level = AssuranceLevel.SINGLE_FACTOR;
      }
    } catch (RuntimeException mapperFailure) {
      HasLogger.staticLogger().warn("The upstream assurance mapper failed ({}) for issuer {}; "
          + "the login counts as SINGLE_FACTOR", mapperFailure.getClass().getName(),
          printable(issuer));
      level = AssuranceLevel.SINGLE_FACTOR;
    }
    try {
      logUnknown(mapper, issuer, acr, amr);
    } catch (RuntimeException recognizeFailure) {
      // only the diagnostic is lost; the level stands as mapped
      HasLogger.staticLogger().warn("The upstream assurance mapper failed ({}) while checking "
          + "for unknown values of issuer {}", recognizeFailure.getClass().getName(),
          printable(issuer));
    }
    return new UpstreamAuthentication(issuer, acr, amr, level);
  }

  /**
   * {@link #federatedProof(UpstreamAssuranceMapper, FederatedLoginFacts)} with
   * {@link #current()}: the proof the adapters record.
   *
   * @param facts the facts of a validated federated login; non-null
   * @return the proof
   */
  public static AuthenticationProof federatedProof(FederatedLoginFacts facts) {
    return federatedProof(current(), facts);
  }

  /**
   * The {@code FEDERATED} proof of a login, rated with a mapper and dated with the provider's
   * {@code auth_time}; without one, with {@link #UNKNOWN_AUTH_TIME}, so the proof is never fresh.
   *
   * @param mapper the mapper; non-null
   * @param facts  the facts of a validated federated login; non-null
   * @return the proof
   */
  public static AuthenticationProof federatedProof(UpstreamAssuranceMapper mapper,
                                                   FederatedLoginFacts facts) {
    UpstreamAuthentication upstream = assess(mapper, facts);
    return AuthenticationProof.federated(facts.authTime().orElse(UNKNOWN_AUTH_TIME), upstream);
  }

  /**
   * {@link #acrOf(UpstreamAssuranceMapper, String, AssuranceLevel)} with {@link #current()}: the
   * {@code acr} a step-up requests from {@code issuer} for {@code level}.
   *
   * @param issuer the {@code iss} of the session's federated login; non-null
   * @param level  the level the step-up has to reach; non-null
   * @return the value, or empty when the registered mapper names none (also while none is
   *     registered)
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Optional<String> acrOf(String issuer, AssuranceLevel level) {
    return acrOf(current(), issuer, level);
  }

  /**
   * Asks a mapper for the {@code acr} a step-up requests from {@code issuer} for {@code level}
   * ({@link UpstreamAssuranceMapper#acrOf(String, AssuranceLevel)}). Never throws for a
   * misbehaving mapper: a failure, a {@code null} answer or a blank value give empty (the step-up
   * then asks for {@code prompt=login}); a failure is logged with its exception class.
   *
   * @param mapper the mapper; non-null
   * @param issuer the {@code iss} of the session's federated login; non-null
   * @param level  the level the step-up has to reach; non-null
   * @return the value, or empty
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Optional<String> acrOf(UpstreamAssuranceMapper mapper, String issuer,
                                       AssuranceLevel level) {
    Objects.requireNonNull(mapper, "mapper");
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(level, "level");
    try {
      Optional<String> acr = mapper.acrOf(issuer, level);
      return acr == null ? Optional.empty() : acr.filter(value -> !value.isBlank());
    } catch (RuntimeException mapperFailure) {
      HasLogger.staticLogger().warn("The upstream assurance mapper failed ({}) naming the acr of "
          + "{} for issuer {}; the step-up requests none", mapperFailure.getClass().getName(),
          level, printable(issuer));
      return Optional.empty();
    }
  }

  private static void logUnknown(UpstreamAssuranceMapper mapper, String issuer,
                                 Optional<String> acr, Set<String> amr) {
    if (acr.isPresent() && !mapper.recognizesAcr(issuer, acr.get())) {
      logOnce(issuer, "acr", acr.get());
    }
    for (String value : amr) {
      if (!mapper.recognizesAmr(issuer, value)) {
        logOnce(issuer, "amr", value);
      }
    }
  }

  private static void logOnce(String issuer, String claim, String value) {
    String key = issuer + '\n' + claim + '\n' + value;
    if (LOGGED.contains(key) || LOGGED.size() >= MAX_LOGGED_VALUES || !LOGGED.add(key)) {
      return;
    }
    HasLogger.staticLogger().info("Issuer {} sent the {} value '{}', which the upstream "
            + "assurance mapper does not know; it raises nothing (the login counts as "
            + "SINGLE_FACTOR unless a known value rates it)", printable(issuer), claim,
        printable(value));
  }

  /** The value cut to {@link #MAX_LOGGED_LENGTH} characters, non-printable ASCII replaced. */
  static String printable(String value) {
    StringBuilder out = new StringBuilder(Math.min(value.length(), MAX_LOGGED_LENGTH));
    for (int i = 0; i < value.length() && i < MAX_LOGGED_LENGTH; i++) {
      char c = value.charAt(i);
      out.append(c >= 0x20 && c < 0x7F ? c : '?');
    }
    if (value.length() > MAX_LOGGED_LENGTH) {
      out.append("...");
    }
    return out.toString();
  }
}
