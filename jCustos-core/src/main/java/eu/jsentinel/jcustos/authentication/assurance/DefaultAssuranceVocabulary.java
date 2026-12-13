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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.SequencedSet;
import java.util.Set;

/**
 * The shipped {@link AssuranceVocabulary}.
 *
 * <p><b>{@code amr} (RFC 8176) and level per proof</b>
 * <table>
 *   <caption>Standard mapping</caption>
 *   <tr><th>Proof</th><th>{@code amr}</th><th>Factor</th><th>Level alone</th></tr>
 *   <tr><td>password</td><td>{@code pwd}</td><td>knowledge</td><td>single factor</td></tr>
 *   <tr><td>TOTP</td><td>{@code otp}</td><td>possession</td><td>single factor</td></tr>
 *   <tr><td>recovery code</td><td>{@code otp}</td><td>possession</td><td>single factor</td></tr>
 *   <tr><td>synchronised passkey (BE = 1)</td><td>{@code swk}, with UV also {@code user}</td>
 *       <td>possession</td><td>phishing-resistant</td></tr>
 *   <tr><td>device-bound key (BE = 0)</td><td>{@code hwk}, with UV also {@code user}</td>
 *       <td>possession</td><td>hardware-bound</td></tr>
 *   <tr><td>enrolment link</td><td>none</td><td>none</td><td>single factor</td></tr>
 *   <tr><td>federated login</td><td>the provider's values, unchanged</td>
 *       <td>see below</td><td>exactly the level assigned to the login</td></tr>
 * </table>
 * When at least one local proof (any method but {@link ProofMethod#FEDERATED}) takes part and
 * the proofs cover two or more different factors, {@code mfa} is added and the level is the
 * strongest single level, at least {@link AssuranceLevel#MULTI_FACTOR}. Otherwise the level is
 * the strongest single level. Two proofs of the same factor (TOTP and a recovery code) are one
 * factor.
 *
 * <p>Conservative readings, so that no claim overstates the proofs:
 * <ul>
 *   <li>the WebAuthn UV flag does not say whether a PIN or a biometric unlocked the key, so a
 *       user-verified key adds {@code user}, never {@code pin} or a biometric value, and does not
 *       count as a second factor on its own;</li>
 *   <li>an enrolment link is no factor;</li>
 *   <li>a key counts as device-bound ({@code hwk}, {@link AssuranceLevel#HARDWARE_BOUND},
 *       {@code phrh}) on the strength of its BE flag, as table 0.2 of the concept specifies. The
 *       authenticator reports that flag itself; a stricter reading that also asks for trusted
 *       attestation is left to the proof's producer, which then records the key as
 *       synchronised;</li>
 *   <li>a federated login keeps exactly the level its issuer's mapper assigned. The provider's
 *       {@code amr} values are claims the mapper has rated, not facts: on their own they never
 *       raise the level and never add {@code mfa}. Federated proofs alone therefore reach the
 *       strongest assigned level and nothing more;</li>
 *   <li>combined with local proofs (concept B.1, item 5), a federated login rated
 *       {@link AssuranceLevel#MULTI_FACTOR} or higher contributes the factors of the {@code amr}
 *       values this vocabulary knows. A login rated below that contributes at most one factor:
 *       the one its known {@code amr} values name, when they all name the same factor, and none
 *       when they name none or several (a single-factor rating of a multi-factor claim leaves open
 *       which factor was really used). Unknown values contribute none.</li>
 * </ul>
 *
 * <p><b>{@code acr} (decision BR-1, option a)</b>: {@link #ACR_SINGLE_FACTOR},
 * {@link #ACR_MULTI_FACTOR}, and for the strong levels the values of the OpenID "Extended
 * Authentication Profile" {@link #ACR_PHISHING_RESISTANT} ({@code phr}) and
 * {@link #ACR_PHISHING_RESISTANT_HARDWARE} ({@code phrh}). {@link #withAcrValues(Map)} replaces
 * them. An incoming {@code acr} is recognised when it is one of the configured values, whichever
 * issuer sent it (see {@link #levelOfAcr(String, String)}); an incoming {@code amr} set reaches
 * {@link AssuranceLevel#MULTI_FACTOR} with {@code mfa} or with values of two different factors,
 * and never more: {@code amr} does not say whether a key was origin-bound.
 *
 * <p>Instances are immutable and thread-safe.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class DefaultAssuranceVocabulary implements AssuranceVocabulary {

  /** Outgoing {@code acr} for {@link AssuranceLevel#SINGLE_FACTOR}. */
  public static final String ACR_SINGLE_FACTOR = "urn:jcustos:acr:sf";

  /** Outgoing {@code acr} for {@link AssuranceLevel#MULTI_FACTOR}. */
  public static final String ACR_MULTI_FACTOR = "urn:jcustos:acr:mfa";

  /** Outgoing {@code acr} for {@link AssuranceLevel#PHISHING_RESISTANT} (OpenID EAP). */
  public static final String ACR_PHISHING_RESISTANT = "phr";

  /** Outgoing {@code acr} for {@link AssuranceLevel#HARDWARE_BOUND} (OpenID EAP). */
  public static final String ACR_PHISHING_RESISTANT_HARDWARE = "phrh";

  private static final DefaultAssuranceVocabulary STANDARD = new DefaultAssuranceVocabulary(
      standardAcrValues());

  /** The factor kinds, for counting different factors. */
  private enum Factor { KNOWLEDGE, POSSESSION, INHERENCE }

  private final Map<AssuranceLevel, String> acrByLevel;
  private final Map<String, AssuranceLevel> levelByAcr;

  private DefaultAssuranceVocabulary(EnumMap<AssuranceLevel, String> acrByLevel) {
    this.acrByLevel = Collections.unmodifiableMap(new EnumMap<>(acrByLevel));
    Map<String, AssuranceLevel> reverse = new HashMap<>();
    acrByLevel.forEach((level, acr) -> reverse.put(acr, level));
    this.levelByAcr = Map.copyOf(reverse);
  }

  /**
   * The vocabulary with the {@code acr} values of decision BR-1.
   *
   * @return the shared instance
   */
  public static DefaultAssuranceVocabulary standard() {
    return STANDARD;
  }

  /**
   * A vocabulary with other {@code acr} values. A level without an entry has no outgoing
   * {@code acr}, and no incoming value maps to it.
   *
   * @param acrValues the value per level; non-null; values non-empty, distinct and made of
   *                  RFC 6749 {@code NQCHAR} characters only ({@code %x21 / %x23-5B / %x5D-7E},
   *                  as for scope tokens): no whitespace, since the {@code acr_values} request
   *                  parameter separates values by spaces, and no {@code "}, {@code \} or
   *                  control character, since the values also end up in the hint of a
   *                  {@code WWW-Authenticate: StepUp} header and in the provider metadata
   * @return the vocabulary, or a failure naming the first invalid entry, weakest level first
   */
  public static Result<DefaultAssuranceVocabulary, String> withAcrValues(
      Map<AssuranceLevel, String> acrValues) {
    Objects.requireNonNull(acrValues, "acrValues");
    EnumMap<AssuranceLevel, String> copy = new EnumMap<>(AssuranceLevel.class);
    for (Map.Entry<AssuranceLevel, String> entry : acrValues.entrySet()) {
      if (entry.getKey() == null) {
        return Result.failure("acr values must not contain a null level");
      }
      copy.put(entry.getKey(), entry.getValue());
    }
    Map<String, AssuranceLevel> seen = new HashMap<>();
    for (Map.Entry<AssuranceLevel, String> entry : copy.entrySet()) {
      AssuranceLevel level = entry.getKey();
      String acr = entry.getValue();
      if (acr == null || acr.isEmpty()
          || !acr.chars().allMatch(DefaultAssuranceVocabulary::isNqChar)) {
        return Result.failure("acr value for " + level + " must be non-empty and consist of "
            + "printable ASCII other than space, '\"' and '\\'");
      }
      AssuranceLevel previous = seen.putIfAbsent(acr, level);
      if (previous != null) {
        return Result.failure("acr value '" + acr + "' is used for both " + previous + " and "
            + level);
      }
    }
    return Result.success(new DefaultAssuranceVocabulary(copy));
  }

  /**
   * {@inheritDoc}
   *
   * <p>Federated values are passed on unchanged; {@code mfa} is added only as described in the
   * class documentation, never for federated proofs alone.
   */
  @Override
  public Set<String> amrOf(List<AuthenticationProof> proofs) {
    Objects.requireNonNull(proofs, "proofs");
    SequencedSet<String> amr = new LinkedHashSet<>();
    for (AuthenticationProof proof : proofs) {
      amr.addAll(switch (proof.method()) {
        case PASSWORD -> List.of(AmrValues.PWD);
        case TOTP, RECOVERY_CODE -> List.of(AmrValues.OTP);
        case SECURITY_KEY -> keyAmrOf(proof);
        // an enrolment link is no authentication method of RFC 8176
        case ENROLMENT_LINK -> List.of();
        case FEDERATED -> upstreamOf(proof).amr();
      });
    }
    if (combinesFactors(proofs)) {
      amr.add(AmrValues.MFA);
    }
    return Collections.unmodifiableSequencedSet(amr);
  }

  /**
   * {@inheritDoc}
   *
   * <p>A federated proof counts with exactly the level assigned to it; see the class
   * documentation for its part in a combination with local proofs.
   */
  @Override
  public AssuranceLevel levelOf(List<AuthenticationProof> proofs) {
    Objects.requireNonNull(proofs, "proofs");
    if (proofs.isEmpty()) {
      throw new IllegalArgumentException("a level needs at least one proof");
    }
    AssuranceLevel level = AssuranceLevel.SINGLE_FACTOR;
    for (AuthenticationProof proof : proofs) {
      level = AssuranceLevel.strongest(level, levelOf(proof));
    }
    if (combinesFactors(proofs)) {
      level = AssuranceLevel.strongest(level, AssuranceLevel.MULTI_FACTOR);
    }
    return level;
  }

  @Override
  public Optional<String> acrOf(AssuranceLevel level) {
    Objects.requireNonNull(level, "level");
    return Optional.ofNullable(acrByLevel.get(level));
  }

  /**
   * {@inheritDoc}
   *
   * <p>This vocabulary ignores {@code issuer}: every configured value maps to its level,
   * whichever provider sent it. A provider that echoes the requested {@code acr_values} without
   * enforcing them is thus rated at the requested level. Deciding which issuer may assert which
   * value is the task of the per-issuer mapper (B3); callers must not rely on this default to
   * check the issuer.
   */
  @Override
  public Optional<AssuranceLevel> levelOfAcr(String issuer, String acr) {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(acr, "acr");
    return Optional.ofNullable(levelByAcr.get(acr));
  }

  @Override
  public Optional<AssuranceLevel> levelOfAmr(String issuer, Set<String> amr) {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(amr, "amr");
    if (amr.contains(AmrValues.MFA) || factorsOfAmr(amr).size() > 1) {
      return Optional.of(AssuranceLevel.MULTI_FACTOR);
    }
    if (amr.stream().anyMatch(AmrValues.REGISTERED::contains)) {
      return Optional.of(AssuranceLevel.SINGLE_FACTOR);
    }
    return Optional.empty();
  }

  @Override
  public String toString() {
    return "DefaultAssuranceVocabulary" + acrByLevel;
  }

  private static AssuranceLevel levelOf(AuthenticationProof proof) {
    return switch (proof.method()) {
      case PASSWORD, TOTP, RECOVERY_CODE, ENROLMENT_LINK -> AssuranceLevel.SINGLE_FACTOR;
      case SECURITY_KEY -> proof.deviceBound()
          ? AssuranceLevel.HARDWARE_BOUND
          : AssuranceLevel.PHISHING_RESISTANT;
      case FEDERATED -> upstreamOf(proof).level();
    };
  }

  private static List<String> keyAmrOf(AuthenticationProof proof) {
    String key = proof.deviceBound() ? AmrValues.HWK : AmrValues.SWK;
    return proof.userVerified() ? List.of(key, AmrValues.USER) : List.of(key);
  }

  /**
   * Whether the proofs combine two or more different factors with at least one local proof
   * among them. Federated proofs alone never combine: their level is what the mapper assigned.
   */
  private static boolean combinesFactors(List<AuthenticationProof> proofs) {
    Set<Factor> local = EnumSet.noneOf(Factor.class);
    Set<Factor> all = EnumSet.noneOf(Factor.class);
    for (AuthenticationProof proof : proofs) {
      Set<Factor> factors = factorsOf(proof);
      all.addAll(factors);
      if (proof.method() != ProofMethod.FEDERATED) {
        local.addAll(factors);
      }
    }
    return !local.isEmpty() && all.size() > 1;
  }

  private static Set<Factor> factorsOf(AuthenticationProof proof) {
    return switch (proof.method()) {
      case PASSWORD -> Set.of(Factor.KNOWLEDGE);
      case TOTP, RECOVERY_CODE, SECURITY_KEY -> Set.of(Factor.POSSESSION);
      case ENROLMENT_LINK -> Set.of();
      case FEDERATED -> federatedFactorsOf(upstreamOf(proof));
    };
  }

  private static Set<Factor> federatedFactorsOf(UpstreamAuthentication upstream) {
    Set<Factor> claimed = factorsOfAmr(upstream.amr());
    if (upstream.level().satisfies(AssuranceLevel.MULTI_FACTOR) || claimed.size() == 1) {
      return claimed;
    }
    // rated below multi-factor although the claims name several factors: which one was really
    // used is open, so the login contributes none
    return Set.of();
  }

  private static Set<Factor> factorsOfAmr(Set<String> amr) {
    Set<Factor> factors = EnumSet.noneOf(Factor.class);
    for (String value : amr) {
      if (AmrValues.KNOWLEDGE.contains(value)) {
        factors.add(Factor.KNOWLEDGE);
      } else if (AmrValues.POSSESSION.contains(value)) {
        factors.add(Factor.POSSESSION);
      } else if (AmrValues.INHERENCE.contains(value)) {
        factors.add(Factor.INHERENCE);
      }
    }
    return factors;
  }

  private static UpstreamAuthentication upstreamOf(AuthenticationProof proof) {
    // the record guarantees an upstream for every FEDERATED proof
    return proof.upstream().orElseThrow();
  }

  /** Code points of RFC 6749 {@code NQCHAR}: {@code %x21 / %x23-5B / %x5D-7E}. */
  private static boolean isNqChar(int c) {
    return c == 0x21 || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E);
  }

  private static EnumMap<AssuranceLevel, String> standardAcrValues() {
    EnumMap<AssuranceLevel, String> values = new EnumMap<>(AssuranceLevel.class);
    values.put(AssuranceLevel.SINGLE_FACTOR, ACR_SINGLE_FACTOR);
    values.put(AssuranceLevel.MULTI_FACTOR, ACR_MULTI_FACTOR);
    values.put(AssuranceLevel.PHISHING_RESISTANT, ACR_PHISHING_RESISTANT);
    values.put(AssuranceLevel.HARDWARE_BOUND, ACR_PHISHING_RESISTANT_HARDWARE);
    return values;
  }
}
