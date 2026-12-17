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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Translates what an upstream OpenID provider asserted about a login - its {@code acr} and
 * {@code amr} claims - into an {@link AssuranceLevel} (TOTP/bridge concept B.1, item 2). One
 * mapper answers for the issuers it knows; for every other issuer it knows nothing.
 *
 * <p><strong>Unknown values (decision BR-2, option a).</strong> A mapper answers empty when it
 * knows none of the values; the caller then rates the login
 * {@link AssuranceLevel#SINGLE_FACTOR} and never refuses it for that reason. A value the mapper
 * does not recognise ({@link #recognizesAcr}, {@link #recognizesAmr}) is logged once per issuer
 * and value by {@link UpstreamAssuranceMappers#assess(UpstreamAssuranceMapper, FederatedLoginFacts)},
 * which is the way the adapters apply a mapper: it never throws and turns a failing mapper into
 * {@link AssuranceLevel#SINGLE_FACTOR} as well.
 *
 * <p><strong>Issuer binding (decision B1-D2).</strong> The shipped
 * {@link AssuranceVocabulary#standard() standard vocabulary} rates an {@code acr} value whichever
 * issuer sent it. A mapper decides which issuer may assert which value: the factories below and
 * {@link UpstreamAssuranceTable} are bound to one issuer, and {@link #byIssuer(Map)} dispatches on
 * the exact {@code iss}. The vendor modules ({@code jCustos-identity-vendor-*}) offer presets
 * through {@link VendorProfile#assuranceMapper(String)}.
 *
 * <p><strong>The way back (since 00.86.00, RF17).</strong> A step-up at the provider has to ask
 * for an {@code acr} the provider knows. {@link #acrOf(String, AssuranceLevel)} names, for an
 * issuer and a level, the value to request; the evaluator of {@code @OidcAuthenticated} sends it
 * in the {@code acr_values} hint of the REST step-up challenge
 * ({@link UpstreamAssuranceMappers#acrOf(String, AssuranceLevel)}). The vendor presets and
 * {@link UpstreamAssuranceTable} answer it; a mapper that does not (the default) leaves the
 * step-up with {@code prompt=login} and no {@code acr_values}.
 *
 * <p>Implementations must be thread-safe and should not block; the evaluator of
 * {@code @OidcAuthenticated} calls the mapper for every access decision that asks for a minimum
 * level.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface UpstreamAssuranceMapper {

  /**
   * The level the claims of a login stand for.
   *
   * @param issuer the {@code iss} of the validated ID token; non-null
   * @param acr    the {@code acr} claim, when present; non-null
   * @param amr    the {@code amr} values; non-null, may be empty
   * @return the level, or empty when the mapper knows none of the values or not the issuer -
   *     the caller then applies {@link AssuranceLevel#SINGLE_FACTOR}
   */
  Optional<AssuranceLevel> levelOf(String issuer, Optional<String> acr, Set<String> amr);

  /**
   * Whether this mapper knows an {@code acr} value of an issuer. Used only to decide what is
   * logged as unknown; the default asks {@link #levelOf} for the value alone.
   *
   * @param issuer the issuer; non-null
   * @param acr    the value; non-null
   * @return {@code true} when the value is known
   */
  default boolean recognizesAcr(String issuer, String acr) {
    return levelOf(issuer, Optional.of(acr), Set.of()).isPresent();
  }

  /**
   * Whether this mapper knows an {@code amr} value of an issuer. Used only to decide what is
   * logged as unknown; the default asks {@link #levelOf} for the value alone.
   *
   * @param issuer the issuer; non-null
   * @param amr    the value; non-null
   * @return {@code true} when the value is known
   */
  default boolean recognizesAmr(String issuer, String amr) {
    return levelOf(issuer, Optional.empty(), Set.of(amr)).isPresent();
  }

  /**
   * The {@code acr} value a step-up asks {@code issuer} for when it needs {@code level}: the way
   * back from a level to the provider's own vocabulary (TOTP/bridge concept B.1, item 4; RF17).
   * A value answered here must be one this mapper rates at exactly {@code level}, so that a
   * provider which honours the request delivers a login that meets the requirement. The step-up
   * request asks for the value of the required level and of every stronger one the mapper names.
   *
   * <p>The default names none: the step-up then requests no {@code acr} but {@code prompt=login},
   * which every provider understands. Apply a mapper through
   * {@link UpstreamAssuranceMappers#acrOf(UpstreamAssuranceMapper, String, AssuranceLevel)},
   * which never throws.
   *
   * @param issuer the {@code iss} of the session's federated login; non-null
   * @param level  the level the step-up has to reach; non-null
   * @return the value, or empty when the mapper names none for this issuer and level
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  default Optional<String> acrOf(String issuer, AssuranceLevel level) {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(level, "level");
    return Optional.empty();
  }

  /**
   * The mapper that knows nothing: every federated login is rated
   * {@link AssuranceLevel#SINGLE_FACTOR}. It is what {@link UpstreamAssuranceMappers#current()}
   * answers while no mapper is registered.
   *
   * @return the mapper
   */
  static UpstreamAssuranceMapper none() {
    return (issuer, acr, amr) -> {
      Objects.requireNonNull(issuer, "issuer");
      Objects.requireNonNull(acr, "acr");
      Objects.requireNonNull(amr, "amr");
      return Optional.empty();
    };
  }

  /**
   * The standard mapping for one issuer: its {@code acr} values as the vocabulary names them
   * ({@link AssuranceVocabulary#levelOfAcr}) and the RFC 8176 {@code amr} values
   * ({@link AssuranceVocabulary#levelOfAmr}: at most {@link AssuranceLevel#MULTI_FACTOR}). Use it
   * for a provider that honours the {@code acr_values} it is asked for; a provider that only
   * echoes them is rated at the requested level.
   *
   * @param issuer     the issuer whose claims are trusted; non-blank
   * @param vocabulary the vocabulary; non-null
   * @return the mapper, or a failure for a blank issuer
   */
  static Result<UpstreamAssuranceMapper, String> standard(String issuer,
                                                          AssuranceVocabulary vocabulary) {
    Objects.requireNonNull(vocabulary, "vocabulary");
    return UpstreamAssuranceTable.forIssuer(issuer)
        .acrValuesOf(vocabulary)
        .amrValuesOf(vocabulary)
        .build()
        .map(table -> table);
  }

  /**
   * A mapper that hands each issuer to its own mapper, compared exactly; an issuer without a
   * mapper is rated by nobody (empty, so {@link AssuranceLevel#SINGLE_FACTOR}) and is asked for
   * no {@code acr} in a step-up ({@link #acrOf(String, AssuranceLevel)} is empty).
   *
   * @param mappers the mapper per issuer; non-null
   * @return the mapper, or a failure for a blank issuer or a {@code null} mapper
   */
  static Result<UpstreamAssuranceMapper, String> byIssuer(
      Map<String, UpstreamAssuranceMapper> mappers) {
    Objects.requireNonNull(mappers, "mappers");
    Map<String, UpstreamAssuranceMapper> copy = new LinkedHashMap<>();
    for (Map.Entry<String, UpstreamAssuranceMapper> entry : mappers.entrySet()) {
      if (entry.getKey() == null || entry.getKey().isBlank()) {
        return Result.failure("an issuer must not be blank");
      }
      if (entry.getValue() == null) {
        return Result.failure("the mapper of issuer " + entry.getKey() + " must not be null");
      }
      copy.put(entry.getKey(), entry.getValue());
    }
    Map<String, UpstreamAssuranceMapper> byIssuer = Map.copyOf(copy);
    return Result.success(new UpstreamAssuranceMapper() {
      @Override
      public Optional<AssuranceLevel> levelOf(String issuer, Optional<String> acr,
                                              Set<String> amr) {
        Objects.requireNonNull(issuer, "issuer");
        Objects.requireNonNull(acr, "acr");
        Objects.requireNonNull(amr, "amr");
        UpstreamAssuranceMapper mapper = byIssuer.get(issuer);
        return mapper == null ? Optional.empty() : mapper.levelOf(issuer, acr, amr);
      }

      @Override
      public boolean recognizesAcr(String issuer, String acr) {
        UpstreamAssuranceMapper mapper = byIssuer.get(Objects.requireNonNull(issuer, "issuer"));
        return mapper != null && mapper.recognizesAcr(issuer, acr);
      }

      @Override
      public boolean recognizesAmr(String issuer, String amr) {
        UpstreamAssuranceMapper mapper = byIssuer.get(Objects.requireNonNull(issuer, "issuer"));
        return mapper != null && mapper.recognizesAmr(issuer, amr);
      }

      @Override
      public Optional<String> acrOf(String issuer, AssuranceLevel level) {
        Objects.requireNonNull(level, "level");
        UpstreamAssuranceMapper mapper = byIssuer.get(Objects.requireNonNull(issuer, "issuer"));
        return mapper == null ? Optional.empty() : mapper.acrOf(issuer, level);
      }

      @Override
      public String toString() {
        return "UpstreamAssuranceMapper.byIssuer" + byIssuer.keySet();
      }
    });
  }
}
