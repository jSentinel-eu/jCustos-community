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
 * An {@link UpstreamAssuranceMapper} for exactly one issuer, made of tables: a level per
 * {@code acr} value, a level per {@code amr} value, and optionally the values an
 * {@link AssuranceVocabulary} names. The vendor presets are tables of this kind.
 *
 * <p><strong>Precedence.</strong> The {@code acr} decides when this table knows it: it is the
 * provider's own statement of the authentication context class and the claim a request's
 * {@code acr_values} are checked against. Only when the {@code acr} is absent or unknown do the
 * {@code amr} values rate the login: the strongest level among the known values (a value such as
 * {@code mfa} describes the combination, so the values are not rated one by one against each
 * other), together with the vocabulary's rating of the whole set when
 * {@link Builder#amrValuesOf(AssuranceVocabulary)} was given. When nothing is known, the answer
 * is empty and the caller applies {@link AssuranceLevel#SINGLE_FACTOR} (decision BR-2).
 *
 * <p>Claims of another issuer are never rated (decision B1-D2). Instances are immutable and
 * thread-safe.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class UpstreamAssuranceTable implements UpstreamAssuranceMapper {

  private final String issuer;
  private final Map<String, AssuranceLevel> acrLevels;
  private final Map<String, AssuranceLevel> amrLevels;
  private final Optional<AssuranceVocabulary> acrVocabulary;
  private final Optional<AssuranceVocabulary> amrVocabulary;

  private UpstreamAssuranceTable(Builder builder) {
    this.issuer = builder.issuer;
    this.acrLevels = Map.copyOf(builder.acrLevels);
    this.amrLevels = Map.copyOf(builder.amrLevels);
    this.acrVocabulary = Optional.ofNullable(builder.acrVocabulary);
    this.amrVocabulary = Optional.ofNullable(builder.amrVocabulary);
  }

  /**
   * Starts a table for one issuer.
   *
   * @param issuer the {@code iss} whose claims the table rates, compared exactly; validated by
   *               {@link Builder#build()}
   * @return the builder
   */
  public static Builder forIssuer(String issuer) {
    return new Builder(issuer);
  }

  /** @return the issuer this table rates */
  public String issuer() {
    return issuer;
  }

  @Override
  public Optional<AssuranceLevel> levelOf(String issuer, Optional<String> acr, Set<String> amr) {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(acr, "acr");
    Objects.requireNonNull(amr, "amr");
    if (!this.issuer.equals(issuer)) {
      return Optional.empty();
    }
    Optional<AssuranceLevel> byAcr = acr.flatMap(value -> acrLevelOf(issuer, value));
    if (byAcr.isPresent()) {
      return byAcr;
    }
    AssuranceLevel strongest = null;
    for (String value : amr) {
      AssuranceLevel level = amrLevels.get(value);
      if (level != null) {
        strongest = strongest == null ? level : AssuranceLevel.strongest(strongest, level);
      }
    }
    if (amrVocabulary.isPresent()) {
      Optional<AssuranceLevel> rated = amrVocabulary.get().levelOfAmr(issuer, amr);
      if (rated.isPresent()) {
        strongest = strongest == null
            ? rated.get()
            : AssuranceLevel.strongest(strongest, rated.get());
      }
    }
    return Optional.ofNullable(strongest);
  }

  @Override
  public boolean recognizesAcr(String issuer, String acr) {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(acr, "acr");
    return this.issuer.equals(issuer) && acrLevelOf(issuer, acr).isPresent();
  }

  @Override
  public boolean recognizesAmr(String issuer, String amr) {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(amr, "amr");
    return this.issuer.equals(issuer)
        && (amrLevels.containsKey(amr)
        || amrVocabulary.flatMap(v -> v.levelOfAmr(issuer, Set.of(amr))).isPresent());
  }

  @Override
  public String toString() {
    return "UpstreamAssuranceTable[issuer=" + issuer + ", acr=" + acrLevels.keySet()
        + ", amr=" + amrLevels.keySet() + ", acrVocabulary=" + acrVocabulary.isPresent()
        + ", amrVocabulary=" + amrVocabulary.isPresent() + "]";
  }

  private Optional<AssuranceLevel> acrLevelOf(String issuer, String acr) {
    AssuranceLevel level = acrLevels.get(acr);
    if (level != null) {
      return Optional.of(level);
    }
    return acrVocabulary.flatMap(vocabulary -> vocabulary.levelOfAcr(issuer, acr));
  }

  /**
   * Collects the entries of a table. Not thread-safe; {@link #build()} validates everything at
   * once and reports the first problem.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final String issuer;
    private final Map<String, AssuranceLevel> acrLevels = new LinkedHashMap<>();
    private final Map<String, AssuranceLevel> amrLevels = new LinkedHashMap<>();
    private AssuranceVocabulary acrVocabulary;
    private AssuranceVocabulary amrVocabulary;
    private String problem;

    private Builder(String issuer) {
      this.issuer = issuer;
    }

    /**
     * Rates an {@code acr} value of the issuer. An explicit entry takes precedence over the
     * vocabulary of {@link #acrValuesOf(AssuranceVocabulary)}.
     *
     * @param value the value as the provider sends it; non-blank
     * @param level the level it stands for; non-null
     * @return this builder
     */
    public Builder acr(String value, AssuranceLevel level) {
      return put(acrLevels, "acr", value, level);
    }

    /**
     * Rates an {@code amr} value of the issuer.
     *
     * @param value the value as the provider sends it; non-blank
     * @param level the level it stands for; non-null
     * @return this builder
     */
    public Builder amr(String value, AssuranceLevel level) {
      return put(amrLevels, "amr", value, level);
    }

    /**
     * Trusts the issuer with the {@code acr} values the vocabulary names
     * ({@link AssuranceVocabulary#levelOfAcr}).
     *
     * @param vocabulary the vocabulary; non-null
     * @return this builder
     */
    public Builder acrValuesOf(AssuranceVocabulary vocabulary) {
      this.acrVocabulary = Objects.requireNonNull(vocabulary, "vocabulary");
      return this;
    }

    /**
     * Rates the issuer's {@code amr} set with the vocabulary as well
     * ({@link AssuranceVocabulary#levelOfAmr}; the standard vocabulary knows the RFC 8176 values
     * and reaches {@link AssuranceLevel#MULTI_FACTOR} at most).
     *
     * @param vocabulary the vocabulary; non-null
     * @return this builder
     */
    public Builder amrValuesOf(AssuranceVocabulary vocabulary) {
      this.amrVocabulary = Objects.requireNonNull(vocabulary, "vocabulary");
      return this;
    }

    /**
     * Builds the table.
     *
     * @return the table, or a failure naming the first problem: a blank issuer, a blank value,
     *     a {@code null} level, or one value given two different levels
     */
    public Result<UpstreamAssuranceTable, String> build() {
      if (issuer == null || issuer.isBlank()) {
        return Result.failure("the issuer must not be blank");
      }
      if (problem != null) {
        return Result.failure(problem);
      }
      return Result.success(new UpstreamAssuranceTable(this));
    }

    private Builder put(Map<String, AssuranceLevel> table, String claim, String value,
                        AssuranceLevel level) {
      if (problem != null) {
        return this;
      }
      if (value == null || value.isBlank()) {
        problem = "an " + claim + " value must not be blank";
      } else if (level == null) {
        problem = "the level of " + claim + " value '" + value + "' must not be null";
      } else {
        AssuranceLevel previous = table.putIfAbsent(value, level);
        if (previous != null && previous != level) {
          problem = claim + " value '" + value + "' is given both " + previous + " and " + level;
        }
      }
      return this;
    }
  }
}
